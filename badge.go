//go:build windows

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWinSCard               = windows.NewLazySystemDLL("winscard.dll")
	procSCardEstablishCtx     = modWinSCard.NewProc("SCardEstablishContext")
	procSCardReleaseCtx       = modWinSCard.NewProc("SCardReleaseContext")
	procSCardListReadersW     = modWinSCard.NewProc("SCardListReadersW")
	procSCardConnectW         = modWinSCard.NewProc("SCardConnectW")
	procSCardDisconnect       = modWinSCard.NewProc("SCardDisconnect")
	procSCardBeginTransaction = modWinSCard.NewProc("SCardBeginTransaction")
	procSCardEndTransaction   = modWinSCard.NewProc("SCardEndTransaction")
	procSCardTransmit         = modWinSCard.NewProc("SCardTransmit")
	procSCardGetStatusChangeW = modWinSCard.NewProc("SCardGetStatusChangeW")
)

const (
	scardScopeUser   = 0
	scardScopeSystem = 2

	scardShareExclusive = 1
	scardShareShared    = 2
	scardProtocolT0     = 1
	scardProtocolT1     = 2
	scardLeaveCard      = 0
	scardResetCard      = 1

	scardStateUnaware = 0x00000000
	scardStateChanged = 0x00000002
	scardStateEmpty   = 0x00000010
	scardStatePresent = 0x00000020
)

type scardReaderStateW struct {
	Reader       *uint16
	UserData     uintptr
	CurrentState uint32
	EventState   uint32
	AtrLen       uint32
	Atr          [36]byte
}

type scardIORequest struct {
	Protocol  uint32
	PciLength uint32
}

// uidCandidateValues generates candidate decimal and hex representations of a card UID
// to match against Active Directory's employeeID field regardless of whether it was stored
// as big-endian decimal, little-endian decimal, or hex.
func uidCandidateValues(uidBytes []byte) []string {
	if len(uidBytes) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	hexUpper := strings.ToUpper(hex.EncodeToString(uidBytes))
	add(hexUpper)
	add(strings.ToLower(hexUpper))

	// Reversed byte order hex
	rev := make([]byte, len(uidBytes))
	for i := range uidBytes {
		rev[i] = uidBytes[len(uidBytes)-1-i]
	}
	hexRev := strings.ToUpper(hex.EncodeToString(rev))
	add(hexRev)

	if len(uidBytes) == 4 {
		be := binary.BigEndian.Uint32(uidBytes)
		le := binary.LittleEndian.Uint32(uidBytes)

		add(fmt.Sprintf("%d", be))
		add(fmt.Sprintf("%010d", be))
		add(fmt.Sprintf("%d", le))
		add(fmt.Sprintf("%010d", le))
	} else if len(uidBytes) >= 7 {
		bufBE := make([]byte, 8)
		copy(bufBE[8-len(uidBytes):], uidBytes)
		be := binary.BigEndian.Uint64(bufBE)
		add(fmt.Sprintf("%d", be))

		bufLE := make([]byte, 8)
		copy(bufLE, uidBytes)
		le := binary.LittleEndian.Uint64(bufLE)
		add(fmt.Sprintf("%d", le))
	}

	return out
}

// badgeCandidateValues takes a string scanned by a Keyboard Wedge reader
// and normalizes it (decimal, trimmed leading zeros, hex, etc.) to search in AD.
func badgeCandidateValues(input string) []string {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	add(raw)
	trimmed := strings.TrimLeft(raw, "0")
	if trimmed != "" {
		add(trimmed)
	}

	if n, err := strconv.ParseUint(raw, 10, 64); err == nil {
		add(fmt.Sprintf("%010d", n))
		add(fmt.Sprintf("%08d", n))
		add(fmt.Sprintf("%06d", n))
		add(fmt.Sprintf("%X", n))
		add(fmt.Sprintf("%08X", n))
	} else if n, err := strconv.ParseUint(raw, 16, 64); err == nil {
		add(fmt.Sprintf("%d", n))
		add(fmt.Sprintf("%010d", n))
	}

	return out
}

// lookupADUserByBadge queries Active Directory via LDAP using the machine account Kerberos credentials.
// It searches for any user whose employeeID matches the badge number.
func lookupADUserByBadge(adDomain, badgeInput, ehrAttr string) (samAccountName, entraUPN, displayName, ehrUser string, err error) {
	candidates := badgeCandidateValues(badgeInput)
	if len(candidates) == 0 {
		return "", "", "", "", errors.New("empty badge input")
	}
	return searchADByCandidates(adDomain, candidates, ehrAttr)
}

func maskBadgeID(id string) string {
	s := strings.TrimSpace(id)
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "***"
	}
	return "***" + s[len(s)-4:]
}

func searchADByCandidates(adDomain string, candidates []string, ehrAttr string) (samAccountName, entraUPN, displayName, ehrUser string, err error) {
	if len(candidates) == 1 {
		logf("badge lookup: querying AD (%s) for employeeID=%s", adDomain, maskBadgeID(candidates[0]))
	} else {
		logf("badge lookup: querying AD (%s) with %d employeeID candidates", adDomain, len(candidates))
	}
	if adDomain == "" {
		return "", "", "", "", errors.New("empty domain")
	}
	host, _ := windows.UTF16PtrFromString(adDomain)
	ld, _, _ := procLdapInitW.Call(uintptr(unsafe.Pointer(host)), 389)
	if ld == 0 {
		return "", "", "", "", fmt.Errorf("ldap_initW(%s) failed", adDomain)
	}
	defer procLdapUnbind.Call(ld)

	const (
		ldapOptProtocolVersion = 0x11
		ldapOptTimelimit       = 0x04
		ldapOptSign            = 0x95
		ldapOptEncrypt         = 0x96
		ldapVersion3           = 3
		ldapAuthNegotiate      = 0x0486
		ldapScopeSubtree       = 2
	)
	ver := uint32(ldapVersion3)
	procLdapSetOptionW.Call(ld, ldapOptProtocolVersion, uintptr(unsafe.Pointer(&ver)))
	timeoutSec := uint32(5)
	procLdapSetOptionW.Call(ld, ldapOptTimelimit, uintptr(unsafe.Pointer(&timeoutSec)))
	on := uint32(1)
	if rc, _, _ := procLdapSetOptionW.Call(ld, ldapOptSign, uintptr(unsafe.Pointer(&on))); rc != 0 {
		return "", "", "", "", fmt.Errorf("ldap_set_option(SIGN) failed (rc=%d)", rc)
	}
	if rc, _, _ := procLdapSetOptionW.Call(ld, ldapOptEncrypt, uintptr(unsafe.Pointer(&on))); rc != 0 {
		return "", "", "", "", fmt.Errorf("ldap_set_option(ENCRYPT) failed (rc=%d)", rc)
	}

	// Bind using Kerberos machine account credentials (SYSTEM on domain-joined workstation)
	if rc, _, _ := procLdapBindSW.Call(ld, 0, 0, ldapAuthNegotiate); rc != 0 {
		return "", "", "", "", fmt.Errorf("AD machine bind failed (ldap rc=%d)", rc)
	}

	parts := strings.Split(adDomain, ".")
	dnParts := make([]string, 0, len(parts))
	for _, pt := range parts {
		if pt != "" {
			dnParts = append(dnParts, "DC="+pt)
		}
	}
	baseDNStr := strings.Join(dnParts, ",")
	baseDN, _ := windows.UTF16PtrFromString(baseDNStr)

	const enabledUserFilter = "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
	var filterStr string
	if len(candidates) == 1 {
		filterStr = fmt.Sprintf("(&(objectCategory=person)(objectClass=user)%s(employeeID=%s))", enabledUserFilter, ldapEscape(candidates[0]))
	} else {
		var orClauses []string
		for _, cand := range candidates {
			orClauses = append(orClauses, fmt.Sprintf("(employeeID=%s)", ldapEscape(cand)))
		}
		filterStr = fmt.Sprintf("(&(objectCategory=person)(objectClass=user)%s(|%s))", enabledUserFilter, strings.Join(orClauses, ""))
	}
	filter, _ := windows.UTF16PtrFromString(filterStr)

	attrSAM, _ := windows.UTF16PtrFromString("sAMAccountName")
	attrMail, _ := windows.UTF16PtrFromString("mail")
	attrUPN, _ := windows.UTF16PtrFromString("userPrincipalName")
	attrName, _ := windows.UTF16PtrFromString("displayName")
	var attrEHR *uint16
	attrs := []*uint16{attrSAM, attrMail, attrUPN, attrName}
	ea := strings.TrimSpace(ehrAttr)
	if ea != "" && !strings.EqualFold(ea, "sAMAccountName") {
		attrEHR, _ = windows.UTF16PtrFromString(ea)
		attrs = append(attrs, attrEHR)
	}
	attrs = append(attrs, nil)

	var msg uintptr
	rc, _, _ := procLdapSearchSW.Call(
		ld,
		uintptr(unsafe.Pointer(baseDN)),
		ldapScopeSubtree,
		uintptr(unsafe.Pointer(filter)),
		uintptr(unsafe.Pointer(&attrs[0])),
		0,
		uintptr(unsafe.Pointer(&msg)),
	)
	if msg != 0 {
		defer procLdapMsgFree.Call(msg)
	}
	if rc != 0 || msg == 0 {
		return "", "", "", "", fmt.Errorf("AD badge search failed (rc=%d)", rc)
	}

	entry, _, _ := procLdapFirstEntry.Call(ld, msg)
	if entry == 0 {
		// AD is authoritative; only fall back to local badges.json when AD has no employeeID match,
		// and verify the enrolled account is still enabled in AD.
		if sam, upn, disp, ehr, ok := lookupEnrolledBadge(candidates); ok {
			if isADAccountEnabled(ld, baseDN, sam) {
				logf("badge lookup: matched local badges.json -> %s (%s, ehr=%q)", sam, upn, ehr)
				return sam, upn, disp, ehr, nil
			}
			logf("badge lookup: ignoring enrolled badge for disabled/missing AD user %s", sam)
		}
		if len(candidates) == 1 {
			return "", "", "", "", fmt.Errorf("no user found with employeeID=%s", maskBadgeID(candidates[0]))
		}
		return "", "", "", "", fmt.Errorf("no user found matching badge (%d candidate(s))", len(candidates))
	}
	// Fail closed if multiple enabled AD accounts share the same employeeID.
	if next, _, _ := procLdapNextEntry.Call(ld, entry); next != 0 {
		return "", "", "", "", errors.New("ambiguous badge: multiple AD accounts share employeeID")
	}

	sam := ldapAttrValue(ld, entry, attrSAM)
	mail := ldapAttrValue(ld, entry, attrMail)
	upn := ldapAttrValue(ld, entry, attrUPN)
	disp := ldapAttrValue(ld, entry, attrName)
	if attrEHR != nil {
		ehrUser = strings.TrimSpace(ldapAttrValue(ld, entry, attrEHR))
	} else {
		ehrUser = sam
	}

	resolvedUPN := upn
	if mail != "" && (upn == "" || strings.HasSuffix(strings.ToLower(upn), "@"+strings.ToLower(adDomain))) {
		resolvedUPN = mail
	} else if resolvedUPN == "" {
		resolvedUPN = mail
	}
	if resolvedUPN == "" {
		resolvedUPN = sam + "@" + adDomain
	}
	if disp == "" {
		disp = sam
	}

	return sam, resolvedUPN, disp, ehrUser, nil
}

func isADAccountEnabled(ld uintptr, baseDN *uint16, sam string) bool {
	if ld == 0 || baseDN == nil || strings.TrimSpace(sam) == "" {
		return false
	}
	const ldapScopeSubtree = 2
	filterStr := fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(sAMAccountName=%s))", ldapEscape(sam))
	filter, _ := windows.UTF16PtrFromString(filterStr)
	attrSAM, _ := windows.UTF16PtrFromString("sAMAccountName")
	attrs := []*uint16{attrSAM, nil}
	var msg uintptr
	rc, _, _ := procLdapSearchSW.Call(
		ld,
		uintptr(unsafe.Pointer(baseDN)),
		ldapScopeSubtree,
		uintptr(unsafe.Pointer(filter)),
		uintptr(unsafe.Pointer(&attrs[0])),
		0,
		uintptr(unsafe.Pointer(&msg)),
	)
	if msg != 0 {
		defer procLdapMsgFree.Call(msg)
	}
	if rc != 0 || msg == 0 {
		return false
	}
	entry, _, _ := procLdapFirstEntry.Call(ld, msg)
	return entry != 0
}

// ------------------------------------------------------------ PC/SC Smart Card Reader

var badgeDebounceMu sync.Mutex
var lastBadgeScan time.Time
var badgeReaderPresent atomic.Bool

func isBadgeReaderPresent() bool {
	return badgeReaderPresent.Load()
}

// startSmartCardReader monitors Windows Smart Card readers (e.g. DT584TM integrated RFID/Mifare).
// Depending on badgeIDMode ("uid" or "desfire"), onCardScanned is invoked with either the raw card UID
// or the decrypted DESFire badge number configured in desfireCfg.
// If reading fails, onReadError (when non-nil) is invoked.
func startSmartCardReader(badgeIDMode string, desfireCfg DesfireConfig, debug bool, onCardScanned func(uid []byte, badgeNum string), onReadError func(err error, transient bool)) {
	go func() {
		for {
			runSmartCardLoop(badgeIDMode, desfireCfg, debug, onCardScanned, onReadError)
			badgeReaderPresent.Store(false)
			time.Sleep(3 * time.Second)
		}
	}()
}

func runSmartCardLoop(badgeIDMode string, desfireCfg DesfireConfig, debug bool, onCardScanned func(uid []byte, badgeNum string), onReadError func(err error, transient bool)) {
	var hCtx uintptr
	r, _, _ := procSCardEstablishCtx.Call(scardScopeSystem, 0, 0, uintptr(unsafe.Pointer(&hCtx)))
	if r != 0 || hCtx == 0 {
		r, _, _ = procSCardEstablishCtx.Call(scardScopeUser, 0, 0, uintptr(unsafe.Pointer(&hCtx)))
		if r != 0 || hCtx == 0 {
			badgeReaderPresent.Store(false)
			return
		}
	}
	defer procSCardReleaseCtx.Call(hCtx)

	for {
		var cch uint32
		r, _, _ = procSCardListReadersW.Call(hCtx, 0, 0, uintptr(unsafe.Pointer(&cch)))
		if r != 0 || cch <= 2 {
			badgeReaderPresent.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}

		buf := make([]uint16, cch)
		r, _, _ = procSCardListReadersW.Call(hCtx, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&cch)))
		if r != 0 {
			badgeReaderPresent.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}

		var readers []string
		start := 0
		for i := 0; i < len(buf); i++ {
			if buf[i] == 0 {
				if i > start {
					readers = append(readers, windows.UTF16ToString(buf[start:i]))
				}
				start = i + 1
			}
		}

		if len(readers) == 0 {
			badgeReaderPresent.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}
		badgeReaderPresent.Store(true)
		logf("smartcard readers active: %v", readers)

		states := make([]scardReaderStateW, len(readers))
		readerNamesUTF16 := make([][]uint16, len(readers))
		for i, rdr := range readers {
			readerNamesUTF16[i], _ = windows.UTF16FromString(rdr)
			states[i].Reader = &readerNamesUTF16[i][0]
			states[i].CurrentState = scardStateUnaware
		}

		procSCardGetStatusChangeW.Call(hCtx, 0, uintptr(unsafe.Pointer(&states[0])), uintptr(len(states)))
		for i := range states {
			states[i].CurrentState = states[i].EventState
		}

		const scardETimeout = 0x8010000A
		for {
			r, _, _ = procSCardGetStatusChangeW.Call(hCtx, 1000, uintptr(unsafe.Pointer(&states[0])), uintptr(len(states)))
			if uint32(r) == scardETimeout {
				continue
			}
			if r != 0 {
				break
			}

			for i := range states {
				event := states[i].EventState
				current := states[i].CurrentState

				if (event&scardStatePresent != 0) && (current&scardStatePresent == 0) {
					t0 := time.Now()
					logf("smartcard reader %s: card detected (ATR len=%d)", readers[i], states[i].AtrLen)
					uid, badgeNum, err := readCardIdentity(hCtx, states[i].Reader, badgeIDMode, desfireCfg, debug)
					if err == nil && (len(uid) > 0 || badgeNum != "") {
						elapsedMs := time.Since(t0).Milliseconds()
						badgeDebounceMu.Lock()
						now := time.Now()
						if now.Sub(lastBadgeScan) > 2*time.Second {
							lastBadgeScan = now
							badgeDebounceMu.Unlock()
							if badgeIDMode == "desfire" {
								logf("smartcard read (mode=desfire): badge=%s (%dms)", maskBadgeID(badgeNum), elapsedMs)
							} else {
								logf("smartcard read (mode=uid): UID=%s (%dms)", maskBadgeID(fmt.Sprintf("%X", uid)), elapsedMs)
							}
							go onCardScanned(uid, badgeNum)
						} else {
							badgeDebounceMu.Unlock()
							logf("smartcard scan debounced (<2s since previous scan)")
						}
					} else if err != nil {
						logf("smartcard read error (mode=%s, %dms): %v", badgeIDMode, time.Since(t0).Milliseconds(), err)
						if onReadError != nil {
							onReadError(err, isTransientCardError(err))
						}
					}
				} else if (event&scardStatePresent == 0) && (current&scardStatePresent != 0) {
					logf("smartcard reader %s: card removed", readers[i])
				}

				states[i].CurrentState = event
			}
		}
	}
}

func transmitAPDU(hCard uintptr, activeProto uint32, apdu []byte) ([]byte, error) {
	pci := scardIORequest{Protocol: activeProto, PciLength: 8}
	recv := make([]byte, 262)
	recvLen := uint32(len(recv))
	r, _, e := procSCardTransmit.Call(
		hCard,
		uintptr(unsafe.Pointer(&pci)),
		uintptr(unsafe.Pointer(&apdu[0])),
		uintptr(len(apdu)),
		0,
		uintptr(unsafe.Pointer(&recv[0])),
		uintptr(unsafe.Pointer(&recvLen)),
	)
	if r != 0 {
		return nil, fmt.Errorf("SCardTransmit failed: 0x%X (%v)", r, e)
	}
	if recvLen < 2 {
		return nil, fmt.Errorf("APDU response too short: %d bytes", recvLen)
	}
	return recv[:recvLen], nil
}

func isTransientCardError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "0x8010002F") || // SCARD_E_COMM_DATA_LOST
		strings.Contains(msg, "0x80100068") || // SCARD_W_RESET_CARD
		strings.Contains(msg, "0x80100069") || // SCARD_W_REMOVED_CARD
		strings.Contains(msg, "0x80100017") || // SCARD_E_READER_UNAVAILABLE
		strings.Contains(msg, "0x8010000B") || // SCARD_E_SHARING_VIOLATION
		strings.Contains(msg, "911C")          // interleaved APDU
}

func readCardIdentity(hCtx uintptr, readerName *uint16, badgeIDMode string, desfireCfg DesfireConfig, debug bool) ([]byte, string, error) {
	var lastErr error
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			logf("smartcard retry %d/%d after transient error: %v", attempt+1, maxAttempts, lastErr)
			time.Sleep(35 * time.Millisecond)
		}
		uid, bn, err := readCardIdentityOnce(hCtx, readerName, badgeIDMode, desfireCfg)
		if err == nil {
			return uid, bn, nil
		}
		lastErr = err
		if !isTransientCardError(err) {
			break
		}
	}
	if debug && badgeIDMode == "desfire" && !isTransientCardError(lastErr) {
		dumpUnrecognizedCard(hCtx, readerName)
	}
	return nil, "", lastErr
}

// dumpUnrecognizedCard logs the card UID and any unencrypted / publicly readable DESFire metadata
// (GetVersion, application IDs, file IDs, file settings, and plain/free-read file contents)
// when employeeID extraction fails in desfire mode.
func dumpUnrecognizedCard(hCtx uintptr, readerName *uint16) {
	var hCard uintptr
	var activeProto uint32
	r, _, _ := procSCardConnectW.Call(
		hCtx,
		uintptr(unsafe.Pointer(readerName)),
		scardShareShared,
		scardProtocolT0|scardProtocolT1,
		uintptr(unsafe.Pointer(&hCard)),
		uintptr(unsafe.Pointer(&activeProto)),
	)
	if r != 0 || hCard == 0 {
		logf("unrecognized badge dump: SCardConnectW failed (0x%X)", r)
		return
	}
	defer procSCardDisconnect.Call(hCard, scardLeaveCard)

	if tr, _, _ := procSCardBeginTransaction.Call(hCard); tr == 0 {
		defer procSCardEndTransaction.Call(hCard, scardLeaveCard)
	}

	// 1. Card UID
	if resp, err := transmitAPDU(hCard, activeProto, []byte{0xFF, 0xCA, 0x00, 0x00, 0x00}); err == nil && len(resp) >= 2 && resp[len(resp)-2] == 0x90 && resp[len(resp)-1] == 0x00 {
		logf("unrecognized badge: UID=%X", resp[:len(resp)-2])
	} else {
		logf("unrecognized badge: UID unavailable (%v)", err)
	}

	// 2. DESFire GetVersion (0x60)
	if v1, err := transmitAPDU(hCard, activeProto, []byte{0x90, 0x60, 0x00, 0x00, 0x00}); err == nil && len(v1) >= 2 && v1[len(v1)-2] == 0x91 && v1[len(v1)-1] == 0xAF {
		hw := v1[:len(v1)-2]
		var sw, prod []byte
		if v2, err2 := transmitAPDU(hCard, activeProto, []byte{0x90, 0xAF, 0x00, 0x00, 0x00}); err2 == nil && len(v2) >= 2 && v2[len(v2)-2] == 0x91 && v2[len(v2)-1] == 0xAF {
			sw = v2[:len(v2)-2]
			if v3, err3 := transmitAPDU(hCard, activeProto, []byte{0x90, 0xAF, 0x00, 0x00, 0x00}); err3 == nil && len(v3) >= 2 && v3[len(v3)-2] == 0x91 && v3[len(v3)-1] == 0x00 {
				prod = v3[:len(v3)-2]
			}
		}
		logf("unrecognized badge: DESFire GetVersion hw=%X sw=%X prod=%X", hw, sw, prod)
	} else {
		logf("unrecognized badge: not a DESFire card or GetVersion unsupported")
		return
	}

	// 3. Select Master Application (000000) & GetApplicationIDs (0x6A)
	selMaster, err := transmitAPDU(hCard, activeProto, []byte{0x90, 0x5A, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00})
	if err != nil || len(selMaster) < 2 || selMaster[len(selMaster)-2] != 0x91 || selMaster[len(selMaster)-1] != 0x00 {
		logf("unrecognized badge: SelectMasterApp failed (%X, %v)", selMaster, err)
		return
	}

	rawAIDs, err := transmitDesfireFrames(hCard, activeProto, []byte{0x90, 0x6A, 0x00, 0x00, 0x00})
	if err != nil {
		logf("unrecognized badge: GetApplicationIDs failed (%v)", err)
		return
	}
	if len(rawAIDs) == 0 {
		logf("unrecognized badge: DESFire applications=[]")
		return
	}

	var aidNames []string
	var aidRawList [][]byte
	for i := 0; i+3 <= len(rawAIDs) && len(aidNames) < 16; i += 3 {
		aidLE := rawAIDs[i : i+3]
		aidNames = append(aidNames, fmt.Sprintf("%02X%02X%02X", aidLE[2], aidLE[1], aidLE[0]))
		aidRawList = append(aidRawList, aidLE)
	}
	logf("unrecognized badge: DESFire applications=%v", aidNames)

	// 4. For each application, inspect publicly accessible File IDs, settings, and plain/free-read data
	for idx, aidLE := range aidRawList {
		aidName := aidNames[idx]
		sel, err := transmitAPDU(hCard, activeProto, []byte{0x90, 0x5A, 0x00, 0x00, 0x03, aidLE[0], aidLE[1], aidLE[2], 0x00})
		if err != nil || len(sel) < 2 || sel[len(sel)-2] != 0x91 || sel[len(sel)-1] != 0x00 {
			logf("unrecognized badge: app %s SelectApp failed (%X)", aidName, sel)
			continue
		}
		fileIDs, err := transmitDesfireFrames(hCard, activeProto, []byte{0x90, 0x6F, 0x00, 0x00, 0x00})
		if err != nil {
			logf("unrecognized badge: app %s GetFileIDs restricted/failed (%v)", aidName, err)
			continue
		}
		if len(fileIDs) == 0 {
			logf("unrecognized badge: app %s files=[]", aidName)
			continue
		}
		var fileNums []int
		for _, fid := range fileIDs {
			fileNums = append(fileNums, int(fid))
		}
		logf("unrecognized badge: app %s files=%v", aidName, fileNums)

		for fIdx, fid := range fileIDs {
			if fIdx >= 16 {
				break
			}
			fset, err := transmitDesfireFrames(hCard, activeProto, []byte{0x90, 0xF5, 0x00, 0x00, 0x01, fid, 0x00})
			if err != nil || len(fset) < 4 {
				logf("unrecognized badge: app %s file %d GetFileSettings failed (%v)", aidName, fid, err)
				continue
			}
			fileType := fset[0]
			comm := fset[1]
			ar0, ar1 := fset[2], fset[3]
			readAccess := (ar1 >> 4) & 0x0F // 0xE = Free (unauthenticated) read
			if (fileType == 0 || fileType == 1) && len(fset) >= 7 {
				fileSize := int(fset[4]) | int(fset[5])<<8 | int(fset[6])<<16
				logf("unrecognized badge: app %s file %d type=%d comm=%d access=%02X%02X size=%d", aidName, fid, fileType, comm, ar0, ar1, fileSize)
				if (comm == 0 || readAccess == 0x0E) && fileSize > 0 {
					readLen := fileSize
					if readLen > 64 {
						readLen = 64
					}
					l0, l1, l2 := byte(readLen), byte(readLen>>8), byte(readLen>>16)
					plainData, rerr := transmitDesfireFrames(hCard, activeProto, []byte{0x90, 0xBD, 0x00, 0x00, 0x07, fid, 0x00, 0x00, 0x00, l0, l1, l2, 0x00})
					if rerr == nil {
						logf("unrecognized badge: app %s file %d plain data hex=%X ascii=%q", aidName, fid, plainData, sanitizeASCII(plainData))
					}
				}
			} else {
				logf("unrecognized badge: app %s file %d type=%d comm=%d access=%02X%02X settings=%X", aidName, fid, fileType, comm, ar0, ar1, fset)
			}
		}
	}
}

func transmitDesfireFrames(hCard uintptr, activeProto uint32, apdu []byte) ([]byte, error) {
	resp, err := transmitAPDU(hCard, activeProto, apdu)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		if len(resp) < 2 {
			return nil, fmt.Errorf("short response")
		}
		sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]
		out = append(out, resp[:len(resp)-2]...)
		if sw1 == 0x91 && sw2 == 0x00 {
			return out, nil
		}
		if sw1 == 0x91 && sw2 == 0xAF {
			resp, err = transmitAPDU(hCard, activeProto, []byte{0x90, 0xAF, 0x00, 0x00, 0x00})
			if err != nil {
				return nil, err
			}
			continue
		}
		return nil, fmt.Errorf("SW=%02X%02X", sw1, sw2)
	}
}

func sanitizeASCII(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func readCardIdentityOnce(hCtx uintptr, readerName *uint16, badgeIDMode string, desfireCfg DesfireConfig) (uidOut []byte, bnOut string, retErr error) {
	var hCard uintptr
	var activeProto uint32
	const scardESharingViolation = 0x8010000B

	// Try exclusive mode first so we beat Windows Smart Card PnP / CertPropSvc without extra transaction round-trips.
	exclusive := true
	r, _, e := procSCardConnectW.Call(
		hCtx,
		uintptr(unsafe.Pointer(readerName)),
		scardShareExclusive,
		scardProtocolT0|scardProtocolT1,
		uintptr(unsafe.Pointer(&hCard)),
		uintptr(unsafe.Pointer(&activeProto)),
	)
	if uint32(r) == scardESharingViolation {
		exclusive = false
		r, _, e = procSCardConnectW.Call(
			hCtx,
			uintptr(unsafe.Pointer(readerName)),
			scardShareShared,
			scardProtocolT0|scardProtocolT1,
			uintptr(unsafe.Pointer(&hCard)),
			uintptr(unsafe.Pointer(&activeProto)),
		)
	}
	if r != 0 || hCard == 0 {
		return nil, "", fmt.Errorf("SCardConnectW failed: 0x%X (%v)", r, e)
	}
	defer procSCardDisconnect.Call(hCard, scardLeaveCard)

	if !exclusive {
		if tr, _, te := procSCardBeginTransaction.Call(hCard); tr != 0 {
			return nil, "", fmt.Errorf("SCardBeginTransaction failed: 0x%X (%v)", tr, te)
		}
		defer procSCardEndTransaction.Call(hCard, scardLeaveCard)
	}

	if badgeIDMode == "desfire" {
		cleanKey := strings.TrimSpace(strings.ReplaceAll(desfireCfg.Key, "-", ""))
		keyBytes, err := hex.DecodeString(cleanKey)
		if err != nil || len(keyBytes) != 16 {
			return nil, "", fmt.Errorf("desfire_key is missing or invalid")
		}
		defer clear(keyBytes)
		cardKey := keyBytes
		if desfireCfg.Diversify {
			uidResp, uerr := transmitAPDU(hCard, activeProto, []byte{0xFF, 0xCA, 0x00, 0x00, 0x00})
			if uerr != nil || len(uidResp) < 3 || uidResp[len(uidResp)-2] != 0x90 || uidResp[len(uidResp)-1] != 0x00 {
				return nil, "", fmt.Errorf("desfire diversification: failed to read card UID")
			}
			cardUID := uidResp[:len(uidResp)-2]
			aidHex := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(desfireCfg.AID), "0X"))
			aidBytes, aerr := hex.DecodeString(aidHex)
			if aerr != nil || len(aidBytes) != 3 {
				return nil, "", fmt.Errorf("invalid desfire_aid %q", desfireCfg.AID)
			}
			sysID, serr := parseDesfireSystemID(desfireCfg.SystemID)
			if serr != nil {
				return nil, "", fmt.Errorf("invalid desfire_system_id: %w", serr)
			}
			divInput := make([]byte, 0, len(cardUID)+3+len(sysID))
			divInput = append(divInput, cardUID...)
			divInput = append(divInput, aidBytes...)
			divInput = append(divInput, sysID...)
			derived, derr := diversifyAES128AN10922(keyBytes, divInput)
			clear(divInput)
			if derr != nil {
				return nil, "", fmt.Errorf("desfire key diversification failed: %w", derr)
			}
			defer clear(derived)
			cardKey = derived
		}
		bn, derr := readDesfireBadge(hCard, activeProto, desfireCfg, cardKey)
		if derr != nil {
			return nil, "", fmt.Errorf("desfire read failed: %w", derr)
		}
		if bn == "" {
			return nil, "", fmt.Errorf("desfire read returned empty badge number")
		}
		return nil, bn, nil
	}

	resp, err := transmitAPDU(hCard, activeProto, []byte{0xFF, 0xCA, 0x00, 0x00, 0x00})
	if err != nil {
		return nil, "", err
	}
	if sw1, sw2 := resp[len(resp)-2], resp[len(resp)-1]; sw1 != 0x90 || sw2 != 0x00 {
		return nil, "", fmt.Errorf("UID APDU status 0x%02X%02X", sw1, sw2)
	}
	uid := make([]byte, len(resp)-2)
	copy(uid, resp[:len(resp)-2])
	return uid, "", nil
}

// readDesfireBadge performs DESFire EV1 AES authentication and encrypted ReadData
// according to the configured AID, key number, file number, offset, length, and output format.
func readDesfireBadge(hCard uintptr, activeProto uint32, cfg DesfireConfig, cardKey []byte) (string, error) {
	aidHex := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(cfg.AID), "0X"))
	aidBytes, err := hex.DecodeString(aidHex)
	if err != nil || len(aidBytes) != 3 {
		return "", fmt.Errorf("invalid desfire_aid %q", cfg.AID)
	}

	// 1. SelectApp: DESFire transmits AID little-endian (LSB first).
	// If APPLICATION_NOT_FOUND (91 A0), also try the literal byte order as entered.
	aidOrder := "LE"
	sel, err := transmitAPDU(hCard, activeProto, []byte{0x90, 0x5A, 0x00, 0x00, 0x03, aidBytes[2], aidBytes[1], aidBytes[0], 0x00})
	if err != nil {
		return "", err
	}
	if len(sel) >= 2 && sel[len(sel)-2] == 0x91 && sel[len(sel)-1] == 0xA0 && (aidBytes[0] != aidBytes[2]) {
		logf("desfire SelectApp(%s LE) returned 91A0, retrying literal byte order", aidHex)
		sel2, err2 := transmitAPDU(hCard, activeProto, []byte{0x90, 0x5A, 0x00, 0x00, 0x03, aidBytes[0], aidBytes[1], aidBytes[2], 0x00})
		if err2 == nil && len(sel2) >= 2 && sel2[len(sel2)-2] == 0x91 && sel2[len(sel2)-1] == 0x00 {
			sel = sel2
			aidOrder = "BE"
		}
	}
	if len(sel) < 2 || sel[len(sel)-2] != 0x91 || sel[len(sel)-1] != 0x00 {
		return "", fmt.Errorf("SelectApp(0x%s) failed: %X", aidHex, sel)
	}
	logf("desfire SelectApp(0x%s, %s) OK (proto=%d)", aidHex, aidOrder, activeProto)

	// 2. AuthenticateAES (0xAA) with cfg.KeyNo
	c1, err := transmitAPDU(hCard, activeProto, []byte{0x90, 0xAA, 0x00, 0x00, 0x01, cfg.KeyNo, 0x00})
	if err != nil {
		return "", err
	}
	if len(c1) < 18 || c1[len(c1)-2] != 0x91 || c1[len(c1)-1] != 0xAF {
		return "", fmt.Errorf("AuthenticateAES step 1 (key %d) failed: %X", cfg.KeyNo, c1)
	}
	logf("desfire AuthenticateAES step 1 (key %d) OK -> 91AF", cfg.KeyNo)
	ekRndB := c1[:16]
	rndB, err := aesCBCDecrypt(cardKey, make([]byte, 16), ekRndB)
	if err != nil {
		return "", err
	}
	defer clear(rndB)
	rndBrot := make([]byte, 16)
	defer clear(rndBrot)
	copy(rndBrot, rndB[1:])
	rndBrot[15] = rndB[0]

	rndA := make([]byte, 16)
	defer clear(rndA)
	if _, err := rand.Read(rndA); err != nil {
		return "", err
	}
	plainAB := make([]byte, 32)
	defer clear(plainAB)
	copy(plainAB[:16], rndA)
	copy(plainAB[16:], rndBrot)
	encAB, err := aesCBCEncrypt(cardKey, ekRndB, plainAB)
	if err != nil {
		return "", err
	}
	apdu2 := make([]byte, 38)
	apdu2[0], apdu2[1], apdu2[4] = 0x90, 0xAF, 0x20
	copy(apdu2[5:37], encAB)
	c2, err := transmitAPDU(hCard, activeProto, apdu2)
	if err != nil {
		return "", err
	}
	if len(c2) < 18 || c2[len(c2)-2] != 0x91 || c2[len(c2)-1] != 0x00 {
		return "", fmt.Errorf("AuthenticateAES step 2 failed (wrong desfire_key?): %X", c2)
	}
	if err := verifyDesfireAuthStep2(cardKey, encAB[16:32], c2[:16], rndA); err != nil {
		return "", err
	}
	logf("desfire AuthenticateAES step 2 OK -> 9100 (mutual auth verified)")

	// EV1 AES Session Key: RndA[0..3] || RndB[0..3] || RndA[12..15] || RndB[12..15]
	sessionKey := make([]byte, 16)
	copy(sessionKey[0:4], rndA[0:4])
	copy(sessionKey[4:8], rndB[0:4])
	copy(sessionKey[8:12], rndA[12:16])
	copy(sessionKey[12:16], rndB[12:16])
	defer clear(sessionKey)

	// 3. ReadData (EV1 encrypted communication mode = 2)
	off0, off1, off2 := byte(cfg.Offset), byte(cfg.Offset>>8), byte(cfg.Offset>>16)
	len0, len1, len2 := byte(cfg.Length), byte(cfg.Length>>8), byte(cfg.Length>>16)
	cmdHdr := []byte{0xBD, cfg.FileNo, off0, off1, off2, len0, len1, len2}
	ivAfterCmd, err := updateDesfireCmacIV(sessionKey, make([]byte, 16), cmdHdr)
	if err != nil {
		return "", err
	}
	rresp, err := transmitAPDU(hCard, activeProto, []byte{0x90, 0xBD, 0x00, 0x00, 0x07, cfg.FileNo, off0, off1, off2, len0, len1, len2, 0x00})
	if err != nil {
		return "", err
	}
	var encData []byte
	for {
		if len(rresp) < 2 {
			return "", fmt.Errorf("ReadData short response")
		}
		sw1, sw2 := rresp[len(rresp)-2], rresp[len(rresp)-1]
		encData = append(encData, rresp[:len(rresp)-2]...)
		if sw1 == 0x91 && sw2 == 0x00 {
			break
		}
		if sw1 == 0x91 && sw2 == 0xAF {
			rresp, err = transmitAPDU(hCard, activeProto, []byte{0x90, 0xAF, 0x00, 0x00, 0x00})
			if err != nil {
				return "", err
			}
			continue
		}
		return "", fmt.Errorf("ReadData(file=%d, offset=%d, len=%d) failed: %02X%02X", cfg.FileNo, cfg.Offset, cfg.Length, sw1, sw2)
	}
	if len(encData) < 16 || len(encData)%16 != 0 {
		return "", fmt.Errorf("unexpected encrypted length %d", len(encData))
	}
	decData, err := aesCBCDecrypt(sessionKey, ivAfterCmd, encData)
	if err != nil {
		return "", err
	}
	defer clear(decData)
	payload, err := verifyDesfireReadData(decData, cfg.Length)
	if err != nil {
		return "", err
	}
	formatted, ferr := formatDesfirePayload(payload, cfg.Format, cfg.Digits)
	if ferr != nil {
		logf("desfire AID=%s file=%d offset=%d len=%d format(%s) error: %v", aidHex, cfg.FileNo, cfg.Offset, len(payload), cfg.Format, ferr)
		return "", ferr
	}
	logf("desfire AID=%s file=%d offset=%d len=%d (format=%s, digits=%d) -> %s", aidHex, cfg.FileNo, cfg.Offset, len(payload), cfg.Format, cfg.Digits, maskBadgeID(formatted))
	return formatted, nil
}

// verifyDesfireAuthStep2 decrypts the card's AuthenticateAES step 2 response
// E_K(rol(RndA, 1)) using CBC IV = encAB[16:32] and verifies it in constant time.
func verifyDesfireAuthStep2(cardKey, iv, encRndArot, rndA []byte) error {
	if len(encRndArot) != 16 || len(rndA) != 16 || len(iv) != 16 {
		return fmt.Errorf("AuthenticateAES step 2 invalid block lengths")
	}
	dec, err := aesCBCDecrypt(cardKey, iv, encRndArot)
	if err != nil {
		return err
	}
	defer clear(dec)
	want := make([]byte, 16)
	defer clear(want)
	copy(want, rndA[1:])
	want[15] = rndA[0]
	if subtle.ConstantTimeCompare(dec, want) != 1 {
		return fmt.Errorf("AuthenticateAES step 2 card verification failed (RndA mismatch)")
	}
	return nil
}

// verifyDesfireReadData validates the DESFire EV1 JAMCRC (CRC32 over payload || 0x00)
// and trailing block padding of a decrypted ReadData response.
func verifyDesfireReadData(decData []byte, dataLen uint32) ([]byte, error) {
	if dataLen == 0 {
		return nil, fmt.Errorf("desfire ReadData invalid zero length")
	}
	if uint32(len(decData)) < dataLen+4 {
		return nil, fmt.Errorf("decrypted data shorter than requested length %d + 4-byte CRC32", dataLen)
	}
	payload := decData[:dataLen]
	gotCRC := binary.LittleEndian.Uint32(decData[dataLen : dataLen+4])
	crcInput := make([]byte, dataLen+1)
	defer clear(crcInput)
	copy(crcInput, payload)
	crcInput[dataLen] = 0x00
	wantCRC := ^crc32.ChecksumIEEE(crcInput)
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("desfire ReadData CRC32 mismatch (got=0x%08X want=0x%08X)", gotCRC, wantCRC)
	}
	pad := decData[dataLen+4:]
	if len(pad) > 0 {
		start := 0
		if pad[0] == 0x80 {
			start = 1
		}
		for i := start; i < len(pad); i++ {
			if pad[i] != 0x00 {
				return nil, fmt.Errorf("desfire ReadData invalid padding")
			}
		}
	}
	out := make([]byte, dataLen)
	copy(out, payload)
	return out, nil
}

func formatDesfirePayload(payload []byte, format string, digits int) (string, error) {
	switch format {
	case "binary_be":
		var val uint64
		for _, b := range payload {
			val = (val << 8) | uint64(b)
		}
		if digits > 0 {
			return fmt.Sprintf("%0*d", digits, val), nil
		}
		return fmt.Sprintf("%d", val), nil

	case "binary_le":
		var val uint64
		for i := len(payload) - 1; i >= 0; i-- {
			val = (val << 8) | uint64(payload[i])
		}
		if digits > 0 {
			return fmt.Sprintf("%0*d", digits, val), nil
		}
		return fmt.Sprintf("%d", val), nil

	case "packed_bcd":
		var sb strings.Builder
		for _, b := range payload {
			hi, lo := (b>>4)&0x0F, b&0x0F
			if hi > 9 || lo > 9 {
				return "", fmt.Errorf("invalid packed_bcd byte 0x%02X in %X", b, payload)
			}
			sb.WriteByte('0' + hi)
			sb.WriteByte('0' + lo)
		}
		rawStr := sb.String()
		if digits > 0 {
			if len(rawStr) < digits {
				return strings.Repeat("0", digits-len(rawStr)) + rawStr, nil
			}
			return rawStr, nil
		}
		trimmed := strings.TrimLeft(rawStr, "0")
		if trimmed == "" && rawStr != "" {
			return "0", nil
		}
		return trimmed, nil

	case "ascii", "":
		rawStr := strings.TrimRight(string(payload), "\x00 ")
		if digits > 0 {
			if len(rawStr) < digits {
				return strings.Repeat("0", digits-len(rawStr)) + rawStr, nil
			}
			return rawStr, nil
		}
		trimmed := strings.TrimLeft(rawStr, "0")
		if trimmed == "" && rawStr != "" {
			return "0", nil
		}
		return trimmed, nil

	default:
		return "", fmt.Errorf("unsupported desfire_format %q", format)
	}
}

func aesCBCEncrypt(key, iv, data []byte) ([]byte, error) {
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("invalid CBC IV length %d", len(iv))
	}
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid CBC plaintext length %d", len(data))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

func aesCBCDecrypt(key, iv, data []byte) ([]byte, error) {
	if len(iv) != aes.BlockSize {
		return nil, fmt.Errorf("invalid CBC IV length %d", len(iv))
	}
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid CBC ciphertext length %d", len(data))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	return out, nil
}

func cmacShiftLeft(b []byte) []byte {
	r := make([]byte, 16)
	for i := 0; i < 16; i++ {
		next := byte(0)
		if i < 15 {
			next = b[i+1] >> 7
		}
		r[i] = (b[i] << 1) | next
	}
	if (b[0] & 0x80) != 0 {
		r[15] ^= 0x87
	}
	return r
}

func updateDesfireCmacIV(sessionKey, currentIV, data []byte) ([]byte, error) {
	z := make([]byte, 16)
	k0, err := aesCBCEncrypt(sessionKey, z, z)
	if err != nil {
		return nil, err
	}
	k1 := cmacShiftLeft(k0)
	k2 := cmacShiftLeft(k1)
	nBlocks := (len(data) + 15) / 16
	if nBlocks == 0 {
		nBlocks = 1
	}
	complete := len(data) > 0 && len(data)%16 == 0
	padded := make([]byte, nBlocks*16)
	copy(padded, data)
	if !complete {
		padded[len(data)] = 0x80
		for i := 0; i < 16; i++ {
			padded[(nBlocks-1)*16+i] ^= k2[i]
		}
	} else {
		for i := 0; i < 16; i++ {
			padded[(nBlocks-1)*16+i] ^= k1[i]
		}
	}
	enc, err := aesCBCEncrypt(sessionKey, currentIV, padded)
	if err != nil {
		return nil, err
	}
	return enc[len(enc)-16:], nil
}

// parseDesfireSystemID parses an optional AN10922 system identifier from either
// "hex:<hex-bytes>" or literal UTF-8 text (maximum 21 bytes so UID+AID+SystemID <= 31).
func parseDesfireSystemID(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	var out []byte
	if strings.HasPrefix(strings.ToLower(s), "hex:") {
		b, err := hex.DecodeString(strings.TrimSpace(s[4:]))
		if err != nil {
			return nil, err
		}
		out = b
	} else {
		out = []byte(s)
	}
	if len(out) > 21 {
		return nil, fmt.Errorf("system ID too long (%d bytes, max 21)", len(out))
	}
	return out, nil
}

// diversifyAES128AN10922 derives a per-card 16-byte AES-128 key from masterKey
// and divInput (1..31 bytes, typically UID || AID || SystemID) per NXP AN10922
// Section 2.2.1 (CMAC over 0x01 || divInput with K1/K2 subkeys).
func diversifyAES128AN10922(masterKey, divInput []byte) ([]byte, error) {
	if len(masterKey) != 16 {
		return nil, fmt.Errorf("master key must be 16 bytes, got %d", len(masterKey))
	}
	if len(divInput) == 0 || len(divInput) > 31 {
		return nil, fmt.Errorf("diversification input must be 1..31 bytes, got %d", len(divInput))
	}
	z := make([]byte, 16)
	k0, err := aesCBCEncrypt(masterKey, z, z)
	if err != nil {
		return nil, err
	}
	defer clear(k0)
	k1 := cmacShiftLeft(k0)
	defer clear(k1)
	k2 := cmacShiftLeft(k1)
	defer clear(k2)

	d := make([]byte, 32)
	defer clear(d)
	d[0] = 0x01
	copy(d[1:], divInput)
	sub := k1
	if len(divInput) < 31 {
		d[1+len(divInput)] = 0x80
		sub = k2
	}
	for i := 0; i < 16; i++ {
		d[16+i] ^= sub[i]
	}
	enc, err := aesCBCEncrypt(masterKey, z, d)
	if err != nil {
		return nil, err
	}
	defer clear(enc)
	out := make([]byte, 16)
	copy(out, enc[16:32])
	return out, nil
}

// ------------------------------------------------------------ Shift Credential Cache

type shiftCredential struct {
	sam         string
	upn         string
	displayName string
	ehrUser     string
	password    string // populated only on transient return from getShiftCredential
	encPassword []byte // AES-256-GCM encrypted password stored at rest in memory
	expiresAt   time.Time
}

var (
	shiftMu    sync.Mutex
	shiftStore = make(map[string]shiftCredential) // key: lowercase samAccountName
	shiftKey   [32]byte
	shiftOnce  sync.Once
)

func initShiftKey() {
	shiftOnce.Do(func() {
		if _, err := rand.Read(shiftKey[:]); err != nil {
			panic(err)
		}
	})
}

func encryptShiftBytes(plain string) ([]byte, error) {
	initShiftKey()
	block, err := aes.NewCipher(shiftKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plain), nil), nil
}

func decryptShiftBytes(ct []byte) (string, error) {
	initShiftKey()
	block, err := aes.NewCipher(shiftKey[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(ct) < ns {
		return "", errors.New("ciphertext too short")
	}
	pt, err := gcm.Open(nil, ct[:ns], ct[ns:], nil)
	if err != nil {
		return "", err
	}
	s := string(pt)
	clear(pt)
	return s, nil
}

func getShiftCredential(sam string) (shiftCredential, bool) {
	shiftMu.Lock()
	defer shiftMu.Unlock()
	now := time.Now()
	for k, v := range shiftStore {
		if now.After(v.expiresAt) {
			clear(v.encPassword)
			delete(shiftStore, k)
		}
	}
	key := strings.ToLower(sam)
	c, ok := shiftStore[key]
	if !ok {
		return shiftCredential{}, false
	}
	pw, err := decryptShiftBytes(c.encPassword)
	if err != nil || pw == "" {
		clear(c.encPassword)
		delete(shiftStore, key)
		return shiftCredential{}, false
	}
	return shiftCredential{
		sam:         c.sam,
		upn:         c.upn,
		displayName: c.displayName,
		ehrUser:     c.ehrUser,
		password:    pw,
		expiresAt:   c.expiresAt,
	}, true
}

func saveShiftCredential(sam, upn, disp, ehrUser, password string) {
	saveShiftCredentialWithTTL(sam, upn, disp, ehrUser, password, 12*time.Hour)
}

func saveShiftCredentialWithTTL(sam, upn, disp, ehrUser, password string, ttl time.Duration) {
	if sam == "" || password == "" {
		return
	}
	if ttl <= 0 {
		logf("shift credential cache disabled (shift_ttl=%s); not caching credentials for %s", ttl, sam)
		return
	}
	enc, err := encryptShiftBytes(password)
	if err != nil {
		return
	}
	shiftMu.Lock()
	defer shiftMu.Unlock()
	key := strings.ToLower(sam)
	if old, ok := shiftStore[key]; ok {
		clear(old.encPassword)
	}
	shiftStore[key] = shiftCredential{
		sam:         sam,
		upn:         upn,
		displayName: disp,
		ehrUser:     ehrUser,
		encPassword: enc,
		expiresAt:   time.Now().Add(ttl),
	}
	logf("cached shift credentials for %s (%s, ehr=%q, valid for %s)", sam, upn, ehrUser, ttl)
}

func clearShiftCredential(sam string) {
	shiftMu.Lock()
	defer shiftMu.Unlock()
	if sam == "" {
		for k, v := range shiftStore {
			clear(v.encPassword)
			delete(shiftStore, k)
		}
	} else {
		key := strings.ToLower(sam)
		if v, ok := shiftStore[key]; ok {
			clear(v.encPassword)
			delete(shiftStore, key)
		}
	}
}

// ------------------------------------------------------------ Enrolled Badge UID Store

type enrolledBadge struct {
	SAM         string `json:"sam"`
	UPN         string `json:"upn"`
	DisplayName string `json:"display_name"`
	EHRUser     string `json:"ehr_user,omitempty"`
	UpdatedAt   string `json:"updated_at"`
}

var enrollMu sync.Mutex

func enrolledBadgeStorePath() string {
	return filepath.Join(programData(), "badges.json")
}

func loadEnrolledBadgesLocked() map[string]enrolledBadge {
	out := make(map[string]enrolledBadge)
	b, err := os.ReadFile(enrolledBadgeStorePath())
	if err != nil {
		return out
	}
	_ = json.Unmarshal(b, &out)

	// Self-healing deduplication & 12-hour expiration pruning for badges.json:
	// - Remove entries older than 12 hours (or with invalid timestamps)
	// - Ensure no user (SAM) appears more than once (keeping the newest entry)
	firstKeyBySAM := make(map[string]string)
	firstTimeBySAM := make(map[string]time.Time)
	dirty := false
	now := time.Now()
	for k, v := range out {
		samKey := strings.ToLower(strings.TrimSpace(v.SAM))
		t, err := time.Parse(time.RFC3339, v.UpdatedAt)
		if samKey == "" || err != nil || now.Sub(t) > 12*time.Hour {
			delete(out, k)
			dirty = true
			continue
		}
		if prevKey, exists := firstKeyBySAM[samKey]; exists {
			dirty = true
			if t.After(firstTimeBySAM[samKey]) {
				delete(out, prevKey)
				firstKeyBySAM[samKey] = k
				firstTimeBySAM[samKey] = t
			} else {
				delete(out, k)
			}
		} else {
			firstKeyBySAM[samKey] = k
			firstTimeBySAM[samKey] = t
		}
	}
	if dirty {
		if cleanBytes, err := json.MarshalIndent(out, "", "  "); err == nil {
			_ = os.WriteFile(enrolledBadgeStorePath(), cleanBytes, 0o600)
			logf("cleaned expired/duplicate entries from badges.json")
		}
	}
	return out
}

func pruneEnrolledBadges() {
	enrollMu.Lock()
	defer enrollMu.Unlock()
	_ = loadEnrolledBadgesLocked()
}

func lookupEnrolledBadge(candidates []string) (sam, upn, disp, ehrUser string, ok bool) {
	enrollMu.Lock()
	defer enrollMu.Unlock()
	m := loadEnrolledBadgesLocked()
	for _, c := range candidates {
		k := strings.ToUpper(strings.TrimSpace(c))
		if e, found := m[k]; found && e.SAM != "" {
			dispName := e.DisplayName
			if dispName == "" {
				dispName = e.SAM
			}
			return e.SAM, e.UPN, dispName, e.EHRUser, true
		}
	}
	return "", "", "", "", false
}

func saveEnrolledBadge(badgeUID, sam, upn, disp, ehrUser string) {
	key := strings.ToUpper(strings.TrimSpace(badgeUID))
	if key == "" || sam == "" {
		return
	}
	if disp == "" {
		disp = sam
	}
	enrollMu.Lock()
	defer enrollMu.Unlock()
	m := loadEnrolledBadgesLocked()
	// Enforce 1-to-1 mapping: remove any previous badge UID registered to this same SAM
	for k, v := range m {
		if k != key && strings.EqualFold(v.SAM, sam) {
			delete(m, k)
		}
	}
	m[key] = enrolledBadge{
		SAM:         sam,
		UPN:         upn,
		DisplayName: disp,
		EHRUser:     ehrUser,
		UpdatedAt:   time.Now().Format(time.RFC3339),
	}
	_ = os.MkdirAll(programData(), 0o750)
	if b, err := json.MarshalIndent(m, "", "  "); err == nil {
		_ = os.WriteFile(enrolledBadgeStorePath(), b, 0o600)
		logf("enrolled badge UID %s -> %s (%s, ehr=%q)", maskBadgeID(key), sam, upn, ehrUser)
	}
}
