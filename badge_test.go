//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestVerifyDesfireAuthStep2(t *testing.T) {
	cardKey := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE}
	wrongKey := []byte{0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00}
	iv := []byte{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF}
	rndA := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00}

	rndArot := append(append([]byte(nil), rndA[1:]...), rndA[0])
	validC2, err := aesCBCEncrypt(cardKey, iv, rndArot)
	if err != nil {
		t.Fatalf("aesCBCEncrypt: %v", err)
	}

	if err := verifyDesfireAuthStep2(cardKey, iv, validC2, rndA); err != nil {
		t.Fatalf("expected valid step 2 to pass, got: %v", err)
	}

	// Wrong key must fail
	if err := verifyDesfireAuthStep2(wrongKey, iv, validC2, rndA); err == nil {
		t.Fatal("expected wrong card key to fail verification")
	}

	// Tampered ciphertext must fail
	tampered := append([]byte(nil), validC2...)
	tampered[0] ^= 0x01
	if err := verifyDesfireAuthStep2(cardKey, iv, tampered, rndA); err == nil {
		t.Fatal("expected tampered c2 to fail verification")
	}

	// Wrong IV (e.g., zero IV) must fail
	if err := verifyDesfireAuthStep2(cardKey, make([]byte, 16), validC2, rndA); err == nil {
		t.Fatal("expected zero IV to fail verification")
	}
}

func TestVerifyDesfireReadData(t *testing.T) {
	payload := []byte{0x00, 0x0E, 0xDF}
	crcInput := append(append([]byte(nil), payload...), 0x00)
	wantCRC := ^crc32.ChecksumIEEE(crcInput)

	makeBlock := func(pad []byte) []byte {
		buf := make([]byte, 16)
		copy(buf, payload)
		binary.LittleEndian.PutUint32(buf[len(payload):len(payload)+4], wantCRC)
		copy(buf[len(payload)+4:], pad)
		return buf
	}

	// 1. Standard fixed-length zero padding
	got, err := verifyDesfireReadData(makeBlock(make([]byte, 9)), uint32(len(payload)))
	if err != nil {
		t.Fatalf("zero-padded ReadData failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %X want %X", got, payload)
	}

	// 2. ISO/IEC 9797-1 Method 2 padding (0x80 followed by 0x00)
	isoPad := make([]byte, 9)
	isoPad[0] = 0x80
	got, err = verifyDesfireReadData(makeBlock(isoPad), uint32(len(payload)))
	if err != nil {
		t.Fatalf("0x80-padded ReadData failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %X want %X", got, payload)
	}

	// 3. Flipped payload byte must fail CRC32
	badPayload := makeBlock(make([]byte, 9))
	badPayload[1] ^= 0x04
	if _, err := verifyDesfireReadData(badPayload, uint32(len(payload))); err == nil {
		t.Fatal("expected flipped payload byte to fail CRC32")
	}

	// 4. Corrupted padding must fail
	badPad := make([]byte, 9)
	badPad[3] = 0x01
	if _, err := verifyDesfireReadData(makeBlock(badPad), uint32(len(payload))); err == nil {
		t.Fatal("expected non-zero trailing padding to fail")
	}

	// 5. Truncated buffer must fail
	if _, err := verifyDesfireReadData(payload, uint32(len(payload))); err == nil {
		t.Fatal("expected truncated buffer without CRC32 to fail")
	}
}

func TestLoadEnrolledBadgesLockedKeepsNewestAndPrunesExpired(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ProgramData", tmp)
	if err := os.MkdirAll(filepath.Join(tmp, "cow-fus"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	now := time.Now()
	entries := map[string]enrolledBadge{
		"OLD_DUP": {
			SAM:         "nurse1",
			UPN:         "nurse1@azo.lan",
			DisplayName: "Nurse One",
			UpdatedAt:   now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
		"NEW_DUP": {
			SAM:         "nurse1",
			UPN:         "nurse1@azo.lan",
			DisplayName: "Nurse One",
			UpdatedAt:   now.Add(-5 * time.Minute).Format(time.RFC3339),
		},
		"EXPIRED": {
			SAM:         "nurse2",
			UPN:         "nurse2@azo.lan",
			DisplayName: "Nurse Two",
			UpdatedAt:   now.Add(-13 * time.Hour).Format(time.RFC3339),
		},
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(enrolledBadgeStorePath(), raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	enrollMu.Lock()
	loaded := loadEnrolledBadgesLocked()
	enrollMu.Unlock()

	if _, ok := loaded["EXPIRED"]; ok {
		t.Fatal("expected expired entry to be pruned")
	}
	if _, ok := loaded["OLD_DUP"]; ok {
		t.Fatal("expected older duplicate entry to be removed")
	}
	if got, ok := loaded["NEW_DUP"]; !ok || got.SAM != "nurse1" {
		t.Fatalf("expected newest duplicate entry NEW_DUP to be retained, got %#v", loaded)
	}
}

func TestFormatDesfirePayload(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		format  string
		digits  int
		want    string
		wantErr bool
	}{
		{"binary_be padded", []byte{0x00, 0x0E, 0xDF}, "binary_be", 6, "003807", false},
		{"binary_be unpadded", []byte{0x00, 0x0E, 0xDF}, "binary_be", 0, "3807", false},
		{"binary_le padded", []byte{0xDF, 0x0E, 0x00}, "binary_le", 6, "003807", false},
		{"packed_bcd valid padded", []byte{0x01, 0x23}, "packed_bcd", 6, "000123", false},
		{"packed_bcd valid trimmed", []byte{0x00, 0x23}, "packed_bcd", 0, "23", false},
		{"packed_bcd all zeros", []byte{0x00, 0x00}, "packed_bcd", 0, "0", false},
		{"packed_bcd invalid nibble", []byte{0x0A, 0x23}, "packed_bcd", 0, "", true},
		{"ascii padded", []byte("42\x00 "), "ascii", 5, "00042", false},
		{"ascii all zeros", []byte("000"), "ascii", 0, "0", false},
		{"empty format defaults to ascii", []byte("007"), "", 0, "7", false},
		{"unsupported format", []byte{0x01}, "bogus", 0, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := formatDesfirePayload(tc.payload, tc.format, tc.digits)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUIDCandidateValues(t *testing.T) {
	if got := uidCandidateValues(nil); got != nil {
		t.Fatalf("empty UID = %v, want nil", got)
	}
	got4 := uidCandidateValues([]byte{0x01, 0x02, 0x03, 0x04})
	want4 := []string{"01020304", "04030201", "16909060", "0016909060", "67305985", "0067305985"}
	if !reflect.DeepEqual(got4, want4) {
		t.Fatalf("4-byte UID = %v, want %v", got4, want4)
	}
	got7 := uidCandidateValues([]byte{0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66})
	if len(got7) < 4 || got7[0] != "04112233445566" || got7[1] != "66554433221104" {
		t.Fatalf("unexpected 7-byte UID candidates: %v", got7)
	}
}

func TestBadgeCandidateValues(t *testing.T) {
	if got := badgeCandidateValues("   "); got != nil {
		t.Fatalf("empty badge = %v, want nil", got)
	}
	dec := badgeCandidateValues("0042")
	for _, want := range []string{"0042", "42", "0000000042", "00000042", "000042", "2A", "0000002A"} {
		found := false
		for _, g := range dec {
			if g == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("decimal candidates %v missing %q", dec, want)
		}
	}
	hexCands := badgeCandidateValues("DEAD")
	found := false
	for _, g := range hexCands {
		if g == "57005" {
			found = true
		}
	}
	if !found {
		t.Fatalf("hex candidates %v missing decimal 57005", hexCands)
	}
}

func TestIsTransientCardError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"comm lost", errString("SCardTransmit: 0x8010002F"), true},
		{"reset card", errString("SCardTransmit: 0x80100068"), true},
		{"removed card", errString("SCardTransmit: 0x80100069"), true},
		{"interleaved apdu", errString("ReadData failed: 911C"), true},
		{"auth fail", errString("AuthenticateAES step 2 failed"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientCardError(tc.err); got != tc.want {
				t.Fatalf("isTransientCardError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestSanitizeASCII(t *testing.T) {
	in := []byte{0x00, 'A', 'z', 0x1F, ' ', '~', 0x7F, 0xFF}
	want := ".Az. ~.."
	if got := sanitizeASCII(in); got != want {
		t.Fatalf("sanitizeASCII = %q, want %q", got, want)
	}
}

func TestUpdateDesfireCmacIV(t *testing.T) {
	// NIST SP 800-38B AES-128 CMAC test vectors
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	msg16, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172a")
	msg40, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411")

	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"empty", nil, "bb1d6929e95937287fa37d129b756746"},
		{"16 bytes complete", msg16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{"40 bytes partial", msg40, "dfa66747de9ae63030ca32611497c827"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := updateDesfireCmacIV(key, make([]byte, 16), tc.data)
			if err != nil {
				t.Fatalf("updateDesfireCmacIV: %v", err)
			}
			if gotHex := hex.EncodeToString(got); gotHex != tc.want {
				t.Fatalf("got %s, want %s", gotHex, tc.want)
			}
		})
	}
}

func TestShiftCredentialCache(t *testing.T) {
	clearShiftCredential("")
	t.Cleanup(func() { clearShiftCredential("") })

	saveShiftCredential("Nurse1", "nurse1@azo.lan", "Nurse One", "n1", "pw1")
	c, ok := getShiftCredential("NURSE1")
	if !ok || c.password != "pw1" || c.ehrUser != "n1" {
		t.Fatalf("getShiftCredential failed: ok=%v c=%+v", ok, c)
	}

	// Overwrite updates password
	saveShiftCredential("nurse1", "nurse1@azo.lan", "Nurse One", "n1b", "pw2")
	c, ok = getShiftCredential("nurse1")
	if !ok || c.password != "pw2" || c.ehrUser != "n1b" {
		t.Fatalf("overwrite failed: ok=%v c=%+v", ok, c)
	}

	// Expired entry is pruned
	shiftMu.Lock()
	entry := shiftStore["nurse1"]
	entry.expiresAt = time.Now().Add(-time.Minute)
	shiftStore["nurse1"] = entry
	shiftMu.Unlock()
	if _, ok := getShiftCredential("nurse1"); ok {
		t.Fatal("expected expired shift credential to be pruned")
	}

	// Single-user clear leaves others intact; clear("") removes all
	saveShiftCredential("nurseA", "a@azo.lan", "A", "ea", "pa")
	saveShiftCredential("nurseB", "b@azo.lan", "B", "eb", "pb")
	clearShiftCredential("NURSEA")
	if _, ok := getShiftCredential("nurseA"); ok {
		t.Fatal("nurseA should be cleared")
	}
	if _, ok := getShiftCredential("nurseB"); !ok {
		t.Fatal("nurseB should remain cached")
	}
	clearShiftCredential("")
	if _, ok := getShiftCredential("nurseB"); ok {
		t.Fatal("clear all should remove nurseB")
	}
}

func TestSaveAndLookupEnrolledBadge(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())

	saveEnrolledBadge("uid1", "nurse1", "nurse1@azo.lan", "", "n1")
	sam, upn, disp, ehr, ok := lookupEnrolledBadge([]string{"UID1"})
	if !ok || sam != "nurse1" || upn != "nurse1@azo.lan" || disp != "nurse1" || ehr != "n1" {
		t.Fatalf("lookup failed: ok=%v sam=%q upn=%q disp=%q ehr=%q", ok, sam, upn, disp, ehr)
	}

	// Re-enrolling same SAM under a new UID removes old UID (1-to-1)
	saveEnrolledBadge("uid2", "NURSE1", "nurse1@azo.lan", "Nurse One", "n1")
	if _, _, _, _, ok := lookupEnrolledBadge([]string{"UID1"}); ok {
		t.Fatal("old UID1 should have been replaced by UID2")
	}
	sam, _, disp, _, ok = lookupEnrolledBadge([]string{"UID2"})
	if !ok || sam != "NURSE1" || disp != "Nurse One" {
		t.Fatalf("new UID2 lookup failed: ok=%v sam=%q disp=%q", ok, sam, disp)
	}
}

func TestMaskBadgeID(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"123", "***"},
		{"1234", "***"},
		{"AABBCCDD", "***CCDD"},
	}
	for _, tc := range tests {
		if got := maskBadgeID(tc.in); got != tc.want {
			t.Fatalf("maskBadgeID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDiversifyAES128AN10922(t *testing.T) {
	masterKey, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF")
	divInput, _ := hex.DecodeString("04782E21801D803042F54E585020416275")
	got, err := diversifyAES128AN10922(masterKey, divInput)
	if err != nil {
		t.Fatalf("diversifyAES128AN10922: %v", err)
	}
	const wantHex = "A8DD63A3B89D54B37CA802473FDA9175"
	if strings.ToUpper(hex.EncodeToString(got)) != wantHex {
		t.Fatalf("got %X, want %s", got, wantHex)
	}

	// Exact 31-byte diversification input exercises the unpadded K1 subkey branch.
	full := make([]byte, 31)
	for i := range full {
		full[i] = byte(i + 1)
	}
	gotFull, err := diversifyAES128AN10922(masterKey, full)
	if err != nil || len(gotFull) != 16 {
		t.Fatalf("31-byte AN10922 failed: len=%d err=%v", len(gotFull), err)
	}

	if _, err := diversifyAES128AN10922(masterKey[:8], divInput); err == nil {
		t.Fatal("expected error for short master key")
	}
	if _, err := diversifyAES128AN10922(masterKey, nil); err == nil {
		t.Fatal("expected error for empty divInput")
	}
	if _, err := diversifyAES128AN10922(masterKey, make([]byte, 32)); err == nil {
		t.Fatal("expected error for oversized divInput")
	}
	if b, err := parseDesfireSystemID("hex:4E5850"); err != nil || hex.EncodeToString(b) != "4e5850" {
		t.Fatalf("parseDesfireSystemID hex failed: %X err=%v", b, err)
	}
	if b, err := parseDesfireSystemID("HOSP"); err != nil || string(b) != "HOSP" {
		t.Fatalf("parseDesfireSystemID text failed: %q err=%v", string(b), err)
	}
	if _, err := parseDesfireSystemID(strings.Repeat("A", 22)); err == nil {
		t.Fatal("expected error for oversized system ID")
	}
}

func TestShiftCredentialDisabledWhenTTLZero(t *testing.T) {
	clearShiftCredential("")
	saveShiftCredentialWithTTL("nocache", "nocache@azo.lan", "No Cache", "nc", "secret", 0)
	if _, ok := getShiftCredential("nocache"); ok {
		t.Fatal("expected zero shift_ttl to skip caching credentials")
	}
}

func TestAESCBCLengthGuards(t *testing.T) {
	key := make([]byte, 16)
	iv := make([]byte, 16)
	block := make([]byte, 16)
	if _, err := aesCBCEncrypt(key, make([]byte, 8), block); err == nil {
		t.Fatal("expected encrypt error on short IV")
	}
	if _, err := aesCBCEncrypt(key, iv, make([]byte, 10)); err == nil {
		t.Fatal("expected encrypt error on non-block plaintext")
	}
	if _, err := aesCBCDecrypt(key, make([]byte, 8), block); err == nil {
		t.Fatal("expected decrypt error on short IV")
	}
	if _, err := aesCBCDecrypt(key, iv, nil); err == nil {
		t.Fatal("expected decrypt error on empty ciphertext")
	}
}
