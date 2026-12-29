//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"cow-fus/internal/ehr"
)

type state int

const (
	stBoot state = iota
	stReady
	stActive
	stLocked
	stResetting
)

func (s state) String() string {
	return [...]string{"BOOT", "READY", "ACTIVE", "LOCKED", "RESETTING"}[s]
}

type event struct {
	kind    string // auth | explorer | lockbtn | signout | session
	sub     string // canonical identity (UPN / sub)
	adUser  string // AD sAMAccountName for azo.lan (e.g. pietlamm)
	ehrUser string // EHR username from configured AD extensionAttribute (e.g. plamme3)
	pass    string
	sid     string
	flow    string
	et      uint32 // session change event type
}

type DesfireConfig struct {
	Key       string // 16-byte AES key (32 hex chars; master key when Diversify=true)
	AID       string // 3-byte hex Application ID (e.g. "EE0003" or "F55000")
	KeyNo     uint8  // Key number inside the application (default: 1)
	FileNo    uint8  // File number to read (default: 1)
	Offset    uint32 // Byte offset inside the file (default: 0)
	Length    uint32 // Number of bytes to read (default: 3)
	Format    string // "binary_be" | "binary_le" | "packed_bcd" | "ascii"
	Digits    int    // Zero-pad output to N digits (0 = strip leading zeros)
	Diversify bool   // Derive per-card AES-128 key via NXP AN10922 (M = UID || AID || SystemID)
	SystemID  string // Optional AN10922 system identifier (UTF-8 or "hex:<bytes>")
}

type Config struct {
	Addr          string
	App           string // fat client EHR executable (started on winsta0\Default)
	Browser       string
	Domain        string // default AD domain (e.g. azo.lan)
	Share         string // path or UNC share opened by explorer.exe
	ShareShared   string // e.g. \\filesrvr1\Gedeeld (mapped to G:)
	SharePersonal string // e.g. \\filesrvr1\personal\{username} (mapped to U:)
	IntranetURL   string // Optional intranet link shown on /app
	AuthAllowlist string // Optional comma-separated extra domains for --auth-server-allowlist
	TenantID       string // Entra ID Directory (tenant) ID
	ClientID       string // Entra ID Application (client) ID
	SSOEHR         bool   // Enable automated EHR SSO login/logout (see ehr_type)
	EHRADAttribute string // AD attribute holding the EHR username (e.g. extensionAttribute1)
	EHR            ehr.Config
	BadgeIDMode    string // "uid" (card UID) or "desfire" (encrypted DESFire data via desfire_key)
	Desfire       DesfireConfig
	Windowed      bool
	Debug         bool          // show live scrollable debug log panel on login and menu screens
	T1            time.Duration // idle -> lock screen
	T2            time.Duration // locked this long -> full reset
	CloseGrace      time.Duration // how long the app gets to exit cleanly
	ProfileRoot     string
	LockUser        string        // Optional dedicated local Windows account for CowLock browser
	LockPassword    string        // Password for LockUser (DPAPI-protected in cow-fus.toml)
	LockProfileRoot string        // Profile root for LockUser (isolated from kiosk account)
	ShiftTTL        time.Duration // Shift credential cache TTL (0 = disable cache)
}

type browser struct {
	job         *Job
	profile     string
	profileRoot string
}

type Machine struct {
	cfg Config
	sp  *Spawner
	hub *hub
	idp *idp
	ev  chan event
	ctx context.Context
	exe string

	st                                            state
	owner, ownerAD, ownerEHR, ownerPass, ownerSID string
	screen                              *browser // login / lock screen, on the lock desktop
	work                                *browser // work browser, on the default desktop
	appJob, explorerJob, helperJob      *Job

	lockedAt, helperStarted, activeSince time.Time
	reopenCount                          int
}

type logEntry struct {
	Seq  int64  `json:"seq"`
	Time string `json:"time"`
	Msg  string `json:"msg"`
}

const maxLogEntries = 300

var (
	logBufMu sync.Mutex
	logBuf   []logEntry
	logSeq   int64
)

func logf(f string, a ...any) {
	msg := strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf(f, a...))
	log.Print(msg)
	logBufMu.Lock()
	logSeq++
	logBuf = append(logBuf, logEntry{
		Seq:  logSeq,
		Time: time.Now().Format("15:04:05.000"),
		Msg:  msg,
	})
	if len(logBuf) > maxLogEntries {
		logBuf = logBuf[len(logBuf)-maxLogEntries:]
	}
	logBufMu.Unlock()
}

func clearLogBuf() {
	logBufMu.Lock()
	logBuf = nil
	logBufMu.Unlock()
}

func getRecentLogs(since int64) []logEntry {
	logBufMu.Lock()
	defer logBufMu.Unlock()
	if since <= 0 {
		out := make([]logEntry, len(logBuf))
		copy(out, logBuf)
		return out
	}
	var out []logEntry
	for _, e := range logBuf {
		if e.Seq > since {
			out = append(out, e)
		}
	}
	return out
}

func (m *Machine) Post(e event) {
	select {
	case m.ev <- e:
	default:
		logf("event queue full, dropped %s", e.kind)
	}
}

// ------------------------------------------------------------------ main loop

func (m *Machine) Run(ctx context.Context) {
	m.ctx = ctx
	m.exe, _ = os.Executable()
	m.st = stBoot
	if !m.bringUpHelper() {
		return
	}
	m.reset("startup")
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			m.shutdown()
			return
		case e := <-m.ev:
			m.handle(e)
		case <-tick.C:
			m.onTick()
		}
	}
}

func (m *Machine) setState(s state) {
	logf("STATE %s -> %s (owner=%q)", m.st, s, m.owner)
	m.st = s
	if s == stActive {
		m.setSystemKioskPolicies(false) // Allow Task Manager and CAD options for nurse
	} else if s == stReady || s == stLocked || s == stResetting {
		m.setSystemKioskPolicies(true) // Block Task Manager and CAD options on login/lock screen
	}
}

func (m *Machine) handle(e event) {
	switch e.kind {
	case "auth":
		m.onAuth(e)
	case "explorer":
		if m.st == stActive && (e.sub == "" || e.sub == m.owner) {
			m.startExplorer()
		}
	case "lockbtn":
		if m.st == stActive && (e.sub == "" || e.sub == m.owner) {
			reason := "lock button"
			if e.sub == "" {
				reason = "Win+L hotkey"
			}
			m.lock(reason)
		}
	case "badge_unknown":
		if m.st == stActive {
			logf("unknown badge tap (%s) ignored while session is active", maskBadgeID(e.sub))
			m.idp.setBadgeIndicator("fail")
			return
		}
		if m.st == stReady || m.st == stLocked {
			m.idp.setPendingEnrollBadge(e.sub)
		}
	case "badge_prompt":
		if m.st == stActive {
			if m.isSameOwner(e.sub, e.adUser) {
				m.lock("badge tap by owner " + e.adUser)
			} else {
				m.resetForUserSwitch("badge tap by other user " + e.adUser)
			}
		} else if m.st == stLocked && !m.isSameOwner(e.sub, e.adUser) {
			m.resetBackgroundForUserSwitch("badge tap by other user " + e.adUser)
		}
	case "signout":
		if m.st == stActive && e.sub == m.owner {
			m.reset("sign-out")
		}
	case "session":
		if m.st == stBoot {
			return
		}
		switch e.et {
		case windows.WTS_CONSOLE_CONNECT, windows.WTS_CONSOLE_DISCONNECT,
			windows.WTS_SESSION_LOGON, windows.WTS_SESSION_LOGOFF:
			// At boot, autologon fires several of these events for the session we are
			// already running in. Resetting on each one killed and restarted the login
			// browser repeatedly (the flicker). Only reset when the console session
			// really changed or the helper is gone.
			if !m.sp.Debug() && m.hub.Alive() &&
				windows.WTSGetActiveConsoleSessionId() == m.sp.SessionID() {
				logf("session change event %d for current session, ignoring", e.et)
				return
			}
			logf("session change event %d", e.et)
			clearShiftCredential("")
			if m.bringUpHelper() {
				m.reset("session change")
			}
		default:
			logf("ignoring session change event %d", e.et)
		}
	}
}

func (m *Machine) onTick() {
	if !m.hub.Alive() && time.Since(m.helperStarted) > 10*time.Second {
		logf("helper heartbeat lost")
		if m.bringUpHelper() {
			m.reset("helper died") // never trust a state we can no longer observe
		}
		return
	}
	switch m.st {
	case stActive:
		if time.Since(m.activeSince) > 3*time.Second && m.hub.Idle() >= m.cfg.T1 {
			m.lock("idle")
			return
		}
		procDead := m.work == nil || m.work.job.Active() == 0
		tabClosed := m.idp.AppTabClosed()
		if procDead || tabClosed {
			logf("work browser or /app tab closed (procDead=%v, tabClosed=%v), restarting for %s", procDead, tabClosed, m.owner)
			if err := m.reopenWork(procDead); err != nil {
				logf("reopenWork failed: %v", err)
			}
		} else {
			m.reopenCount = 0
		}
	case stLocked:
		// Only reset background session after T2 of inactivity while locked,
		// and keep the visible login screen untouched so it never refreshes on the user.
		if m.cfg.T2 > 0 && time.Since(m.lockedAt) >= m.cfg.T2 && m.hub.Idle() >= m.cfg.T2 {
			m.resetBackground("locked longer than T2")
			return
		}
		fallthrough
	case stReady:
		// While the login screen is visible, reopen immediately if the browser process exited or closed.
		isScreenAlive := m.screen != nil && m.screen.job.Active() > 0
		if !isScreenAlive {
			logf("login screen browser closed or not active, restarting screen")
			m.stopBrowser(&m.screen)
			m.showLogin()
		}
	}
}

// ---------------------------------------------------------------- transitions

func (m *Machine) isSameOwner(sub, adUser string) bool {
	if adUser != "" && m.ownerAD != "" {
		return strings.EqualFold(adUser, m.ownerAD)
	}
	if sub != "" && m.owner != "" {
		return strings.EqualFold(sub, m.owner)
	}
	return false
}

func (m *Machine) onAuth(e event) {
	switch {
	case m.st == stReady:
		m.owner, m.ownerAD, m.ownerEHR, m.ownerPass, m.ownerSID = e.sub, e.adUser, e.ehrUser, e.pass, e.sid
		m.mapDrives(e.adUser, e.pass)
		if err := m.openWork(e.sid); err != nil {
			logf("openWork failed: %v", err)
			m.idp.DropSession(e.sid)
			m.reset("work browser failed")
			return
		}
		if m.cfg.SSOEHR {
			m.startApp()
			m.ehrLogin(m.ehrUsername(), e.pass)
		}
		time.Sleep(2 * time.Second) // let the work page paint before revealing it
		m.stopBrowser(&m.screen)
		m.hubSwitch("default")
		m.activeSince = time.Now()
		m.setState(stActive)

	case m.st == stLocked && m.isSameOwner(e.sub, e.adUser):
		// Same nurse unlocked: nothing is torn down.
		m.idp.DropSession(e.sid) // the old IdP session is still the live one
		m.stopBrowser(&m.screen)
		if e.adUser != "" {
			m.ownerAD = e.adUser
		}
		if e.ehrUser != "" {
			m.ownerEHR = e.ehrUser
		}
		m.ownerPass = e.pass
		m.idp.MarkAppOpened()
		m.hubSwitch("default")
		m.activeSince = time.Now()
		m.setState(stActive)

	case m.st == stLocked:
		m.switchOwner(e.sub, e.adUser, e.ehrUser, e.pass, e.sid)

	case m.st == stActive && m.isSameOwner(e.sub, e.adUser):
		logf("badge tap by active owner %s: locking session", m.owner)
		m.idp.DropSession(e.sid)
		m.lock("badge tap by owner")

	case m.st == stActive && !m.isSameOwner(e.sub, e.adUser):
		logf("badge tap during active session: switching user %s -> %s", m.owner, e.sub)
		m.switchOwner(e.sub, e.adUser, e.ehrUser, e.pass, e.sid)

	default:
		m.idp.DropSession(e.sid)
	}
}

// Other nurse logged in on the lock screen or tapped badge while active.
// Closes all other user applications on Default, but keeps the configured fat client EHR app running.
func (m *Machine) switchOwner(sub, adUser, ehrUser, pass, sid string) {
	logf("SWITCH %s -> %s (keeping %s)", m.owner, sub, m.cfg.App)
	m.hubSwitch("lock")    // hide previous user's desktop immediately while switching
	m.idp.Logout(m.owner)  // RP-initiated logout of A
	m.stopBrowser(&m.work) // kill + wipe A's browser
	m.closeExplorer()      // close A's File Explorer + network token
	m.closeOtherApps()     // close all other apps except configured EHR app
	if m.cfg.SSOEHR {
		if err := m.ehrLogout(); err != nil {
			logf("EHR SSO logout failed (%v) — failing closed by terminating EHR app", err)
			m.closeApp()
		}
	}
	m.startApp()           // ensure configured EHR app is running (no-op if already alive)
	m.owner, m.ownerAD, m.ownerEHR, m.ownerPass, m.ownerSID = sub, adUser, ehrUser, pass, sid
	m.mapDrives(adUser, pass)
	if err := m.openWork(sid); err != nil {
		logf("openWork failed: %v", err)
		m.reset("work browser failed")
		return
	}
	if m.cfg.SSOEHR {
		m.ehrLogin(m.ehrUsername(), pass)
	}
	time.Sleep(2 * time.Second)
	m.stopBrowser(&m.screen)
	m.hubSwitch("default")
	m.activeSince = time.Now()
	m.setState(stActive)
	clearLogBuf()
}

// resetForUserSwitch tears down the active user's session when another (uncached) user taps
// their badge, closing all other apps while keeping the configured fat client EHR app alive.
func (m *Machine) resetForUserSwitch(reason string) {
	logf("RESET FOR USER SWITCH (%s, keeping %s)", reason, m.cfg.App)
	m.setState(stResetting)
	m.hubSwitch("lock")
	m.idp.Logout("")
	m.stopBrowser(&m.work)
	m.stopBrowser(&m.screen)
	m.wipeAllProfiles()
	m.closeExplorer()
	m.closeOtherApps()
	if m.cfg.SSOEHR {
		if err := m.ehrLogout(); err != nil {
			logf("EHR SSO logout failed (%v) — failing closed by terminating EHR app", err)
			m.closeApp()
		}
	}
	m.startApp()
	m.owner, m.ownerAD, m.ownerEHR, m.ownerPass, m.ownerSID = "", "", "", "", ""
	m.lockedAt, m.activeSince = time.Time{}, time.Time{}
	clearLogBuf()
	m.drainEvents()
	m.showLogin()
	m.setState(stReady)
}

// resetBackgroundForUserSwitch tears down a locked user's background session when another
// (uncached) user taps their badge, closing all other apps while keeping the configured EHR app alive.
func (m *Machine) resetBackgroundForUserSwitch(reason string) {
	logf("RESET BACKGROUND FOR USER SWITCH (%s, keeping %s)", reason, m.cfg.App)
	m.idp.Logout("")
	m.stopBrowser(&m.work)
	m.closeExplorer()
	m.closeOtherApps()
	if m.cfg.SSOEHR {
		if err := m.ehrLogout(); err != nil {
			logf("EHR SSO logout failed (%v) — failing closed by terminating EHR app", err)
			m.closeApp()
		}
	}
	m.startApp()
	m.owner, m.ownerAD, m.ownerEHR, m.ownerPass, m.ownerSID = "", "", "", "", ""
	m.lockedAt, m.activeSince = time.Time{}, time.Time{}
	clearLogBuf()
	m.drainEvents()
	m.setState(stReady)
}

func (m *Machine) lock(reason string) {
	logf("LOCK (%s)", reason)
	m.hubSwitch("lock") // hide first, then build the screen
	m.ownerPass = ""
	m.lockedAt = time.Now()
	m.setState(stLocked)
	m.showLogin()
}

// Full reset: ends in READY, nobody owns the device, no profile survives.
func (m *Machine) reset(reason string) {
	logf("RESET (%s)", reason)
	m.setState(stResetting)
	if reason != "startup" {
		m.hubSwitch("lock")
	}
	m.idp.Logout("")
	m.stopBrowser(&m.work)
	m.stopBrowser(&m.screen)
	m.wipeAllProfiles()
	m.closeExplorer()
	if reason != "startup" {
		m.closeOtherApps()
	}
	if m.cfg.SSOEHR && reason != "startup" {
		if err := m.ehrLogout(); err != nil {
			logf("EHR SSO logout failed (%v) — failing closed by terminating EHR app", err)
			m.closeApp()
		}
	} else {
		m.closeApp()
	}
	m.startApp()
	m.owner, m.ownerAD, m.ownerEHR, m.ownerPass, m.ownerSID = "", "", "", "", ""
	m.lockedAt, m.activeSince = time.Time{}, time.Time{}
	clearLogBuf()
	m.drainEvents()
	m.showLogin()
	m.setState(stReady)
}

// resetBackground tears down the locked user's background session on Default
// after T2 expires without killing or refreshing the visible login screen on CowLock.
func (m *Machine) resetBackground(reason string) {
	logf("RESET BACKGROUND (%s)", reason)
	m.idp.Logout("")
	m.stopBrowser(&m.work)
	m.closeExplorer()
	m.closeOtherApps()
	if m.cfg.SSOEHR {
		if err := m.ehrLogout(); err != nil {
			logf("EHR SSO logout failed (%v) — failing closed by terminating EHR app", err)
			m.closeApp()
		}
	} else {
		m.closeApp()
	}
	m.startApp()
	m.owner, m.ownerAD, m.ownerEHR, m.ownerPass, m.ownerSID = "", "", "", "", ""
	m.lockedAt, m.activeSince = time.Time{}, time.Time{}
	clearLogBuf()
	m.drainEvents()
	m.setState(stReady)
}

func (m *Machine) drainEvents() {
	var keep []event
	for {
		select {
		case e := <-m.ev:
			if e.kind == "session" {
				keep = append(keep, e)
			}
		default:
			for _, e := range keep {
				m.Post(e)
			}
			return
		}
	}
}

func (m *Machine) shutdown() {
	logf("shutting down")
	m.clearSystemKioskPolicies()
	m.hubSwitch("default")
	m.stopBrowser(&m.work)
	m.stopBrowser(&m.screen)
	m.closeExplorer()
	m.idp.Logout("")
	m.wipeAllProfiles()
	m.helperJob.Kill()
}

// setSystemKioskPolicies sets machine-wide (HKLM) AND per-user (HKEY_USERS\<KioskUserSID>)
// Group Policies as SYSTEM. Writing to HKEY_USERS\<SID> is critical because Windows reads
// DisableLockWorkstation and NoLogoff from HKCU, which a non-admin kiosk user cannot write.
// Windows Sign out, Lock (Win+L / Ctrl+Alt+Del / Start Menu), Fast User Switching, and
// screen-saver/inactivity lock remain permanently disabled while cow-fus is running so
// users never hit the Windows KioskUser unlock screen (Win+L instead triggers cow-fus lock).
func (m *Machine) setSystemKioskPolicies(blocked bool) {
	if m.sp == nil {
		return
	}
	applyPolicies := func(root registry.Key, prefix string) {
		kSystem, _, err := registry.CreateKey(root,
			prefix+`Software\Microsoft\Windows\CurrentVersion\Policies\System`,
			registry.SET_VALUE)
		if err == nil {
			defer kSystem.Close()
			_ = kSystem.SetDWordValue("DisableLockWorkstation", 1)
			_ = kSystem.SetDWordValue("HideFastUserSwitching", 1)
			_ = kSystem.SetDWordValue("DisableTaskMgr", 1)
			if root == registry.LOCAL_MACHINE {
				_ = kSystem.SetDWordValue("InactivityTimeoutSecs", 0)
			}
			if blocked {
				_ = kSystem.SetDWordValue("DisableChangePassword", 1)
			} else {
				_ = kSystem.DeleteValue("DisableChangePassword")
			}
		} else {
			logf("setSystemKioskPolicies %sSystem key: %v", prefix, err)
		}

		kExplorer, _, err := registry.CreateKey(root,
			prefix+`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`,
			registry.SET_VALUE)
		if err == nil {
			defer kExplorer.Close()
			_ = kExplorer.SetDWordValue("NoLogoff", 1)
			_ = kExplorer.SetDWordValue("StartMenuLogOff", 1)
			if blocked {
				_ = kExplorer.SetDWordValue("NoClose", 1)
			} else {
				_ = kExplorer.DeleteValue("NoClose")
			}
		} else {
			logf("setSystemKioskPolicies %sExplorer key: %v", prefix, err)
		}

		kPoliciesSys, _, err := registry.CreateKey(root,
			prefix+`Software\Policies\Microsoft\Windows\System`,
			registry.SET_VALUE)
		if err == nil {
			defer kPoliciesSys.Close()
			if blocked {
				_ = kPoliciesSys.SetDWordValue("DisableChangePassword", 1)
			} else {
				_ = kPoliciesSys.DeleteValue("DisableChangePassword")
			}
		}
	}

	// 1. Machine-wide policies (HKLM)
	applyPolicies(registry.LOCAL_MACHINE, "")

	// Disable Windows Lock Screen & Start Menu "Lock" flyout option
	if kPers, _, err := registry.CreateKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Policies\Microsoft\Windows\Personalization`, registry.SET_VALUE); err == nil {
		_ = kPers.SetDWordValue("NoLockScreen", 1)
		kPers.Close()
	}
	if kFly, _, err := registry.CreateKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FlyoutMenuSettings`, registry.SET_VALUE); err == nil {
		_ = kFly.SetDWordValue("ShowLockOption", 0)
		kFly.Close()
	}

	// Hide Sign out, Lock, and Switch Account in Windows 10/11 Start Menu account flyout
	for _, pm := range []string{"HideSignOut", "HideLock", "HideSwitchAccount"} {
		if kPM, _, perr := registry.CreateKey(registry.LOCAL_MACHINE,
			`SOFTWARE\Microsoft\PolicyManager\default\Start\`+pm, registry.SET_VALUE); perr == nil {
			_ = kPM.SetDWordValue("value", 1)
			kPM.Close()
		}
	}

	// 2. Per-user policies (HKEY_USERS\<KioskUserSID>) — where winlogon actually checks DisableLockWorkstation!
	userSID := m.sp.UserSIDString()
	if userSID != "" {
		applyPolicies(registry.USERS, userSID+`\`)
		// Prevent Windows screen saver from locking back to the KioskUser password prompt
		if kDesk, _, err := registry.CreateKey(registry.USERS,
			userSID+`\Control Panel\Desktop`, registry.SET_VALUE); err == nil {
			_ = kDesk.SetStringValue("ScreenSaverIsSecure", "0")
			_ = kDesk.SetStringValue("ScreenSaveActive", "0")
			kDesk.Close()
		}
	}
	logf("system kiosk policies (HKLM + HKU\\%s): blocked=%v (DisableLockWorkstation/NoLogoff active)", userSID, blocked)
}

func (m *Machine) clearSystemKioskPolicies() {
	if m.sp == nil {
		return
	}
	clearPolicies := func(root registry.Key, prefix string) {
		if kSystem, _, err := registry.CreateKey(root,
			prefix+`Software\Microsoft\Windows\CurrentVersion\Policies\System`, registry.SET_VALUE); err == nil {
			_ = kSystem.DeleteValue("DisableTaskMgr")
			_ = kSystem.DeleteValue("DisableLockWorkstation")
			_ = kSystem.DeleteValue("DisableChangePassword")
			_ = kSystem.DeleteValue("HideFastUserSwitching")
			kSystem.Close()
		}
		if kExplorer, _, err := registry.CreateKey(root,
			prefix+`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, registry.SET_VALUE); err == nil {
			_ = kExplorer.DeleteValue("NoLogoff")
			_ = kExplorer.DeleteValue("StartMenuLogOff")
			_ = kExplorer.DeleteValue("NoClose")
			kExplorer.Close()
		}
		if kPoliciesSys, _, err := registry.CreateKey(root,
			prefix+`Software\Policies\Microsoft\Windows\System`, registry.SET_VALUE); err == nil {
			_ = kPoliciesSys.DeleteValue("DisableChangePassword")
			kPoliciesSys.Close()
		}
	}

	clearPolicies(registry.LOCAL_MACHINE, "")
	if kPers, _, err := registry.CreateKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Policies\Microsoft\Windows\Personalization`, registry.SET_VALUE); err == nil {
		_ = kPers.DeleteValue("NoLockScreen")
		kPers.Close()
	}
	if kFly, _, err := registry.CreateKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FlyoutMenuSettings`, registry.SET_VALUE); err == nil {
		_ = kFly.DeleteValue("ShowLockOption")
		kFly.Close()
	}
	for _, pm := range []string{"HideSignOut", "HideLock", "HideSwitchAccount"} {
		if kPM, _, perr := registry.CreateKey(registry.LOCAL_MACHINE,
			`SOFTWARE\Microsoft\PolicyManager\default\Start\`+pm, registry.SET_VALUE); perr == nil {
			_ = kPM.SetDWordValue("value", 0)
			kPM.Close()
		}
	}
	if userSID := m.sp.UserSIDString(); userSID != "" {
		clearPolicies(registry.USERS, userSID+`\`)
	}
	logf("system kiosk policies (HKLM + HKU): cleared")
}

// -------------------------------------------------------------------- helpers

func (m *Machine) url(path string) string { return "http://" + m.cfg.Addr + path }

func (m *Machine) hubSwitch(desktop string) {
	if err := m.hub.Send(helperCmd{Cmd: "switch", Desktop: desktop}, 5*time.Second); err != nil {
		logf("switch %s: %v", desktop, err)
	}
}

func (m *Machine) showLogin() {
	if m.sp == nil {
		return
	}
	flow := randHex(8)
	claim := m.idp.SetFlow(flow)
	loginURL := m.url("/authorize?claim=" + claim)
	hint := m.ownerAD
	if hint == "" {
		hint = m.owner
	}
	if hint != "" {
		loginURL += "&user_hint=" + url.QueryEscape(hint)
	}
	b, err := m.startBrowser("CowLock", loginURL, true)
	if err != nil {
		logf("login browser failed: %v", err)
		if m.sp.Debug() {
			m.hubSwitch("default") // dev/run mode only: never strand developer on black lock desktop
		}
		return
	}
	m.screen = b
	time.Sleep(500 * time.Millisecond) // let the login window paint before switching desktops
	m.hubSwitch("lock")
}

func (m *Machine) openWork(sid string) error {
	m.idp.ResetAppState()
	m.reopenCount = 0
	// With Entra configured this sends the work browser through login.microsoftonline.com
	// so the nurse gets a real Entra ID browser session (not just a local cookie).
	b, err := m.startBrowser("Default", m.idp.WorkStartURL(sid, m.owner), false)
	if err != nil {
		return err
	}
	m.work = b
	return nil
}

// reopenWork restarts the work browser (or reopens the /app tab if Edge is still running)
// for the active nurse, reusing their existing profile directory and IdP session.
func (m *Machine) reopenWork(procDead bool) error {
	m.idp.MarkAppOpened() // reset 3s heartbeat window while reopening
	m.reopenCount++
	if m.work == nil {
		return m.openWork(m.ownerSID)
	}
	prof := m.work.profile
	code := m.idp.IssueCode(m.ownerSID)
	target := m.url("/cb?code=" + code)
	if !procDead && m.reopenCount == 1 && m.work.job != nil && m.work.job.Active() > 0 {
		// Edge is still alive (e.g. nurse kept Outlook tab open and closed /app tab).
		// Launch target in the existing Edge profile so /app opens as a tab without killing Outlook.
		args := m.browserArgs(prof, target, false)
		if _, err := m.spawnBrowser(m.work.job, args, "Default", false); err == nil {
			return nil
		}
	}
	m.work.job.Kill()
	args := m.browserArgs(prof, target, false)
	job, err := NewJob()
	if err != nil {
		return err
	}
	if _, err := m.spawnBrowser(job, args, "Default", false); err != nil {
		job.Kill()
		return err
	}
	m.work = &browser{job: job, profile: prof}
	return nil
}

func (m *Machine) browserArgs(prof, target string, lockScreen bool) []string {
	args := []string{
		"--user-data-dir=" + prof,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-sync",
		"--disable-background-mode",
		"--disable-translate",
		"--disable-features=Translate,msTranslate,msEdgeTranslate,msSingleSignOn,msImplicitSignin",
	}
	if lockScreen {
		// Use fullscreen kiosk mode on CowLock to cleanly hide title bar, minimize, maximize, and close buttons.
		sw, sh := m.hub.ScreenSize()
		hardening := []string{"--disable-gpu", "--disable-dev-tools", "--disable-extensions", "--disable-print-preview"}
		if m.cfg.Windowed {
			args = append(args, hardening...)
			args = append(args, "--app="+target, "--window-position=0,0", fmt.Sprintf("--window-size=%d,%d", sw, sh))
		} else {
			args = append(args, hardening...)
			args = append(args, "--kiosk", target, "--edge-kiosk-type=fullscreen", "--window-position=0,0", fmt.Sprintf("--window-size=%d,%d", sw, sh))
		}
	} else {
		// Work browser on winsta0\Default: allow Kerberos / Integrated Windows Auth
		// for configured AD domain, Entra ID Seamless SSO (when configured), and explicit allowlist entries.
		// Do not configure --auth-negotiate-delegate-allowlist so TGT delegation is never forwarded.
		var allowParts []string
		if m.cfg.Domain != "" {
			allowParts = append(allowParts, "*."+m.cfg.Domain)
		}
		if m.cfg.TenantID != "" && m.cfg.ClientID != "" {
			allowParts = append(allowParts, "*.microsoftazuread-sso.com", "*.login.microsoftonline.com")
		}
		if m.cfg.AuthAllowlist != "" {
			for _, item := range strings.Split(m.cfg.AuthAllowlist, ",") {
				if trimmed := strings.TrimSpace(item); trimmed != "" {
					allowParts = append(allowParts, trimmed)
				}
			}
		}
		if len(allowParts) > 0 {
			args = append(args, "--auth-server-allowlist="+strings.Join(allowParts, ","))
		}
		args = append(args, "--new-window", target)
	}
	return args
}

func (m *Machine) adUsername() string {
	if m.ownerAD != "" {
		return m.ownerAD
	}
	return m.owner
}

func (m *Machine) ehrUsername() string {
	if strings.TrimSpace(m.ownerEHR) != "" {
		return strings.TrimSpace(m.ownerEHR)
	}
	if m.cfg.EHRADAttribute != "" {
		logf("WARNING: AD attribute %q empty for %s; falling back to sAMAccountName", m.cfg.EHRADAttribute, m.adUsername())
	}
	return m.adUsername()
}

func (m *Machine) ehrLogin(user, pass string) {
	if !m.cfg.SSOEHR || user == "" || pass == "" {
		return
	}
	pids := m.appJob.PIDs()
	if strings.TrimSpace(m.cfg.App) != "" && len(pids) == 0 {
		logf("EHR SSO: skipping login (no tracked EHR app PIDs)")
		return
	}
	cmd := helperCmd{
		Cmd:            "ehrlogin",
		PIDs:           pids,
		Username:       user,
		Password:       pass,
		EHRType:        m.cfg.EHR.Type,
		WindowTitle:    m.cfg.EHR.WindowTitle,
		WindowClass:    m.cfg.EHR.WindowClass,
		LoginDialog:    m.cfg.EHR.LoginDialog,
		UserField:      m.cfg.EHR.UserField,
		UserID:         m.cfg.EHR.UserID,
		PassField:      m.cfg.EHR.PassField,
		PassID:         m.cfg.EHR.PassID,
		OKButton:       m.cfg.EHR.OKButton,
		OKID:           m.cfg.EHR.OKID,
		LogoutButton:   m.cfg.EHR.LogoutButton,
		LogoutID:       m.cfg.EHR.LogoutID,
		LogoutShortcut: m.cfg.EHR.LogoutShortcut,
		LogoutURL:      m.cfg.EHR.LogoutURL,
		JABDLL:         m.cfg.EHR.DLLPath,
		TimeoutMs:      30000,
	}
	logf("EHR SSO: requesting login for %q", user)
	if err := m.hub.Send(cmd, 45*time.Second); err != nil {
		logf("EHR SSO login error: %v", err)
	}
}

func (m *Machine) ehrLogout() error {
	if !m.cfg.SSOEHR {
		return nil
	}
	cmd := helperCmd{
		Cmd:            "ehrlogout",
		PIDs:           m.appJob.PIDs(),
		EHRType:        m.cfg.EHR.Type,
		WindowTitle:    m.cfg.EHR.WindowTitle,
		WindowClass:    m.cfg.EHR.WindowClass,
		LoginDialog:    m.cfg.EHR.LoginDialog,
		PassField:      m.cfg.EHR.PassField,
		PassID:         m.cfg.EHR.PassID,
		LogoutButton:   m.cfg.EHR.LogoutButton,
		LogoutID:       m.cfg.EHR.LogoutID,
		LogoutShortcut: m.cfg.EHR.LogoutShortcut,
		LogoutURL:      m.cfg.EHR.LogoutURL,
		JABDLL:         m.cfg.EHR.DLLPath,
		TimeoutMs:      15000,
	}
	logf("EHR SSO: requesting logout")
	if err := m.hub.Send(cmd, 25*time.Second); err != nil {
		logf("EHR SSO logout error: %v", err)
		return err
	}
	return nil
}

func (m *Machine) wipeAllProfiles() {
	if err := wipeChildren(m.cfg.ProfileRoot); err != nil {
		logf("WARNING: profile wipe incomplete: %v", err)
	}
	if m.cfg.LockProfileRoot != "" && filepath.Clean(m.cfg.LockProfileRoot) != filepath.Clean(m.cfg.ProfileRoot) {
		if err := wipeChildren(m.cfg.LockProfileRoot); err != nil {
			logf("WARNING: lock profile wipe incomplete: %v", err)
		}
	}
}

func writeLaunchFile(prof, target string) (string, error) {
	launchPath := filepath.Join(prof, "launch.html")
	body := `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=` + html.EscapeString(target) + `">`
	if err := os.WriteFile(launchPath, []byte(body), 0o600); err != nil {
		return "", err
	}
	slash := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(launchPath)), "/")
	return (&url.URL{Scheme: "file", Path: "/" + slash}).String(), nil
}

func (m *Machine) spawnBrowser(job *Job, args []string, desktop string, lockScreen bool) (uint32, error) {
	if lockScreen && m.cfg.LockUser != "" && m.cfg.LockPassword != "" && !m.sp.Debug() {
		return m.sp.StartAsLocalUser(job, m.cfg.Browser, args, desktop, m.cfg.LockUser, m.cfg.LockPassword)
	}
	if !lockScreen && m.adUsername() != "" && m.ownerPass != "" {
		// Launch the work browser under the nurse's AD network credentials
		// so Kerberos / Entra Seamless SSO works automatically.
		if pid, err := m.sp.StartAsUserNet(job, m.cfg.Browser, args, desktop, m.cfg.Domain, m.adUsername(), m.ownerPass); err == nil {
			return pid, nil
		}
	}
	return m.sp.Start(job, m.cfg.Browser, args, desktop)
}

func (m *Machine) startBrowser(desktop, target string, lockScreen bool) (*browser, error) {
	profRoot := m.cfg.ProfileRoot
	if lockScreen && m.cfg.LockUser != "" && m.cfg.LockProfileRoot != "" {
		profRoot = m.cfg.LockProfileRoot
	}
	prof := filepath.Join(profRoot, randHex(6))
	defDir := filepath.Join(prof, "Default")
	if err := os.MkdirAll(defDir, 0o700); err != nil {
		return nil, err
	}
	// Disable Edge's "Save password?" and "Translate page" prompts in the throwaway profile.
	_ = os.WriteFile(filepath.Join(defDir, "Preferences"),
		[]byte(`{"credentials_enable_service":false,"profile":{"password_manager_enabled":false},"translate":{"enabled":false}}`), 0o600)
	launchTarget, err := writeLaunchFile(prof, target)
	if err != nil {
		_ = safeRemoveChild(profRoot, filepath.Base(prof))
		return nil, err
	}
	args := m.browserArgs(prof, launchTarget, lockScreen)
	job, err := NewJob()
	if err != nil {
		_ = safeRemoveChild(profRoot, filepath.Base(prof))
		return nil, err
	}
	if _, err := m.spawnBrowser(job, args, desktop, lockScreen); err != nil {
		job.Kill()
		_ = safeRemoveChild(profRoot, filepath.Base(prof))
		return nil, err
	}
	return &browser{job: job, profile: prof, profileRoot: profRoot}, nil
}

func (m *Machine) stopBrowser(slot **browser) {
	b := *slot
	if b == nil {
		return
	}
	*slot = nil
	b.job.Kill()
	root := b.profileRoot
	if root == "" {
		root = m.cfg.ProfileRoot
	}
	if err := safeRemoveChild(root, filepath.Base(b.profile)); err != nil {
		logf("WARNING: could not delete profile %s: %v", b.profile, err)
	}
}

func (m *Machine) startApp() {
	if strings.TrimSpace(m.cfg.App) == "" {
		return
	}
	if m.appJob.Active() > 0 {
		return
	}
	exe, args := ehr.SplitCommandLine(m.cfg.App)
	if exe == "" {
		return
	}
	if m.cfg.SSOEHR {
		exe, args = ehr.PrepareAppCommand(m.cfg.EHR, exe, args)
	}
	m.appJob.Kill()
	job, err := NewJob()
	if err != nil {
		logf("app job: %v", err)
		return
	}
	if _, err := m.sp.Start(job, exe, args, "Default"); err != nil {
		logf("start app: %v", err)
		job.Kill()
		m.appJob = nil
		return
	}
	m.appJob = job
}

// closeOtherApps asks the helper to close all visible user applications on Default
// except the configured fat client EHR app (m.cfg.App / m.appJob) and Windows shell hosts.
func (m *Machine) closeOtherApps() {
	var keepPIDs []uint32
	if m.appJob != nil {
		keepPIDs = append(keepPIDs, m.appJob.PIDs()...)
	}
	if m.screen != nil && m.screen.job != nil {
		keepPIDs = append(keepPIDs, m.screen.job.PIDs()...)
	}
	graceMs := int(m.cfg.CloseGrace / time.Millisecond)
	if graceMs <= 0 {
		graceMs = 2000
	}
	exe, _ := ehr.SplitCommandLine(m.cfg.App)
	keepTitle := ""
	if m.cfg.SSOEHR {
		keepTitle = m.cfg.EHR.WindowTitle
	}
	cmd := helperCmd{
		Cmd:       "closeotherapps",
		PIDs:      keepPIDs,
		KeepApp:   exe,
		KeepTitle: keepTitle,
		GraceMs:   graceMs,
	}
	if err := m.hub.Send(cmd, 10*time.Second); err != nil {
		logf("closeOtherApps: %v", err)
	}
}

// Clean close first (WM_CLOSE to the job's windows via the helper), then the
// whole job is terminated after the grace period. No image names involved.
func (m *Machine) closeApp() {
	if pids := m.appJob.PIDs(); len(pids) > 0 {
		if err := m.hub.Send(helperCmd{Cmd: "closeapp", PIDs: pids}, 5*time.Second); err != nil {
			logf("closeapp: %v", err)
		}
		deadline := time.Now().Add(m.cfg.CloseGrace)
		for time.Now().Before(deadline) && m.appJob.Active() > 0 {
			time.Sleep(250 * time.Millisecond)
		}
		if m.appJob.Active() > 0 {
			logf("app did not exit cleanly, terminating job")
		}
	}
	m.appJob.Kill()
	m.appJob = nil
}

func (m *Machine) mapDrives(user, pass string) {
	if user == "" || pass == "" {
		return
	}
	shared := m.cfg.ShareShared
	if shared == "" {
		shared = `\\filesrvr1\Gedeeld`
	}
	personal := m.cfg.SharePersonal
	if personal == "" {
		personal = `\\filesrvr1\personal\{username}`
	}
	personal = strings.ReplaceAll(personal, "{username}", user)

	cmd := helperCmd{
		Cmd:      "mapdrives",
		Domain:   m.cfg.Domain,
		Username: user,
		Password: pass,
		Shared:   shared,
		Personal: personal,
	}
	logf("mapping network drives for %s: G: -> %s, U: -> %s", user, shared, personal)
	if err := m.hub.Send(cmd, 10*time.Second); err != nil {
		logf("map drives error: %v", err)
	}
}

// startExplorer launches native explorer.exe on the Default desktop.
// The G: and U: network drives are already mapped with the active nurse's credentials.
func (m *Machine) startExplorer() {
	shareTarget := m.cfg.Share
	if shareTarget == "" {
		shareTarget = `::{20D04FE0-3AEA-1069-A2D8-08002B30309D}`
	}
	cmd := helperCmd{
		Cmd:   "openexplorer",
		Share: shareTarget,
	}
	if err := m.hub.Send(cmd, 5*time.Second); err != nil {
		logf("send openexplorer to helper: %v", err)
	}
}

func (m *Machine) closeExplorer() {
	if err := m.hub.Send(helperCmd{Cmd: "unmapdrives"}, 5*time.Second); err != nil {
		logf("unmap drives: %v", err)
	}
}

// bringUpHelper (re)starts the UI helper in the console session. In service
// mode it first waits until somebody (the autologon account) is logged on.
func (m *Machine) bringUpHelper() bool {
	for m.ctx.Err() == nil {
		if !m.sp.Debug() {
			if err := m.sp.Refresh(); err != nil {
				logf("waiting for console session: %v", err)
				select {
				case <-time.After(2 * time.Second):
				case <-m.ctx.Done():
					return false
				}
				continue
			}
		}
		m.helperJob.Kill()
		m.hub.ResetHB()
		job, err := NewJob()
		if err != nil {
			logf("helper job: %v", err)
			return false
		}
		m.setSystemKioskPolicies(true) // ensure HKU\<KioskUserSID> DisableLockWorkstation=1 is active before helper registers Win+L
		args := []string{"helper", "-server", "http://" + m.cfg.Addr}
		if m.sp.Debug() {
			args = append(args, "-debug")
		}
		extraEnv := []string{"COW_FUS_HELPER_TOKEN=" + m.hub.token}
		if m.cfg.LockUser != "" {
			if sid, err := LookupAccountSIDString(m.cfg.LockUser); err == nil && sid != "" {
				extraEnv = append(extraEnv, "COW_FUS_LOCK_SID="+sid)
			} else if err != nil {
				logf("WARNING: could not resolve lock_user %q SID: %v", m.cfg.LockUser, err)
			}
		}
		if _, err := m.sp.StartHidden(job, m.exe, args, extraEnv, "Default"); err != nil {
			logf("start helper: %v", err)
			job.Kill()
			time.Sleep(2 * time.Second)
			continue
		}
		m.helperJob, m.helperStarted = job, time.Now()
		for i := 0; i < 30; i++ {
			if m.hub.Alive() {
				logf("helper is up")
				return true
			}
			time.Sleep(500 * time.Millisecond)
		}
		logf("helper did not report in, retrying")
	}
	return false
}

// ------------------------------------------------------------ file utilities

// isReparsePoint reports whether path is an NTFS symlink, junction, or other reparse point.
func isReparsePoint(path string) (bool, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return false, nil
		}
		return false, err
	}
	return (attrs & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0, nil
}

// safeRemoveChild removes a direct child directory/file inside root using os.OpenRoot
// so NTFS junctions or symlinks inside the user-writable profile root cannot escape root.
// It also rejects reparse points on root itself so a swapped profiles directory cannot
// redirect SYSTEM deletion elsewhere.
func safeRemoveChild(root, childName string) error {
	if root == "" || childName == "" || childName == "." || childName == ".." || strings.ContainsAny(childName, `/\`) {
		return fmt.Errorf("unsafe profile child name %q", childName)
	}
	if rp, rerr := isReparsePoint(root); rerr != nil {
		return fmt.Errorf("check reparse point on %q: %w", root, rerr)
	} else if rp {
		return fmt.Errorf("refusing to remove inside reparse point root %q", root)
	}
	var err error
	for i := 0; i < 20; i++ { // browser handles can linger for a moment
		r, oerr := os.OpenRoot(root)
		if oerr != nil {
			if os.IsNotExist(oerr) {
				return nil
			}
			err = oerr
			time.Sleep(250 * time.Millisecond)
			continue
		}
		err = r.RemoveAll(childName)
		_ = r.Close()
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

func wipeChildren(root string) error {
	if rp, rerr := isReparsePoint(root); rerr != nil {
		return fmt.Errorf("check reparse point on %q: %w", root, rerr)
	} else if rp {
		return fmt.Errorf("refusing to wipe reparse point root %q", root)
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return err
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var failed int
	for _, e := range ents {
		if err := safeRemoveChild(root, e.Name()); err != nil {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d entries could not be removed", failed)
	}
	return nil
}

var _ = log.Printf
