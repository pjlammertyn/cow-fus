//go:build windows

package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"cow-fus/internal/ehr"
)

var (
	pCreateDesktop             = modUser32.NewProc("CreateDesktopW")
	pOpenDesktop               = modUser32.NewProc("OpenDesktopW")
	pOpenInputDesktop          = modUser32.NewProc("OpenInputDesktop")
	pCloseDesktop              = modUser32.NewProc("CloseDesktop")
	pGetProcessWinSta          = modUser32.NewProc("GetProcessWindowStation")
	pGetUserObjectInfo         = modUser32.NewProc("GetUserObjectInformationW")
	pSwitchDesktop             = modUser32.NewProc("SwitchDesktop")
	pLastInput                 = modUser32.NewProc("GetLastInputInfo")
	pTickCount                 = modKernel32.NewProc("GetTickCount")
	pEnumWindows               = modUser32.NewProc("EnumWindows")
	pWinPid                    = modUser32.NewProc("GetWindowThreadProcessId")
	pPostMessage               = modUser32.NewProc("PostMessageW")
	pRegisterHotKey            = modUser32.NewProc("RegisterHotKey")
	pGetMessage                = modUser32.NewProc("GetMessageW")
	pGetSystemMetrics          = modUser32.NewProc("GetSystemMetrics")
	pGetClassName              = modUser32.NewProc("GetClassNameW")
	pSetThreadDesktop          = modUser32.NewProc("SetThreadDesktop")
	pKeybdEvent                = modUser32.NewProc("keybd_event")
	pSetWindowsHookEx          = modUser32.NewProc("SetWindowsHookExW")
	pCallNextHookEx            = modUser32.NewProc("CallNextHookEx")
	pUnhookWindowsHookEx       = modUser32.NewProc("UnhookWindowsHookEx")
	pGetKeyState               = modUser32.NewProc("GetKeyState")
	pGetAsyncKeyState          = modUser32.NewProc("GetAsyncKeyState")
	pSetThreadExecutionState   = modKernel32.NewProc("SetThreadExecutionState")
	pGetWindowLongPtr          = modUser32.NewProc("GetWindowLongPtrW")
	pSetWindowLongPtr          = modUser32.NewProc("SetWindowLongPtrW")
	pSetWindowPos              = modUser32.NewProc("SetWindowPos")
	pEnumDesktopWindows        = modUser32.NewProc("EnumDesktopWindows")
	pIsWindowVisible           = modUser32.NewProc("IsWindowVisible")
	pOpenClipboard             = modUser32.NewProc("OpenClipboard")
	pEmptyClipboard            = modUser32.NewProc("EmptyClipboard")
	pCloseClipboard            = modUser32.NewProc("CloseClipboard")
	modMpr                     = windows.NewLazySystemDLL("mpr.dll")
	procWNetAddConnection2W    = modMpr.NewProc("WNetAddConnection2W")
	procWNetCancelConnection2W = modMpr.NewProc("WNetCancelConnection2W")
	modShell32                 = windows.NewLazySystemDLL("shell32.dll")
	procSHChangeNotify         = modShell32.NewProc("SHChangeNotify")
	procSHSetKnownFolderPath   = modShell32.NewProc("SHSetKnownFolderPath")
	modOle32                   = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx         = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize         = modOle32.NewProc("CoUninitialize")
)

const (
	gwlStyle        = ^uintptr(15) // -16 (GWL_STYLE)
	wsCaption       = 0x00C00000
	wsSysMenu       = 0x00080000
	wsMinimizeBox   = 0x00020000
	wsMaximizeBox   = 0x00010000
	wsThickFrame    = 0x00040000
	swpNoZOrder     = 0x0004
	swpFrameChanged = 0x0020
	swpShowWindow   = 0x0040
)

const (
	whKeyboardLL = 13
	wmKeyDown    = 0x0100
	wmKeyUp      = 0x0101
	wmSysKeyDown = 0x0104
	wmSysKeyUp   = 0x0105
	vkEscape     = 0x1B
	vkTab        = 0x09
	vkControl    = 0x11
	vkShift      = 0x10
	vkLWin       = 0x5B
	vkRWin       = 0x5C
	vkL          = 0x4C
)

type kbdLLHookStruct struct {
	vkCode      uint32
	scanCode    uint32
	flags       uint32
	time        uint32
	dwExtraInfo uintptr
}

var (
	activeDesktops *desktops
	winLockCh      = make(chan struct{}, 1)
	lWinDown       atomic.Bool
	rWinDown       atomic.Bool
)

func isKeyDownAsync(vk uintptr) bool {
	r, _, _ := pGetAsyncKeyState.Call(vk)
	return (uint16(r) & 0x8000) != 0
}

var llHookCB = syscall.NewCallback(func(nCode int, wParam uintptr, lParam uintptr) uintptr {
	if nCode >= 0 && activeDesktops != nil {
		var kb *kbdLLHookStruct
		*(*uintptr)(unsafe.Pointer(&kb)) = lParam
		isDown := wParam == wmKeyDown || wParam == wmSysKeyDown
		isUp := wParam == wmKeyUp || wParam == wmSysKeyUp

		if kb.vkCode == vkLWin {
			lWinDown.Store(isDown)
		} else if kb.vkCode == vkRWin {
			rWinDown.Store(isDown)
		}

		if isDown {
			want, _ := activeDesktops.want.Load().(string)
			if want == "lock" {
				// Block Windows key (Start menu and Win+L)
				if kb.vkCode == vkLWin || kb.vkCode == vkRWin {
					return 1
				}
				// Block Alt+Tab and Alt+Esc
				isAlt := (kb.flags & 0x20) != 0 // LLKHF_ALTDOWN
				if isAlt && (kb.vkCode == vkTab || kb.vkCode == vkEscape) {
					return 1
				}
				// Block Ctrl+Esc and Ctrl+Shift+Esc (Task Manager direct shortcut)
				if isKeyDownAsync(vkControl) && kb.vkCode == vkEscape {
					return 1
				}
				// Block Alt+F4 (closing the login window)
				if isAlt && kb.vkCode == 0x73 /* VK_F4 */ {
					return 1
				}
				// Block F11 (fullscreen toggle)
				if kb.vkCode == 0x7A /* VK_F11 */ {
					return 1
				}
			} else if want == "default" && kb.vkCode == vkL {
				// Intercept Win+L (Windows' own lock is disabled via HKU\<SID> DisableLockWorkstation=1)
				// and lock the active cow-fus session to our custom login screen instead.
				if lWinDown.Load() || rWinDown.Load() || isKeyDownAsync(vkLWin) || isKeyDownAsync(vkRWin) {
					// Emit an unassigned dummy key event so releasing Win does not open the Start menu.
					pKeybdEvent.Call(0xFF, 0, 0, 0)
					pKeybdEvent.Call(0xFF, 0, 2 /* KEYEVENTF_KEYUP */, 0)
					select {
					case winLockCh <- struct{}{}:
					default:
					}
					return 1
				}
			}
		} else if isUp && kb.vkCode == vkL {
			if lWinDown.Load() || rWinDown.Load() || isKeyDownAsync(vkLWin) || isKeyDownAsync(vkRWin) {
				return 1
			}
		}
	}
	r, _, _ := pCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
	return r
})

// setKioskPolicies keeps Windows Sign out (NoLogoff), Lock (DisableLockWorkstation),
// Task Manager (DisableTaskMgr), and Fast User Switching disabled for the shared kiosk
// account at all times while cow-fus runs, and toggles Change Password / Shutdown for the lock screen.
func setKioskPolicies(blocked bool) {
	// 1. HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System
	kSystem, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Policies\System`,
		registry.SET_VALUE)
	if err == nil {
		defer kSystem.Close()
		_ = kSystem.SetDWordValue("DisableLockWorkstation", 1)
		_ = kSystem.SetDWordValue("HideFastUserSwitching", 1)
		_ = kSystem.SetDWordValue("DisableTaskMgr", 1)
		if blocked {
			_ = kSystem.SetDWordValue("DisableChangePassword", 1)
		} else {
			_ = kSystem.DeleteValue("DisableChangePassword")
		}
	} else {
		log.Printf("helper: setKioskPolicies HKCU System: %v", err)
	}

	// 2. HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer
	kExplorer, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`,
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
		log.Printf("helper: setKioskPolicies HKCU Explorer: %v", err)
	}

	// 3. HKCU\Software\Policies\Microsoft\Windows\System
	kPoliciesSys, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Policies\Microsoft\Windows\System`,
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

func clearKioskPolicies() {
	if kSystem, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Policies\System`, registry.SET_VALUE); err == nil {
		_ = kSystem.DeleteValue("DisableTaskMgr")
		_ = kSystem.DeleteValue("DisableLockWorkstation")
		_ = kSystem.DeleteValue("DisableChangePassword")
		_ = kSystem.DeleteValue("HideFastUserSwitching")
		kSystem.Close()
	}
	if kExplorer, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, registry.SET_VALUE); err == nil {
		_ = kExplorer.DeleteValue("NoLogoff")
		_ = kExplorer.DeleteValue("StartMenuLogOff")
		_ = kExplorer.DeleteValue("NoClose")
		kExplorer.Close()
	}
	if kPoliciesSys, _, err := registry.CreateKey(registry.CURRENT_USER,
		`Software\Policies\Microsoft\Windows\System`, registry.SET_VALUE); err == nil {
		_ = kPoliciesSys.DeleteValue("DisableChangePassword")
		kPoliciesSys.Close()
	}
}

type netResourceW struct {
	dwScope       uint32
	dwType        uint32
	dwDisplayType uint32
	dwUsage       uint32
	lpLocalName   *uint16
	lpRemoteName  *uint16
	lpComment     *uint16
	lpProvider    *uint16
}

const (
	resourceTypeDisk = 0x00000001
	connectTemporary = 0x00000004
)

func screenResolution() (int, int) {
	const (
		smCxScreen = 0
		smCyScreen = 1
	)
	w, _, _ := pGetSystemMetrics.Call(smCxScreen)
	h, _, _ := pGetSystemMetrics.Call(smCyScreen)
	if w == 0 || h == 0 {
		return 1920, 1080
	}
	return int(w), int(h)
}

// grantSIDAccess adds a scoped ACE for sid to a window station or desktop handle.
func grantSIDAccess(h uintptr, sid *windows.SID, mask windows.ACCESS_MASK) {
	if h == 0 || sid == nil {
		return
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(h), windows.SE_WINDOW_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return
	}
	oldDacl, _, _ := sd.DACL()
	newDacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, oldDacl)
	if err != nil {
		return
	}
	if err := windows.SetSecurityInfo(windows.Handle(h), windows.SE_WINDOW_OBJECT,
		windows.DACL_SECURITY_INFORMATION, nil, nil, newDacl, nil); err != nil {
		log.Printf("helper: grant SID %s access: %v", sid.String(), err)
	}
}

// grantInteractiveAccess adds a scoped ACE for INTERACTIVE (S-1-5-4) to a window
// station or desktop handle, excluding WRITE_DAC, WRITE_OWNER, DELETE,
// DESKTOP_HOOKCONTROL, journal rights, and DESKTOP_SWITCHDESKTOP.
func grantInteractiveAccess(h uintptr, mask windows.ACCESS_MASK) {
	if h == 0 {
		return
	}
	interactive, err := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	if err != nil {
		return
	}
	grantSIDAccess(h, interactive, mask)
}

// protectLockDesktopDACL applies a Protected DACL to CowLock granting full access only
// to SYSTEM and Administrators, restricting OWNER RIGHTS (OW) to READ_CONTROL, and
// granting access exclusively to lockSID when configured (falling back to minimal
// INTERACTIVE access without hook/journal/switch rights when no lock user is set).
func protectLockDesktopDACL(h uintptr, lockSID string) {
	if h == 0 {
		return
	}
	clientTrustee := "IU"
	if s := strings.TrimSpace(lockSID); s != "" {
		if _, err := windows.StringToSid(s); err == nil {
			clientTrustee = s
		} else {
			log.Printf("helper: invalid COW_FUS_LOCK_SID %q: %v", s, err)
		}
	}
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;RC;;;OW)(A;;0x000200C7;;;" + clientTrustee + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return
	}
	owner, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if owner != nil {
		if err := windows.SetSecurityInfo(windows.Handle(h), windows.SE_WINDOW_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, dacl, nil); err == nil {
			return
		}
	}
	if err := windows.SetSecurityInfo(windows.Handle(h), windows.SE_WINDOW_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		log.Printf("helper: protect CowLock DACL: %v", err)
	}
}

func clearClipboard() {
	if r, _, _ := pOpenClipboard.Call(0); r != 0 {
		pEmptyClipboard.Call()
		pCloseClipboard.Call()
	}
}

const (
	genericAll          = 0x10000000
	desktopReadObjects  = 0x0001
	desktopSwitchAccess = 0x0100
	uoiName             = 2
	lockDesktopName     = "CowLock"
)

type lastInputInfo struct{ cbSize, dwTime uint32 }

// elapsedTickMs computes unsigned 32-bit wraparound-safe elapsed milliseconds.
func elapsedTickMs(now, last uint32) uint32 {
	return now - last
}

func idleMs() uint32 {
	li := lastInputInfo{cbSize: uint32(unsafe.Sizeof(lastInputInfo{}))}
	if r, _, _ := pLastInput.Call(uintptr(unsafe.Pointer(&li))); r == 0 {
		return 0
	}
	t, _, _ := pTickCount.Call()
	return elapsedTickMs(uint32(t), li.dwTime)
}

func inputDesktopName() string {
	h, _, _ := pOpenInputDesktop.Call(0, 0, desktopReadObjects)
	if h == 0 {
		return ""
	}
	defer pCloseDesktop.Call(h)
	var buf [64]uint16
	var needed uint32
	r, _, _ := pGetUserObjectInfo.Call(
		h,
		uoiName,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

type desktops struct {
	lock, def uintptr
	want      atomic.Value // string: "lock" | "default"
}

func openDesktops(lockSID string) (*desktops, error) {
	if winsta, _, _ := pGetProcessWinSta.Call(); winsta != 0 {
		grantInteractiveAccess(winsta, winstaClientAccess)
		if s := strings.TrimSpace(lockSID); s != "" {
			if sid, err := windows.StringToSid(s); err == nil {
				grantSIDAccess(winsta, sid, winstaClientAccess)
			}
		}
	}
	l, _, e := pCreateDesktop.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(lockDesktopName))),
		0, 0, 0, genericAll, 0)
	if l == 0 {
		return nil, e
	}
	protectLockDesktopDACL(l, lockSID)
	d, _, e := pOpenDesktop.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Default"))),
		0, 0, genericAll)
	if d == 0 {
		d, _, e = pOpenDesktop.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Default"))),
			0, 0, desktopSwitchAccess)
		if d == 0 {
			return nil, e
		}
	} else {
		grantInteractiveAccess(d, desktopClientAccess)
	}
	return &desktops{lock: l, def: d}, nil
}

func (d *desktops) switchTo(name string) {
	d.want.Store(name)
	if name == "lock" {
		clearClipboard()
		setKioskPolicies(true)
	} else if name == "default" {
		setKioskPolicies(false)
	}
	h := d.def
	if name == "lock" {
		h = d.lock
	}
	for i := 0; i < 10; i++ { // can fail briefly while a secure desktop (Winlogon/UAC/CAD) is up
		if r, _, _ := pSwitchDesktop.Call(h); r != 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	log.Printf("helper: SwitchDesktop(%s) deferred until secure desktop exits", name)
}

func (d *desktops) enforceLoop() {
	for range time.Tick(200 * time.Millisecond) {
		want, _ := d.want.Load().(string)
		if want == "" {
			continue
		}
		cur := inputDesktopName()
		if cur == "" {
			// Secure desktop is active (e.g. Ctrl+Alt+Del)
			if want == "lock" {
				// Dismiss the Ctrl+Alt+Del screen immediately by simulating Escape
				pKeybdEvent.Call(vkEscape, 0, 0, 0)
				pKeybdEvent.Call(vkEscape, 0, 2 /* KEYEVENTF_KEYUP */, 0)
			}
			continue
		}
		if want == "lock" && !strings.EqualFold(cur, lockDesktopName) {
			pSwitchDesktop.Call(d.lock)
		} else if want == "default" && strings.EqualFold(cur, lockDesktopName) {
			pSwitchDesktop.Call(d.def)
		}
	}
}

func runHelper(args []string) {
	envTok := os.Getenv("COW_FUS_HELPER_TOKEN")
	_ = os.Unsetenv("COW_FUS_HELPER_TOKEN")
	lockSID := strings.TrimSpace(os.Getenv("COW_FUS_LOCK_SID"))
	_ = os.Unsetenv("COW_FUS_LOCK_SID")

	fs := flag.NewFlagSet("helper", flag.ExitOnError)
	server := fs.String("server", "http://127.0.0.1:8765", "service address")
	token := fs.String("token", "", "shared token")
	debugMode := fs.Bool("debug", false, "dev/debug mode: restore default desktop on exit")
	fs.Parse(args)
	if *token == "" {
		*token = envTok
	}

	// Set up log file so helper errors and explorer launch results are captured
	if pData := os.Getenv("ProgramData"); pData != "" {
		dir := filepath.Join(pData, "cow-fus")
		_ = os.MkdirAll(dir, 0o750)
		logPath := filepath.Join(dir, "helper.log")
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			log.SetOutput(f)
		}
	}

	ds, err := openDesktops(lockSID)
	if err != nil {
		log.Fatalf("helper: desktops: %v", err)
	}
	// Only fail open in interactive dev/run mode; production service mode stays fail-closed on CowLock.
	if *debugMode {
		defer ds.switchTo("default")
		defer clearKioskPolicies()
	}
	activeDesktops = ds

	// Prevent Windows sleep/standby from triggering a wake-to-Windows-lockscreen prompt
	const (
		esContinuous     = 0x80000000
		esSystemRequired = 0x00000001
	)
	pSetThreadExecutionState.Call(esContinuous | esSystemRequired)

	// Initial policy lockdown for the login screen
	setKioskPolicies(true)

	// Attach a low-level keyboard hook directly to the CowLock desktop
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		time.Sleep(300 * time.Millisecond)
		if r, _, err := pSetThreadDesktop.Call(ds.lock); r == 0 {
			log.Printf("helper: SetThreadDesktop(CowLock): %v", err)
			return
		}
		hLockHook, _, err := pSetWindowsHookEx.Call(whKeyboardLL, llHookCB, 0, 0)
		if hLockHook == 0 {
			log.Printf("helper: SetWindowsHookEx(CowLock): %v", err)
			return
		}
		defer pUnhookWindowsHookEx.Call(hLockHook)
		log.Printf("helper: keyboard hook active on CowLock desktop")
		var msg struct {
			hwnd    uintptr
			message uint32
			wParam  uintptr
			lParam  uintptr
			time    uint32
			pt      struct{ x, y int32 }
		}
		for {
			r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if r == 0 || r == uintptr(^uintptr(0)) {
				break
			}
		}
	}()

	go ds.enforceLoop()

	// Clean up any stale mapped drives and Explorer windows from previous sessions
	unmapUserDrives()

	ehrClient := ehr.NewClient()

	client := &http.Client{Timeout: 20 * time.Second}
	call := func(method, path string) (*http.Response, error) {
		req, _ := http.NewRequest(method, *server+path, nil)
		req.Header.Set("X-Helper-Token", *token)
		return client.Do(req)
	}

	var failures atomic.Int32
	go func() { // heartbeat + idle report + screen metrics
		for range time.Tick(time.Second) {
			sw, sh := screenResolution()
			resp, err := call("POST", fmt.Sprintf("/helper/hb?idle_ms=%d&sw=%d&sh=%d", idleMs(), sw, sh))
			if err != nil || resp.StatusCode != 200 {
				failures.Add(1)
			} else {
				failures.Store(0)
			}
			if resp != nil {
				resp.Body.Close()
			}
		}
	}()

	// Forward Win+L hotkey triggers from the Default-desktop keyboard hook to the service
	go func() {
		for range winLockCh {
			log.Printf("helper: Win+L intercepted, locking cow-fus session")
			if resp, err := call("POST", "/helper/lock"); err == nil && resp != nil {
				resp.Body.Close()
			}
		}
	}()

	// Listen for Win+E and Win+L on the Default desktop (requires a GetMessage loop on this OS thread).
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		hDefHook, _, err := pSetWindowsHookEx.Call(whKeyboardLL, llHookCB, 0, 0)
		if hDefHook != 0 {
			defer pUnhookWindowsHookEx.Call(hDefHook)
			log.Printf("helper: keyboard hook active on Default desktop (Win+L -> cow-fus lock)")
		} else {
			log.Printf("helper: SetWindowsHookEx(Default): %v", err)
		}
		const (
			modWin      = 0x0008
			modNoRepeat = 0x4000
			vkE         = 0x45
			wmHotkey    = 0x0312
			hkExplorer  = 1
			hkLock      = 2
		)
		pRegisterHotKey.Call(0, hkExplorer, modWin|modNoRepeat, vkE)
		pRegisterHotKey.Call(0, hkLock, modWin|modNoRepeat, vkL)
		type msg struct {
			hwnd    uintptr
			message uint32
			wParam  uintptr
			lParam  uintptr
			time    uint32
			pt      struct{ x, y int32 }
		}
		var m msg
		for {
			r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				return
			}
			if m.message == wmHotkey {
				switch m.wParam {
				case hkExplorer:
					if resp, err := call("POST", "/helper/explorer"); err == nil && resp != nil {
						resp.Body.Close()
					}
				case hkLock:
					select {
					case winLockCh <- struct{}{}:
					default:
					}
				}
			}
		}
	}()

	for {
		if failures.Load() > 10 {
			if *debugMode {
				log.Printf("helper: service unreachable (debug mode), restoring default desktop and exiting")
				ds.switchTo("default")
			} else {
				log.Printf("helper: service unreachable, failing closed on lock desktop and exiting")
			}
			os.Exit(1)
		}
		resp, err := call("GET", "/helper/poll")
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			continue
		}
		rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil {
			continue
		}
		c, err := decryptHelperCmd(*token, rawBody)
		if err != nil {
			continue
		}
		var cmdErr error
		switch c.Cmd {
		case "switch":
			ds.switchTo(c.Desktop)
		case "closeapp":
			closeWindowsOf(c.PIDs) // WM_CLOSE: the app may save and exit by itself
		case "closeotherapps":
			closeOtherAppsOnDesktop(ds.def, c.PIDs, c.KeepApp, c.KeepTitle, time.Duration(c.GraceMs)*time.Millisecond)
		case "mapdrives":
			mapUserDrives(c.Domain, c.Username, c.Password, c.Shared, c.Personal)
		case "unmapdrives":
			unmapUserDrives()
		case "openexplorer":
			go spawnNativeExplorer(c.Share)
		case "ehrlogin":
			ecfg := ehr.Config{
				Type:           c.EHRType,
				DLLPath:        c.JABDLL,
				WindowTitle:    c.WindowTitle,
				WindowClass:    c.WindowClass,
				LoginDialog:    c.LoginDialog,
				UserField:      c.UserField,
				UserID:         c.UserID,
				PassField:      c.PassField,
				PassID:         c.PassID,
				OKButton:       c.OKButton,
				OKID:           c.OKID,
				LogoutButton:   c.LogoutButton,
				LogoutID:       c.LogoutID,
				LogoutShortcut: c.LogoutShortcut,
				LogoutURL:      c.LogoutURL,
				AllowedPIDs:    c.PIDs,
			}
			timeout := time.Duration(c.TimeoutMs) * time.Millisecond
			if err := ehrClient.Login(ds.def, ecfg, c.Username, c.Password, timeout); err != nil {
				cmdErr = err
				log.Printf("helper: ehrlogin failed: %v", err)
			}
		case "ehrlogout":
			ecfg := ehr.Config{
				Type:           c.EHRType,
				DLLPath:        c.JABDLL,
				WindowTitle:    c.WindowTitle,
				WindowClass:    c.WindowClass,
				LoginDialog:    c.LoginDialog,
				PassField:      c.PassField,
				PassID:         c.PassID,
				LogoutButton:   c.LogoutButton,
				LogoutID:       c.LogoutID,
				LogoutShortcut: c.LogoutShortcut,
				LogoutURL:      c.LogoutURL,
				AllowedPIDs:    c.PIDs,
			}
			timeout := time.Duration(c.TimeoutMs) * time.Millisecond
			if err := ehrClient.Logout(ds.def, ecfg, timeout); err != nil {
				cmdErr = err
				log.Printf("helper: ehrlogout failed: %v", err)
			}
		}
		ackURL := "/helper/ack?id=" + url.QueryEscape(c.ID)
		if cmdErr != nil {
			msg := cmdErr.Error()
			if len(msg) > 256 {
				msg = msg[:256]
			}
			ackURL += "&err=" + url.QueryEscape(msg)
		}
		if r, err := call("POST", ackURL); err == nil {
			r.Body.Close()
		}
	}
}

const wmClose = 0x0010

var (
	enumWinMu          sync.Mutex
	closeTargets       map[uint32]bool
	otherKeepSet       map[uint32]bool
	otherKeepBase      string
	otherHasKeepPIDs   bool
	otherVictimWindows []uintptr
	otherVictimPIDs    map[uint32]string
	explorerHwnds      []windows.HWND

	enumCloseCB = syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		var pid uint32
		pWinPid.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if closeTargets[pid] {
			pPostMessage.Call(hwnd, wmClose, 0, 0)
		}
		return 1 // continue enumeration
	})

	enumOtherAppsCB = syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		vis, _, _ := pIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		var pid uint32
		pWinPid.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid == 0 || otherKeepSet[pid] {
			return 1
		}
		exePath := processExePath(pid)
		if exePath == "" || isProtectedShellProcess(exePath) {
			return 1
		}
		exe := strings.ToLower(filepath.Base(exePath))
		if !otherHasKeepPIDs && otherKeepBase != "" && exe == otherKeepBase {
			return 1
		}
		otherVictimWindows = append(otherVictimWindows, hwnd)
		otherVictimPIDs[pid] = exe
		return 1
	})

	enumExplorerCB = syscall.NewCallback(func(hwnd windows.HWND, _ uintptr) uintptr {
		var className [256]uint16
		r, _, _ := pGetClassName.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&className[0])), uintptr(len(className)))
		if r > 0 && windows.UTF16ToString(className[:r]) == "CabinetWClass" {
			explorerHwnds = append(explorerHwnds, hwnd)
		}
		return 1
	})
)

// closeWindowsOf posts WM_CLOSE to every top-level window owned by one of pids.
func closeWindowsOf(pids []uint32) {
	enumWinMu.Lock()
	defer enumWinMu.Unlock()
	closeTargets = make(map[uint32]bool, len(pids))
	for _, p := range pids {
		closeTargets[p] = true
	}
	pEnumWindows.Call(enumCloseCB, 0)
	closeTargets = nil
}

var protectedShellExes = map[string]bool{
	"explorer.exe":                true,
	"cow-fus.exe":                 true,
	"shellexperiencehost.exe":     true,
	"startmenuexperiencehost.exe": true,
	"searchhost.exe":              true,
	"searchapp.exe":               true,
	"textinputhost.exe":           true,
	"lockapp.exe":                 true,
	"dwm.exe":                     true,
	"sihost.exe":                  true,
	"ctfmon.exe":                  true,
	"taskhostw.exe":               true,
	"runtimebroker.exe":           true,
	"conhost.exe":                 true,
	"applicationframehost.exe":    true,
}

func processExePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var buf [windows.MAX_PATH]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil || size == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

var uwpShellExes = map[string]bool{
	"shellexperiencehost.exe":     true,
	"startmenuexperiencehost.exe": true,
	"searchhost.exe":              true,
	"searchapp.exe":               true,
	"textinputhost.exe":           true,
	"lockapp.exe":                 true,
}

func isProtectedShellProcess(fullPath string) bool {
	s := strings.TrimSpace(fullPath)
	if s == "" || strings.HasPrefix(s, `\\`) || !filepath.IsAbs(s) {
		return false
	}
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg == ".." {
			return false
		}
	}
	clean := strings.ToLower(filepath.Clean(s))
	base := filepath.Base(clean)
	if !protectedShellExes[base] {
		return false
	}
	if base == "cow-fus.exe" {
		if self, err := os.Executable(); err == nil && self != "" {
			if clean == strings.ToLower(filepath.Clean(self)) {
				return true
			}
		}
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		pfExe := strings.ToLower(filepath.Clean(filepath.Join(pf, "cow-fus", "cow-fus.exe")))
		return clean == pfExe
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sysClean := strings.ToLower(filepath.Clean(sysRoot))
	dir := filepath.Dir(clean)
	if base == "explorer.exe" {
		return dir == sysClean
	}
	if dir == filepath.Join(sysClean, "system32") || dir == filepath.Join(sysClean, "syswow64") {
		return true
	}
	if uwpShellExes[base] && filepath.Dir(dir) == filepath.Join(sysClean, "systemapps") {
		return true
	}
	return false
}

func isProcessAlive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	return code == stillActive
}

// closeOtherAppsOnDesktop closes all visible and windowless user applications on the Default desktop
// except the configured EHR app (keepPIDs from Job Object, or keepAppExe fallback when no PIDs),
// cow-fus itself, and core Windows shell hosts.
func closeOtherAppsOnDesktop(hDesk uintptr, keepPIDs []uint32, keepAppExe, _ string, grace time.Duration) {
	clearClipboard()
	keepSet := make(map[uint32]bool, len(keepPIDs)+1)
	keepSet[uint32(os.Getpid())] = true
	for _, p := range keepPIDs {
		keepSet[p] = true
	}
	keepBase := strings.ToLower(strings.TrimSpace(filepath.Base(keepAppExe)))
	if keepBase == "." || keepBase == `\` || keepBase == "/" {
		keepBase = ""
	}

	enumWinMu.Lock()
	otherKeepSet = keepSet
	otherKeepBase = keepBase
	otherHasKeepPIDs = len(keepPIDs) > 0
	otherVictimWindows = nil
	otherVictimPIDs = make(map[uint32]string)
	pEnumDesktopWindows.Call(hDesk, enumOtherAppsCB, 0)
	victimWindows := otherVictimWindows
	victimPIDs := otherVictimPIDs
	otherKeepSet = nil
	otherKeepBase = ""
	otherHasKeepPIDs = false
	otherVictimWindows = nil
	otherVictimPIDs = nil
	enumWinMu.Unlock()

	if len(victimWindows) > 0 {
		for _, hwnd := range victimWindows {
			pPostMessage.Call(hwnd, wmClose, 0, 0)
		}
		log.Printf("helper: sent WM_CLOSE to %d window(s) across %d other app(s) on user switch (kept app=%q)", len(victimWindows), len(victimPIDs), keepBase)

		if grace <= 0 {
			grace = 2 * time.Second
		}
		if grace > 3*time.Second {
			grace = 3 * time.Second
		}
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) {
			remaining := 0
			for pid, exe := range victimPIDs {
				if exe == "applicationframehost.exe" {
					continue
				}
				if isProcessAlive(pid) {
					remaining++
				}
			}
			if remaining == 0 {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}

		for pid, exe := range victimPIDs {
			if exe == "applicationframehost.exe" || !isProcessAlive(pid) {
				continue
			}
			if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
				_ = windows.TerminateProcess(h, 1)
				windows.CloseHandle(h)
				log.Printf("helper: terminated remaining app %s (PID %d) after grace period", exe, pid)
			}
		}
	}

	// Terminate any windowless/background user processes owned by the shared kiosk user
	// that are not in keepSet or protectedShellExes.
	terminateRemainingUserProcesses(keepSet, keepBase, len(keepPIDs) > 0)
}

func terminateRemainingUserProcesses(keepSet map[uint32]bool, keepBase string, hasKeepPIDs bool) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return
	}
	for {
		pid := pe.ProcessID
		if pid > 4 && !keepSet[pid] {
			exePath := processExePath(pid)
			if exePath != "" && !isProtectedShellProcess(exePath) {
				exe := strings.ToLower(filepath.Base(exePath))
				if hasKeepPIDs || keepBase == "" || exe != keepBase {
					if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid); err == nil {
						_ = windows.TerminateProcess(h, 1)
						windows.CloseHandle(h)
						log.Printf("helper: terminated background user process %s (PID %d)", exe, pid)
					}
				}
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
}

var driveMu sync.Mutex

func notifyShellDrive(driveLetter string, added bool) {
	const (
		shcneDriveRemoved = 0x00000080
		shcneDriveAdd     = 0x00000100
		shcnfPathW        = 0x0005
		shcnfFlush        = 0x1000
	)
	ev := uintptr(shcneDriveRemoved)
	if added {
		ev = uintptr(shcneDriveAdd)
	}
	p16, err := windows.UTF16PtrFromString(driveLetter + `\`)
	if err == nil {
		procSHChangeNotify.Call(ev, shcnfPathW|shcnfFlush, uintptr(unsafe.Pointer(p16)), 0)
	}
}

func mapUserDrives(domain, username, password, shared, personal string) {
	if username == "" || password == "" {
		return
	}
	driveMu.Lock()
	defer driveMu.Unlock()

	domStr, usrStr := splitDomainUser(username, domain)
	fullUser := usrStr
	if domStr != "" {
		fullUser = domStr + `\` + usrStr
	}

	// 1. Cleanly unmap any stale G: and U: drives and SMB sessions first
	unmapUserDrivesLocked()

	// 2. Map G: -> shared (e.g. \\filesrvr1\Gedeeld)
	if shared != "" {
		if err := connectDrive("G:", shared, fullUser, password); err != nil {
			log.Printf("helper: failed to map G: -> %s: %v", shared, err)
		} else {
			log.Printf("helper: successfully mapped G: -> %s as %s", shared, fullUser)
		}
	}

	// 3. Map U: -> personal (e.g. \\filesrvr1\personal\username)
	if personal != "" {
		if err := connectDrive("U:", personal, fullUser, password); err != nil {
			log.Printf("helper: failed to map U: -> %s: %v", personal, err)
		} else {
			log.Printf("helper: successfully mapped U: -> %s as %s", personal, fullUser)
			if err := setDocumentsFolder(`U:\`); err != nil {
				log.Printf("helper: failed to redirect Documents -> U:\\: %v", err)
			} else {
				log.Printf("helper: redirected Documents -> U:\\")
			}
		}
	}
}

func connectDrive(local, remote, username, password string) error {
	local16, err := windows.UTF16PtrFromString(local)
	if err != nil {
		return err
	}
	remote16, err := windows.UTF16PtrFromString(remote)
	if err != nil {
		return err
	}
	usr16, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return err
	}
	pwdSlice, err := windows.UTF16FromString(password)
	if err != nil {
		return err
	}
	defer clear(pwdSlice)
	pwd16 := &pwdSlice[0]

	// Cancel any existing connection on this drive letter first
	procWNetCancelConnection2W.Call(uintptr(unsafe.Pointer(local16)), 1, 1)
	procWNetCancelConnection2W.Call(uintptr(unsafe.Pointer(local16)), 0, 1)

	nr := netResourceW{
		dwType:       resourceTypeDisk,
		lpLocalName:  local16,
		lpRemoteName: remote16,
	}
	r, _, _ := procWNetAddConnection2W.Call(
		uintptr(unsafe.Pointer(&nr)),
		uintptr(unsafe.Pointer(pwd16)),
		uintptr(unsafe.Pointer(usr16)),
		connectTemporary,
	)
	if r != 0 {
		return fmt.Errorf("WNetAddConnection2W error %d", r)
	}
	notifyShellDrive(local, true)
	return nil
}

func unmapUserDrives() {
	driveMu.Lock()
	defer driveMu.Unlock()
	unmapUserDrivesLocked()
}

func setDocumentsFolder(targetPath string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	const coinitApartmentThreaded = 0x2
	hrInit, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	if hrInit == 0 || hrInit == 1 { // S_OK or S_FALSE
		defer procCoUninitialize.Call()
	}

	path16, err := windows.UTF16PtrFromString(targetPath)
	if err != nil {
		return err
	}
	r, _, _ := procSHSetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(windows.FOLDERID_Documents)),
		0,
		0,
		uintptr(unsafe.Pointer(path16)),
	)
	if int32(r) < 0 {
		return fmt.Errorf("SHSetKnownFolderPath(%s) failed: HRESULT 0x%08x", targetPath, uint32(r))
	}
	return nil
}

func restoreDocumentsFolder() {
	const kfFlagDefaultPath = 0x00000400
	defPath, err := windows.KnownFolderPath(windows.FOLDERID_Documents, kfFlagDefaultPath)
	if err != nil || defPath == "" {
		if prof := os.Getenv("USERPROFILE"); prof != "" {
			defPath = filepath.Join(prof, "Documents")
		}
	}
	if defPath == "" {
		return
	}
	_ = os.MkdirAll(defPath, 0o755)
	if err := setDocumentsFolder(defPath); err != nil {
		log.Printf("helper: failed to restore Documents -> %s: %v", defPath, err)
	} else {
		log.Printf("helper: restored Documents -> %s", defPath)
	}
}

func unmapUserDrivesLocked() {
	clearClipboard()
	closeExplorerWindows()
	restoreDocumentsFolder()
	drives := []string{"G:", "U:"}
	for _, d := range drives {
		d16, _ := windows.UTF16PtrFromString(d)
		procWNetCancelConnection2W.Call(uintptr(unsafe.Pointer(d16)), 1, 1)
		r, _, _ := procWNetCancelConnection2W.Call(uintptr(unsafe.Pointer(d16)), 0, 1)
		if r == 0 {
			log.Printf("helper: unmapped drive %s", d)
		}
		_ = registry.DeleteKey(registry.CURRENT_USER, `Network\`+strings.TrimSuffix(d, ":"))
		notifyShellDrive(d, false)
	}

	// Drop all cached SMB server connections (e.g. \\filesrvr1\IPC$ or previous user's UNC session)
	// so connecting to the same file server as a 2nd user never hits error 1219 or reuses User 1's session.
	cmd := exec.Command(system32Exe("net.exe"), "use", "*", "/delete", "/y")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()

	cleanKioskTempFiles()

	// Clear Explorer's cached network MountPoints2 entries so U: never displays the previous user's folder/label
	if kMP, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`, registry.ENUMERATE_SUB_KEYS|registry.SET_VALUE); err == nil {
		if names, err := kMP.ReadSubKeyNames(-1); err == nil {
			for _, name := range names {
				if strings.HasPrefix(name, "##") || strings.EqualFold(name, "G") || strings.EqualFold(name, "U") {
					_ = registry.DeleteKey(kMP, name)
				}
			}
		}
		kMP.Close()
	}
}

func cleanKioskTempFiles() {
	if tmp := os.TempDir(); tmp != "" {
		clean := filepath.Clean(tmp)
		if filepath.Dir(clean) != clean {
			_ = wipeChildren(clean)
		}
	}
	if prof := os.Getenv("USERPROFILE"); prof != "" {
		for _, sub := range []string{"Downloads", "Desktop"} {
			_ = wipeChildren(filepath.Join(prof, sub))
		}
	}
}

func closeExplorerWindows() {
	enumWinMu.Lock()
	explorerHwnds = nil
	pEnumWindows.Call(enumExplorerCB, 0)
	hwnds := explorerHwnds
	explorerHwnds = nil
	enumWinMu.Unlock()
	for _, h := range hwnds {
		pPostMessage.Call(uintptr(h), wmClose, 0, 0)
	}
	if len(hwnds) > 0 {
		time.Sleep(350 * time.Millisecond)
		log.Printf("helper: closed %d Explorer window(s)", len(hwnds))
	}
}

func spawnNativeExplorer(share string) {
	if share == "" {
		share = `::{20D04FE0-3AEA-1069-A2D8-08002B30309D}`
	}
	targetExe := `C:\Windows\explorer.exe`
	cmdline := windows.ComposeCommandLine([]string{targetExe, share})
	cl, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		log.Printf("helper: spawnNativeExplorer cmdline: %v", err)
		return
	}
	si := windows.StartupInfo{Desktop: windows.StringToUTF16Ptr(`winsta0\Default`)}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation

	err = windows.CreateProcess(
		nil,
		cl,
		nil,
		nil,
		false,
		0,
		nil,
		nil,
		&si,
		&pi,
	)
	if err != nil {
		log.Printf("helper: CreateProcess explorer.exe: %v", err)
		return
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	log.Printf("helper: successfully launched Explorer (PID %d) for %s", pi.ProcessId, share)
}
