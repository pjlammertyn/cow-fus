//go:build windows

package ehr

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32              = windows.NewLazySystemDLL("user32.dll")
	pEnumWindows           = modUser32.NewProc("EnumWindows")
	pEnumDesktopWindows    = modUser32.NewProc("EnumDesktopWindows")
	pEnumChildWindows      = modUser32.NewProc("EnumChildWindows")
	pIsWindowVisible       = modUser32.NewProc("IsWindowVisible")
	pIsWindowEnabled       = modUser32.NewProc("IsWindowEnabled")
	pIsWindow              = modUser32.NewProc("IsWindow")
	pGetWindowTextW        = modUser32.NewProc("GetWindowTextW")
	pGetClassNameW         = modUser32.NewProc("GetClassNameW")
	pGetWindowThreadProcID = modUser32.NewProc("GetWindowThreadProcessId")
	pGetDlgCtrlID          = modUser32.NewProc("GetDlgCtrlID")
	pGetWindowLongPtrW     = modUser32.NewProc("GetWindowLongPtrW")
	pSendMessageW          = modUser32.NewProc("SendMessageW")
	pPostMessageW          = modUser32.NewProc("PostMessageW")
	pSetForegroundWindow   = modUser32.NewProc("SetForegroundWindow")
	pShowWindow            = modUser32.NewProc("ShowWindow")
	pIsIconic              = modUser32.NewProc("IsIconic")
	pAttachThreadInput     = modUser32.NewProc("AttachThreadInput")
	pGetKeyboardState      = modUser32.NewProc("GetKeyboardState")
	pSetKeyboardState      = modUser32.NewProc("SetKeyboardState")
	pSendInput             = modUser32.NewProc("SendInput")
	pMapVirtualKeyW        = modUser32.NewProc("MapVirtualKeyW")

	modKernel32         = windows.NewLazySystemDLL("kernel32.dll")
	pGetCurrentThreadID = modKernel32.NewProc("GetCurrentThreadId")
)

const (
	wmKeyDown        = 0x0100
	wmKeyUp          = 0x0101
	wmChar           = 0x0102
	wmSetText        = 0x000C
	bmClick          = 0x00F5
	esPassword       = 0x0020
	gwlStyle         = ^uintptr(15) // -16 (GWL_STYLE)
	inputKeyboard    = 1
	keyEventKeyUp    = 0x0002
	keyEventUnicode  = 0x0004
	swMaximize       = 3
	swRestore        = 9
	mapvkVkToVsc     = 0
	vkBack           = 0x08
	vkTab            = 0x09
	vkReturn         = 0x0D
	vkShift          = 0x10
	vkControl        = 0x11
	vkMenu           = 0x12 // Alt
	vkEscape         = 0x1B
	vkSpace          = 0x20
	vkDelete         = 0x2E
	vkA              = 0x41
	vkL              = 0x4C
	vkLWin           = 0x5B
)

type keybdInput struct {
	wVk         uint16
	wScan       uint16
	dwFlags     uint32
	time        uint32
	dwExtraInfo uintptr
}

type inputUnion struct {
	itype uint32
	_     uint32
	ki    keybdInput
	_     [8]byte // pad to sizeof(INPUT) = 40 bytes on amd64
}

type winInfo struct {
	hwnd  uintptr
	pid   uint32
	class string
	title string
}

func getWindowTitle(hwnd uintptr) string {
	var buf [512]uint16
	n, _, _ := pGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func getWindowClass(hwnd uintptr) string {
	var buf [256]uint16
	n, _, _ := pGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func getWindowPID(hwnd uintptr) uint32 {
	var pid uint32
	pGetWindowThreadProcID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	return pid
}

func isWindowVisible(hwnd uintptr) bool {
	r, _, _ := pIsWindowVisible.Call(hwnd)
	return r != 0
}

func isWindowAlive(hwnd uintptr) bool {
	r, _, _ := pIsWindow.Call(hwnd)
	return r != 0
}

func getProcessExePath(pid uint32) string {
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

var (
	enumWinMu   sync.Mutex
	enumWinList []winInfo
	enumWinCB   = syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		if !isWindowVisible(hwnd) {
			return 1
		}
		enumWinList = append(enumWinList, winInfo{
			hwnd:  hwnd,
			pid:   getWindowPID(hwnd),
			class: getWindowClass(hwnd),
			title: getWindowTitle(hwnd),
		})
		return 1
	})
)

func enumDesktopWindows(hDesk uintptr) []winInfo {
	enumWinMu.Lock()
	defer enumWinMu.Unlock()
	enumWinList = nil
	defer func() { enumWinList = nil }()
	if hDesk != 0 {
		pEnumDesktopWindows.Call(hDesk, enumWinCB, 0)
	} else {
		pEnumWindows.Call(enumWinCB, 0)
	}
	out := make([]winInfo, len(enumWinList))
	copy(out, enumWinList)
	return out
}

func isTrustedProgramPath(p string) bool {
	s := strings.TrimSpace(p)
	if s == "" || strings.HasPrefix(s, `\\`) || !filepath.IsAbs(s) {
		return false
	}
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg == ".." {
			return false
		}
	}
	clean := strings.ToLower(filepath.Clean(s))
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	pf86 := os.Getenv("ProgramFiles(x86)")
	if pf86 == "" {
		pf86 = `C:\Program Files (x86)`
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	for _, r := range []string{pf, pf86, filepath.Join(sysRoot, "System32")} {
		rc := strings.ToLower(filepath.Clean(r))
		if !strings.HasSuffix(rc, `\`) {
			rc += `\`
		}
		if strings.HasPrefix(clean, rc) {
			return true
		}
	}
	return false
}

func pidAllowed(pid uint32, allowed []uint32) bool {
	if pid == 0 {
		return false
	}
	if len(allowed) > 0 {
		for _, a := range allowed {
			if a == pid {
				return true
			}
		}
		return false
	}
	return isTrustedProgramPath(getProcessExePath(pid))
}

func detectToolkitByClass(class string) string {
	switch {
	case strings.HasPrefix(class, "SunAwt"):
		return TypeJAB
	case strings.HasPrefix(class, "Chrome_WidgetWin_"), class == "MozillaWindowClass":
		return TypeBrowser
	case strings.HasPrefix(class, "HwndWrapper"):
		return TypeWPF
	default:
		return ""
	}
}

func matchesClass(class, filter string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" {
		return true
	}
	c := strings.ToLower(strings.TrimSpace(class))
	if strings.HasSuffix(f, "*") {
		return strings.HasPrefix(c, strings.TrimSuffix(f, "*"))
	}
	return c == f
}

func matchesTitle(title, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	t := strings.ToLower(strings.TrimSpace(title))
	return t == p || strings.HasPrefix(t, p) || strings.Contains(t, p)
}

func matchesExactTitle(title, pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(title), p)
}

func classMatchesToolkit(class, toolkit string) bool {
	switch toolkit {
	case TypeJAB:
		return strings.HasPrefix(class, "SunAwt")
	case TypeWPF:
		return strings.HasPrefix(class, "HwndWrapper")
	case TypeBrowser:
		return strings.HasPrefix(class, "Chrome_WidgetWin_") || class == "MozillaWindowClass"
	default:
		return true
	}
}

func findWindow(hDesk uintptr, cfg Config, wantTitle string, allowEmptyTitle bool) (winInfo, bool) {
	if strings.TrimSpace(wantTitle) == "" && !allowEmptyTitle {
		return winInfo{}, false
	}
	wins := enumDesktopWindows(hDesk)
	var best winInfo
	bestScore := -1
	for _, w := range wins {
		if !pidAllowed(w.pid, cfg.AllowedPIDs) {
			continue
		}
		if !matchesClass(w.class, cfg.WindowClass) {
			continue
		}
		if strings.TrimSpace(wantTitle) != "" {
			if !matchesTitle(w.title, wantTitle) {
				continue
			}
		} else if !allowEmptyTitle || strings.TrimSpace(w.title) == "" {
			continue
		}
		score := 0
		if classMatchesToolkit(w.class, cfg.Type) {
			score += 4
		}
		if strings.TrimSpace(wantTitle) != "" {
			if matchesExactTitle(w.title, wantTitle) {
				score += 2
			} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(w.title)), strings.ToLower(strings.TrimSpace(wantTitle))) {
				score += 1
			}
		}
		if score > bestScore {
			best = w
			bestScore = score
		}
	}
	return best, bestScore >= 0
}

func findLoginWindow(hDesk uintptr, cfg Config) (winInfo, bool) {
	if strings.TrimSpace(cfg.LoginDialog) == "" {
		return winInfo{}, false
	}
	return findWindow(hDesk, cfg, cfg.LoginDialog, false)
}

func findMainWindow(hDesk uintptr, cfg Config) (winInfo, bool) {
	if strings.TrimSpace(cfg.WindowTitle) != "" {
		return findWindow(hDesk, cfg, cfg.WindowTitle, false)
	}
	// If WindowTitle is empty but AllowedPIDs or WindowClass is specified, allow matching by PID/class.
	if len(cfg.AllowedPIDs) > 0 || strings.TrimSpace(cfg.WindowClass) != "" {
		return findWindow(hDesk, cfg, "", true)
	}
	return winInfo{}, false
}

func focusWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	if r, _, _ := pIsIconic.Call(hwnd); r != 0 {
		pShowWindow.Call(hwnd, swRestore)
	}
	pSetForegroundWindow.Call(hwnd)
	time.Sleep(120 * time.Millisecond)
}

func maximizeWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	pShowWindow.Call(hwnd, swMaximize)
	pSetForegroundWindow.Call(hwnd)
}

func stripMnemonic(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "&", "")
}

// Shortcut represents a parsed keyboard combination such as "Ctrl+L" or "Ctrl+Shift+Q".
type Shortcut struct {
	Ctrl     bool
	Alt      bool
	Shift    bool
	Win      bool
	VK       uint16
	Disabled bool
}

// ParseShortcut parses a hotkey string like "Ctrl+L", "Alt+F4", or "none"/"off".
func ParseShortcut(s string) (Shortcut, error) {
	raw := strings.TrimSpace(s)
	if raw == "" || strings.EqualFold(raw, "none") || strings.EqualFold(raw, "off") {
		return Shortcut{Disabled: true}, nil
	}
	parts := strings.Split(raw, "+")
	var sc Shortcut
	var keySet bool
	for _, p := range parts {
		tok := strings.ToUpper(strings.TrimSpace(p))
		if tok == "" {
			return Shortcut{}, fmt.Errorf("invalid shortcut %q: empty segment", s)
		}
		switch tok {
		case "CTRL", "CONTROL":
			sc.Ctrl = true
		case "ALT":
			sc.Alt = true
		case "SHIFT":
			sc.Shift = true
		case "WIN", "WINDOWS", "SUPER":
			sc.Win = true
		default:
			if keySet {
				return Shortcut{}, fmt.Errorf("invalid shortcut %q: multiple keys", s)
			}
			vk, ok := lookupVK(tok)
			if !ok {
				return Shortcut{}, fmt.Errorf("invalid shortcut %q: unknown key %q", s, p)
			}
			sc.VK = vk
			keySet = true
		}
	}
	if !keySet {
		return Shortcut{}, fmt.Errorf("invalid shortcut %q: missing key", s)
	}
	return sc, nil
}

func lookupVK(tok string) (uint16, bool) {
	if len(tok) == 1 {
		ch := tok[0]
		if (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			return uint16(ch), true
		}
	}
	if strings.HasPrefix(tok, "F") && len(tok) >= 2 && len(tok) <= 3 {
		if n, err := strconv.Atoi(tok[1:]); err == nil && n >= 1 && n <= 12 {
			return uint16(0x70 + (n - 1)), true
		}
	}
	switch tok {
	case "ENTER", "RETURN":
		return vkReturn, true
	case "ESC", "ESCAPE":
		return vkEscape, true
	case "TAB":
		return vkTab, true
	case "SPACE":
		return vkSpace, true
	case "BACKSPACE", "BS":
		return vkBack, true
	case "DELETE", "DEL":
		return vkDelete, true
	default:
		return 0, false
	}
}

func postShortcut(hwnd uintptr, sc Shortcut) {
	if sc.Disabled || sc.VK == 0 || hwnd == 0 {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var pid uint32
	targetTID, _, _ := pGetWindowThreadProcID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	curTID, _, _ := pGetCurrentThreadID.Call()
	attached := false
	if targetTID != 0 && curTID != 0 && targetTID != curTID {
		if r, _, _ := pAttachThreadInput.Call(curTID, targetTID, 1); r != 0 {
			attached = true
			defer pAttachThreadInput.Call(curTID, targetTID, 0)
		}
	}

	var prevState [256]byte
	if attached {
		pGetKeyboardState.Call(uintptr(unsafe.Pointer(&prevState[0])))
		nextState := prevState
		if sc.Ctrl {
			nextState[vkControl] |= 0x80
		}
		if sc.Alt {
			nextState[vkMenu] |= 0x80
		}
		if sc.Shift {
			nextState[vkShift] |= 0x80
		}
		if sc.Win {
			nextState[vkLWin] |= 0x80
		}
		pSetKeyboardState.Call(uintptr(unsafe.Pointer(&nextState[0])))
		defer pSetKeyboardState.Call(uintptr(unsafe.Pointer(&prevState[0])))
	}

	var mods []uint16
	if sc.Ctrl {
		mods = append(mods, vkControl)
	}
	if sc.Alt {
		mods = append(mods, vkMenu)
	}
	if sc.Shift {
		mods = append(mods, vkShift)
	}
	if sc.Win {
		mods = append(mods, vkLWin)
	}

	keyDownLP := func(vk uint16) uintptr {
		scan, _, _ := pMapVirtualKeyW.Call(uintptr(vk), mapvkVkToVsc)
		return uintptr(1 | (scan << 16))
	}
	keyUpLP := func(vk uint16) uintptr {
		return keyDownLP(vk) | (1 << 30) | (1 << 31)
	}

	for _, m := range mods {
		pPostMessageW.Call(hwnd, wmKeyDown, uintptr(m), keyDownLP(m))
	}
	pPostMessageW.Call(hwnd, wmKeyDown, uintptr(sc.VK), keyDownLP(sc.VK))
	if sc.Ctrl && !sc.Alt && !sc.Win && sc.VK >= 'A' && sc.VK <= 'Z' {
		pPostMessageW.Call(hwnd, wmChar, uintptr(sc.VK-'A'+1), keyDownLP(sc.VK))
	}
	time.Sleep(40 * time.Millisecond)
	pPostMessageW.Call(hwnd, wmKeyUp, uintptr(sc.VK), keyUpLP(sc.VK))
	for i := len(mods) - 1; i >= 0; i-- {
		m := mods[i]
		pPostMessageW.Call(hwnd, wmKeyUp, uintptr(m), keyUpLP(m))
	}
}

func sendInputShortcut(hwnd uintptr, sc Shortcut) {
	if sc.Disabled || sc.VK == 0 {
		return
	}
	if hwnd != 0 {
		focusWindow(hwnd)
	}
	var mods []uint16
	if sc.Ctrl {
		mods = append(mods, vkControl)
	}
	if sc.Alt {
		mods = append(mods, vkMenu)
	}
	if sc.Shift {
		mods = append(mods, vkShift)
	}
	if sc.Win {
		mods = append(mods, vkLWin)
	}
	inputs := make([]inputUnion, 0, len(mods)*2+2)
	for _, m := range mods {
		inputs = append(inputs, inputUnion{itype: inputKeyboard, ki: keybdInput{wVk: m}})
	}
	inputs = append(inputs, inputUnion{itype: inputKeyboard, ki: keybdInput{wVk: sc.VK}})
	inputs = append(inputs, inputUnion{itype: inputKeyboard, ki: keybdInput{wVk: sc.VK, dwFlags: keyEventKeyUp}})
	for i := len(mods) - 1; i >= 0; i-- {
		inputs = append(inputs, inputUnion{itype: inputKeyboard, ki: keybdInput{wVk: mods[i], dwFlags: keyEventKeyUp}})
	}
	pSendInput.Call(uintptr(len(inputs)), uintptr(unsafe.Pointer(&inputs[0])), unsafe.Sizeof(inputs[0]))
}

func sendVK(vk uint16) {
	inputs := [2]inputUnion{
		{itype: inputKeyboard, ki: keybdInput{wVk: vk}},
		{itype: inputKeyboard, ki: keybdInput{wVk: vk, dwFlags: keyEventKeyUp}},
	}
	pSendInput.Call(uintptr(len(inputs)), uintptr(unsafe.Pointer(&inputs[0])), unsafe.Sizeof(inputs[0]))
}

func selectAllAndClear() {
	sendInputShortcut(0, Shortcut{Ctrl: true, VK: vkA})
	time.Sleep(30 * time.Millisecond)
	sendVK(vkBack)
	time.Sleep(20 * time.Millisecond)
}

func sendUnicodeText(text string) {
	if text == "" {
		return
	}
	u16 := utf16.Encode([]rune(text))
	defer clear(u16)
	inputs := make([]inputUnion, 0, len(u16)*2)
	defer clear(inputs)
	for _, unit := range u16 {
		inputs = append(inputs,
			inputUnion{itype: inputKeyboard, ki: keybdInput{wScan: unit, dwFlags: keyEventUnicode}},
			inputUnion{itype: inputKeyboard, ki: keybdInput{wScan: unit, dwFlags: keyEventUnicode | keyEventKeyUp}},
		)
	}
	if len(inputs) > 0 {
		pSendInput.Call(uintptr(len(inputs)), uintptr(unsafe.Pointer(&inputs[0])), unsafe.Sizeof(inputs[0]))
	}
}
