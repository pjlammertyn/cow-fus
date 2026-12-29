//go:build windows

// Package jab provides pure-Go Windows bindings to Java Access Bridge
// (WindowsAccessBridge-64.dll) for automating Java Swing applications such as KWS.
package jab

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Config describes the UI element names and window titles of the target Java Swing EHR.
type Config struct {
	DLLPath      string   // Optional explicit path to windowsaccessbridge-64.dll (empty = auto-detect from trusted paths)
	WindowTitle  string   // Prefix of the main EHR frame title (default: "KWS")
	LoginDialog  string   // Title of the login dialog (default: "Login")
	UserField    string   // Accessible name of the username field / combo box (default: "Loginnaam")
	PassField    string   // Accessible name of the password field (default: "Paswoord")
	OKButton     string   // Accessible name of the login submit button (default: "OK")
	LogoutButton string   // Optional accessible name of a logout button/menu item (empty = Ctrl+L)
	AllowedPIDs  []uint32 // Optional allowlist of EHR process PIDs (from Job Object) to prevent window spoofing
}

func (c Config) withDefaults() Config {
	if strings.TrimSpace(c.WindowTitle) == "" {
		c.WindowTitle = "KWS"
	}
	if strings.TrimSpace(c.LoginDialog) == "" {
		c.LoginDialog = "Login"
	}
	if strings.TrimSpace(c.UserField) == "" {
		c.UserField = "Loginnaam"
	}
	if strings.TrimSpace(c.PassField) == "" {
		c.PassField = "Paswoord"
	}
	if strings.TrimSpace(c.OKButton) == "" {
		c.OKButton = "OK"
	}
	return c
}

// EnsureAccessBridgeEnabled ensures %USERPROFILE%\.accessibility.properties enables
// Java Access Bridge so any Java 9–21 JVM (including bundled JREs) exposes its Swing tree.
func EnsureAccessBridgeEnabled() error {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("USERPROFILE")
	}
	if home == "" {
		return errors.New("could not determine USERPROFILE")
	}
	path := filepath.Join(home, ".accessibility.properties")
	if b, err := os.ReadFile(path); err == nil {
		if strings.Contains(string(b), "com.sun.java.accessibility.AccessBridge") {
			return nil
		}
	}
	content := "assistive_technologies=com.sun.java.accessibility.AccessBridge\r\nscreen_magnifier_present=true\r\n"
	return os.WriteFile(path, []byte(content), 0o600)
}

// SplitCommandLine splits a command string such as
// `"C:\Program Files (x86)\JWS\Java Web Start\javaws.exe" http://example/app.jsp`
// into the executable path and its argument slice using Windows CommandLineToArgvW.
func SplitCommandLine(cmdLine string) (exe string, args []string) {
	s := strings.TrimSpace(cmdLine)
	if s == "" {
		return "", nil
	}
	// If the entire string is a path to an existing file (e.g. unquoted path with spaces),
	// return it directly without splitting on spaces.
	if _, err := os.Stat(s); err == nil {
		return s, nil
	}
	p16, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return s, nil
	}
	var argc int32
	argv, err := windows.CommandLineToArgv(p16, &argc)
	if err != nil || argc == 0 || argv == nil {
		return s, nil
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(argv)))
	out := make([]string, 0, argc)
	for i := int32(0); i < argc; i++ {
		out = append(out, windows.UTF16ToString((*argv[i])[:]))
	}
	return out[0], out[1:]
}

// ---------------------------------------------------------------- Win32 APIs

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	pEnumWindows            = modUser32.NewProc("EnumWindows")
	pEnumDesktopWindows     = modUser32.NewProc("EnumDesktopWindows")
	pIsWindowVisible        = modUser32.NewProc("IsWindowVisible")
	pIsWindow               = modUser32.NewProc("IsWindow")
	pGetWindowTextW         = modUser32.NewProc("GetWindowTextW")
	pGetClassNameW          = modUser32.NewProc("GetClassNameW")
	pGetWindowThreadProcID  = modUser32.NewProc("GetWindowThreadProcessId")
	pPeekMessageW           = modUser32.NewProc("PeekMessageW")
	pTranslateMessage       = modUser32.NewProc("TranslateMessage")
	pDispatchMessageW       = modUser32.NewProc("DispatchMessageW")
	pPostMessageW           = modUser32.NewProc("PostMessageW")
	pSetForegroundWindow    = modUser32.NewProc("SetForegroundWindow")
	pShowWindow             = modUser32.NewProc("ShowWindow")
	pIsIconic               = modUser32.NewProc("IsIconic")
	pAttachThreadInput      = modUser32.NewProc("AttachThreadInput")
	pGetKeyboardState       = modUser32.NewProc("GetKeyboardState")
	pSetKeyboardState       = modUser32.NewProc("SetKeyboardState")
	pSendInput              = modUser32.NewProc("SendInput")
	pMapVirtualKeyW         = modUser32.NewProc("MapVirtualKeyW")
	pOpenInputDesktop       = modUser32.NewProc("OpenInputDesktop")
	pCloseDesktop           = modUser32.NewProc("CloseDesktop")
	pGetUserObjectInfoW     = modUser32.NewProc("GetUserObjectInformationW")
	modKernel32             = windows.NewLazySystemDLL("kernel32.dll")
	pGetCurrentThreadID     = modKernel32.NewProc("GetCurrentThreadId")
)

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      struct{ x, y int32 }
}

type keybdInput struct {
	wVk         uint16
	wScan       uint16
	dwFlags     uint32
	time        uint32
	dwExtraInfo uintptr
}

type inputUnion struct {
	itype uint32
	_     uint32 // 64-bit alignment padding before union
	ki    keybdInput
	_     [8]byte // pad to sizeof(MOUSEINPUT) = 32 bytes; total sizeof(INPUT) = 40 bytes on amd64
}

const (
	pmRemove        = 0x0001
	wmKeyDown       = 0x0100
	wmKeyUp         = 0x0101
	wmChar          = 0x0102
	vkControl       = 0x11
	vkL             = 0x4C
	inputKeyboard   = 1
	keyEventKeyUp   = 0x0002
	swMaximize      = 3
	swRestore       = 9
	mapvkVkToVsc    = 0
)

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

type winInfo struct {
	hwnd  uintptr
	pid   uint32
	class string
	title string
}

var (
	enumWinMu   sync.Mutex
	enumWinList []winInfo
	enumWinCB   = syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		vis, _, _ := pIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		cls := getWindowClass(hwnd)
		if !strings.HasPrefix(cls, "SunAwt") {
			return 1
		}
		enumWinList = append(enumWinList, winInfo{
			hwnd:  hwnd,
			pid:   getWindowPID(hwnd),
			class: cls,
			title: getWindowTitle(hwnd),
		})
		return 1
	})
)

func enumWindows(hDesk uintptr) []winInfo {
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

// isTrustedProgramPath reports whether p is a clean, local absolute path inside
// Program Files, Program Files (x86), or System32 (no UNC paths or traversal).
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
	roots := []string{
		pf,
		pf86,
		filepath.Join(sysRoot, "System32"),
	}
	for _, r := range roots {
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

func findLoginDialog(hDesk uintptr, dialogTitle string, allowedPIDs []uint32) (winInfo, bool) {
	want := strings.TrimSpace(dialogTitle)
	for _, w := range enumWindows(hDesk) {
		if w.class == "SunAwtDialog" && strings.EqualFold(strings.TrimSpace(w.title), want) && pidAllowed(w.pid, allowedPIDs) {
			return w, true
		}
	}
	return winInfo{}, false
}

func findMainFrame(hDesk uintptr, titlePrefix string, allowedPIDs []uint32) (winInfo, bool) {
	pref := strings.ToLower(strings.TrimSpace(titlePrefix))
	for _, w := range enumWindows(hDesk) {
		if w.class == "SunAwtFrame" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(w.title)), pref) && pidAllowed(w.pid, allowedPIDs) {
			return w, true
		}
	}
	return winInfo{}, false
}

// IsLoginDialogVisible reports whether the configured EHR login dialog is currently visible on hDesk.
func IsLoginDialogVisible(hDesk uintptr, cfg Config) bool {
	cfg = cfg.withDefaults()
	_, ok := findLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs)
	return ok
}

// IsEHRRunning reports whether a visible Java Swing frame or login dialog matching cfg
// is currently present on hDesk (0 = current thread desktop).
func IsEHRRunning(hDesk uintptr, cfg Config) bool {
	cfg = cfg.withDefaults()
	if _, ok := findMainFrame(hDesk, cfg.WindowTitle, cfg.AllowedPIDs); ok {
		return true
	}
	if _, ok := findLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs); ok {
		return true
	}
	return false
}

// ---------------------------------------------------------------- JAB ABI (64-bit)

const (
	maxStringSize   = 1024
	shortStringSize = 256
	maxActionsToDo  = 32
)

// accessibleContextInfo matches AccessBridgePackages.h AccessibleContextInfo (64-bit Windows).
type accessibleContextInfo struct {
	Name                 [maxStringSize]uint16
	Description          [maxStringSize]uint16
	Role                 [shortStringSize]uint16
	RoleEnUS             [shortStringSize]uint16
	States               [shortStringSize]uint16
	StatesEnUS           [shortStringSize]uint16
	IndexInParent        int32
	ChildrenCount        int32
	X                    int32
	Y                    int32
	Width                int32
	Height               int32
	AccessibleComponent  int32
	AccessibleAction     int32
	AccessibleSelection  int32
	AccessibleText       int32
	AccessibleInterfaces int32
}

type accessibleActionInfo struct {
	Name [shortStringSize]uint16
}

type accessibleActionsToDo struct {
	ActionsCount int32
	Actions      [maxActionsToDo]accessibleActionInfo
}

// ---------------------------------------------------------------- JAB Client

type jabTask struct {
	fn   func() error
	done chan error
}

// Client owns a dedicated Win32-message-pumping OS thread hosting WindowsAccessBridge-64.dll.
type Client struct {
	mu      sync.Mutex
	dllPath string
	tasks   chan jabTask
	started bool
	ready   bool

	// Loaded inside the JAB worker thread only:
	dll                          *windows.LazyDLL
	pWindowsRun                  *windows.LazyProc
	pIsJavaWindow                *windows.LazyProc
	pGetAccessibleContextFromHWN *windows.LazyProc
	pReleaseJavaObject           *windows.LazyProc
	pGetAccessibleContextInfo    *windows.LazyProc
	pGetAccessibleChild          *windows.LazyProc
	pSetTextContents             *windows.LazyProc
	pDoAccessibleActions         *windows.LazyProc
	pRequestFocus                *windows.LazyProc
}

// NewClient creates a lazily-initialized Java Access Bridge client.
func NewClient(dllPath string) *Client {
	return &Client{
		dllPath: strings.TrimSpace(dllPath),
		tasks:   make(chan jabTask, 16),
	}
}

func (c *Client) discoverDLL(hDesk uintptr, allowedPIDs []uint32) (string, error) {
	if c.dllPath != "" {
		if !filepath.IsAbs(c.dllPath) || strings.HasPrefix(c.dllPath, `\\`) {
			return "", fmt.Errorf("ehr_jab_dll must be a local absolute path, got %q", c.dllPath)
		}
		for _, seg := range strings.FieldsFunc(c.dllPath, func(r rune) bool { return r == '\\' || r == '/' }) {
			if seg == ".." {
				return "", fmt.Errorf("ehr_jab_dll must not contain traversal segments, got %q", c.dllPath)
			}
		}
		clean := filepath.Clean(c.dllPath)
		if _, err := os.Stat(clean); err != nil {
			return "", fmt.Errorf("ehr_jab_dll %q not found: %w", clean, err)
		}
		return clean, nil
	}
	// Check the bin\ directory of trusted, allowed running Java Swing windows (bundled JRE support).
	for _, w := range enumWindows(hDesk) {
		if !pidAllowed(w.pid, allowedPIDs) {
			continue
		}
		exe := getProcessExePath(w.pid)
		if !isTrustedProgramPath(exe) {
			continue
		}
		cand := filepath.Join(filepath.Dir(exe), "windowsaccessbridge-64.dll")
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	// Fallback strictly to System32 (never CWD or PATH).
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		cand := filepath.Join(sysDir, "windowsaccessbridge-64.dll")
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	return "", errors.New("windowsaccessbridge-64.dll not found in trusted JRE or System32 directories")
}

func (c *Client) ensureStarted(hDesk uintptr, allowedPIDs []uint32) error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return nil
	}
	dllPath, err := c.discoverDLL(hDesk, allowedPIDs)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.started = true
	c.mu.Unlock()

	initCh := make(chan error, 1)
	go c.workerLoop(dllPath, initCh)
	err = <-initCh
	if err != nil {
		c.mu.Lock()
		c.started = false
		c.mu.Unlock()
		return err
	}
	return nil
}

func (c *Client) workerLoop(dllPath string, initCh chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dll := windows.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		initCh <- fmt.Errorf("load %s: %w", dllPath, err)
		return
	}
	c.dll = dll
	c.pWindowsRun = dll.NewProc("Windows_run")
	c.pIsJavaWindow = dll.NewProc("isJavaWindow")
	c.pGetAccessibleContextFromHWN = dll.NewProc("getAccessibleContextFromHWND")
	c.pReleaseJavaObject = dll.NewProc("releaseJavaObject")
	c.pGetAccessibleContextInfo = dll.NewProc("getAccessibleContextInfo")
	c.pGetAccessibleChild = dll.NewProc("getAccessibleChildFromContext")
	c.pSetTextContents = dll.NewProc("setTextContents")
	c.pDoAccessibleActions = dll.NewProc("doAccessibleActions")
	c.pRequestFocus = dll.NewProc("requestFocus")

	if err := c.pWindowsRun.Find(); err != nil {
		initCh <- fmt.Errorf("Windows_run not found in %s: %w", dllPath, err)
		return
	}
	c.pWindowsRun.Call()
	log.Printf("jab: initialized WindowsAccessBridge from %s", dllPath)

	// Pump messages briefly so JAB completes its initial handshake with running JVMs.
	c.pumpMessagesFor(350 * time.Millisecond)
	initCh <- nil

	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		c.pumpMessagesOnce()
		select {
		case task := <-c.tasks:
			c.pumpMessagesOnce()
			err := task.fn()
			c.pumpMessagesOnce()
			task.done <- err
		case <-ticker.C:
		}
	}
}

func (c *Client) pumpMessagesOnce() {
	var msg winMsg
	for i := 0; i < 64; i++ {
		r, _, _ := pPeekMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, pmRemove)
		if r == 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func (c *Client) pumpMessagesFor(d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c.pumpMessagesOnce()
		time.Sleep(15 * time.Millisecond)
	}
}

func (c *Client) run(hDesk uintptr, allowedPIDs []uint32, fn func() error) error {
	if err := c.ensureStarted(hDesk, allowedPIDs); err != nil {
		return err
	}
	done := make(chan error, 1)
	c.tasks <- jabTask{fn: fn, done: done}
	return <-done
}

// ---------------------------------------------------------------- Tree helpers (worker thread)

func (c *Client) isJavaWindow(hwnd uintptr) bool {
	r, _, _ := c.pIsJavaWindow.Call(hwnd)
	return r != 0
}

func (c *Client) getContextFromHWND(hwnd uintptr) (vmID int32, ac int64, ok bool) {
	r, _, _ := c.pGetAccessibleContextFromHWN.Call(
		hwnd,
		uintptr(unsafe.Pointer(&vmID)),
		uintptr(unsafe.Pointer(&ac)),
	)
	return vmID, ac, r != 0 && ac != 0
}

func (c *Client) releaseObject(vmID int32, obj int64) {
	if obj != 0 {
		c.pReleaseJavaObject.Call(uintptr(vmID), uintptr(obj))
	}
}

func (c *Client) getContextInfo(vmID int32, ac int64) (accessibleContextInfo, bool) {
	var info accessibleContextInfo
	r, _, _ := c.pGetAccessibleContextInfo.Call(
		uintptr(vmID),
		uintptr(ac),
		uintptr(unsafe.Pointer(&info)),
	)
	return info, r != 0
}

func (c *Client) getChild(vmID int32, ac int64, index int32) int64 {
	r, _, _ := c.pGetAccessibleChild.Call(uintptr(vmID), uintptr(ac), uintptr(index))
	return int64(r)
}

func (c *Client) setTextContents(vmID int32, ac int64, text string) bool {
	u16, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return false
	}
	r, _, _ := c.pSetTextContents.Call(uintptr(vmID), uintptr(ac), uintptr(unsafe.Pointer(u16)))
	return r != 0
}

func (c *Client) doClick(vmID int32, ac int64) bool {
	var actions accessibleActionsToDo
	actions.ActionsCount = 1
	clickU16, _ := windows.UTF16FromString("click")
	copy(actions.Actions[0].Name[:], clickU16)
	var failure int32 = -1
	r, _, _ := c.pDoAccessibleActions.Call(
		uintptr(vmID),
		uintptr(ac),
		uintptr(unsafe.Pointer(&actions)),
		uintptr(unsafe.Pointer(&failure)),
	)
	return r != 0
}

func (c *Client) requestFocus(vmID int32, ac int64) {
	c.pRequestFocus.Call(uintptr(vmID), uintptr(ac))
}

func utf16ArrayToString(a []uint16) string {
	return strings.TrimSpace(windows.UTF16ToString(a))
}

type loginHandles struct {
	userAC int64
	passAC int64
	okAC   int64
}

func (h *loginHandles) releaseAll(c *Client, vmID int32) {
	c.releaseObject(vmID, h.userAC)
	c.releaseObject(vmID, h.passAC)
	c.releaseObject(vmID, h.okAC)
}

// walkLoginDialog walks the Swing accessibility tree rooted at ac to locate:
//   - username text field (either a "text" control directly named cfg.UserField,
//     or a "text" child inside a "combo box" named cfg.UserField)
//   - password text field ("password text" named cfg.PassField)
//   - OK submit button ("push button" named cfg.OKButton)
func (c *Client) walkLoginDialog(vmID int32, ac int64, cfg Config, inUserCombo bool, depth int, out *loginHandles) {
	if ac == 0 || depth > 16 {
		return
	}
	if out.userAC != 0 && out.passAC != 0 && out.okAC != 0 {
		return
	}
	info, ok := c.getContextInfo(vmID, ac)
	if !ok {
		return
	}
	name := utf16ArrayToString(info.Name[:])
	role := strings.ToLower(utf16ArrayToString(info.RoleEnUS[:]))
	if role == "" {
		role = strings.ToLower(utf16ArrayToString(info.Role[:]))
	}

	isUserCombo := inUserCombo || (role == "combo box" && strings.EqualFold(name, cfg.UserField))

	keep := false
	if out.userAC == 0 && role == "text" && (inUserCombo || strings.EqualFold(name, cfg.UserField)) {
		out.userAC = ac
		keep = true
	} else if out.passAC == 0 && (role == "password text" || role == "text") && strings.EqualFold(name, cfg.PassField) {
		out.passAC = ac
		keep = true
	} else if out.okAC == 0 && role == "push button" && strings.EqualFold(name, cfg.OKButton) {
		out.okAC = ac
		keep = true
	}

	for i := int32(0); i < info.ChildrenCount && i < 128; i++ {
		if out.userAC != 0 && out.passAC != 0 && out.okAC != 0 {
			break
		}
		child := c.getChild(vmID, ac, i)
		if child == 0 {
			continue
		}
		prevUser, prevPass, prevOK := out.userAC, out.passAC, out.okAC
		c.walkLoginDialog(vmID, child, cfg, isUserCombo, depth+1, out)
		// Release child unless it was retained in out.
		if child != out.userAC && child != out.passAC && child != out.okAC {
			c.releaseObject(vmID, child)
		} else if prevUser == out.userAC && prevPass == out.passAC && prevOK == out.okAC {
			c.releaseObject(vmID, child)
		}
	}
	_ = keep
}

func (c *Client) findNamedActionControl(vmID int32, ac int64, targetName string, depth int) int64 {
	if ac == 0 || depth > 16 {
		return 0
	}
	info, ok := c.getContextInfo(vmID, ac)
	if !ok {
		return 0
	}
	name := utf16ArrayToString(info.Name[:])
	role := strings.ToLower(utf16ArrayToString(info.RoleEnUS[:]))
	if strings.EqualFold(name, targetName) && info.AccessibleAction != 0 &&
		(role == "push button" || role == "menu item" || role == "toggle button") {
		return ac
	}
	for i := int32(0); i < info.ChildrenCount && i < 128; i++ {
		child := c.getChild(vmID, ac, i)
		if child == 0 {
			continue
		}
		found := c.findNamedActionControl(vmID, child, targetName, depth+1)
		if found != 0 {
			if found != child {
				c.releaseObject(vmID, child)
			}
			return found
		}
		c.releaseObject(vmID, child)
	}
	return 0
}

// ---------------------------------------------------------------- Public Login / Logout

// Login waits for the EHR's Java Swing Login dialog on hDesk (0 = current desktop),
// fills the username and password via Java Access Bridge, clicks the OK button,
// and waits for the Login dialog to close.
func (c *Client) Login(hDesk uintptr, cfg Config, username, password string, timeout time.Duration) error {
	cfg = cfg.withDefaults()
	if username == "" || password == "" {
		return errors.New("ehr login: empty username or password")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	deadline := time.Now().Add(timeout)
	var dlg winInfo
	for {
		var ok bool
		dlg, ok = findLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs)
		if ok {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ehr login: timed out waiting for %q dialog", cfg.LoginDialog)
		}
		time.Sleep(250 * time.Millisecond)
	}

	log.Printf("jab: found login dialog %q (hwnd=0x%X pid=%d)", dlg.title, dlg.hwnd, dlg.pid)

	// Retry JAB tree resolution briefly in case the dialog just appeared and is still laying out.
	var lastErr error
	for attempt := 0; attempt < 15 && time.Now().Before(deadline); attempt++ {
		lastErr = c.run(hDesk, cfg.AllowedPIDs, func() error {
			if !c.isJavaWindow(dlg.hwnd) {
				c.pumpMessagesFor(150 * time.Millisecond)
				if !c.isJavaWindow(dlg.hwnd) {
					return fmt.Errorf("hwnd 0x%X not yet registered as a Java window", dlg.hwnd)
				}
			}
			vmID, rootAC, ok := c.getContextFromHWND(dlg.hwnd)
			if !ok {
				return fmt.Errorf("getAccessibleContextFromHWND failed for 0x%X", dlg.hwnd)
			}
			defer c.releaseObject(vmID, rootAC)

			var handles loginHandles
			c.walkLoginDialog(vmID, rootAC, cfg, false, 0, &handles)
			defer handles.releaseAll(c, vmID)

			if handles.userAC == 0 || handles.passAC == 0 || handles.okAC == 0 {
				return fmt.Errorf("login controls incomplete (user=%v pass=%v ok=%v)",
					handles.userAC != 0, handles.passAC != 0, handles.okAC != 0)
			}

			c.requestFocus(vmID, handles.userAC)
			if !c.setTextContents(vmID, handles.userAC, username) {
				return fmt.Errorf("setTextContents failed on username field %q", cfg.UserField)
			}
			c.requestFocus(vmID, handles.passAC)
			if !c.setTextContents(vmID, handles.passAC, password) {
				return fmt.Errorf("setTextContents failed on password field %q", cfg.PassField)
			}
			if !c.doClick(vmID, handles.okAC) {
				return fmt.Errorf("doAccessibleActions(click) failed on %q button", cfg.OKButton)
			}
			log.Printf("jab: submitted EHR login for %q via %q button", username, cfg.OKButton)
			return nil
		})
		if lastErr == nil {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if lastErr != nil {
		return fmt.Errorf("ehr login: %w", lastErr)
	}

	// Wait up to 10s for the Login dialog to close (confirming login succeeded).
	closeDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(closeDeadline) {
		if _, stillOpen := findLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs); !stillOpen {
			log.Printf("jab: login dialog closed — EHR login succeeded for %q", username)
			maximizeMainFrame(hDesk, cfg.WindowTitle, cfg.AllowedPIDs)
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("ehr login: %q dialog remained open after clicking %q (invalid credentials or extra prompt?)", cfg.LoginDialog, cfg.OKButton)
}

func maximizeMainFrame(hDesk uintptr, titlePrefix string, allowedPIDs []uint32) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if frame, ok := findMainFrame(hDesk, titlePrefix, allowedPIDs); ok {
			pShowWindow.Call(frame.hwnd, swMaximize)
			pSetForegroundWindow.Call(frame.hwnd)
			log.Printf("jab: maximized EHR frame %q (hwnd=0x%X)", frame.title, frame.hwnd)
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

// Logout logs out of the running EHR and waits for the Login dialog to reappear.
// If cfg.LogoutButton is set, it invokes that control via JAB (works even behind CowLock).
// Otherwise it triggers Ctrl+L on the main EHR frame.
func (c *Client) Logout(hDesk uintptr, cfg Config, timeout time.Duration) error {
	cfg = cfg.withDefaults()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	if _, already := findLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs); already {
		log.Printf("jab: EHR is already at %q dialog", cfg.LoginDialog)
		return nil
	}

	frame, ok := findMainFrame(hDesk, cfg.WindowTitle, cfg.AllowedPIDs)
	if !ok {
		return fmt.Errorf("ehr logout: no %q window found", cfg.WindowTitle)
	}
	log.Printf("jab: logging out of EHR frame %q (hwnd=0x%X pid=%d)", frame.title, frame.hwnd, frame.pid)

	// 1. Optional JAB logout button/menu item (100% focus- and desktop-independent).
	if strings.TrimSpace(cfg.LogoutButton) != "" {
		err := c.run(hDesk, cfg.AllowedPIDs, func() error {
			vmID, rootAC, ok := c.getContextFromHWND(frame.hwnd)
			if !ok {
				return fmt.Errorf("getAccessibleContextFromHWND failed for frame 0x%X", frame.hwnd)
			}
			defer c.releaseObject(vmID, rootAC)
			btnAC := c.findNamedActionControl(vmID, rootAC, cfg.LogoutButton, 0)
			if btnAC == 0 {
				return fmt.Errorf("logout control %q not found", cfg.LogoutButton)
			}
			defer c.releaseObject(vmID, btnAC)
			if !c.doClick(vmID, btnAC) {
				return fmt.Errorf("click failed on logout control %q", cfg.LogoutButton)
			}
			return nil
		})
		if err == nil {
			if waitForLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs, timeout) {
				log.Printf("jab: EHR logged out via %q", cfg.LogoutButton)
				return nil
			}
		} else {
			log.Printf("jab: logout button %q failed (%v), falling back to Ctrl+L", cfg.LogoutButton, err)
		}
	}

	// 2. Try posting Ctrl+L directly to the EHR window thread (works even while hidden behind CowLock).
	postCtrlL(frame.hwnd)
	if waitForLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs, 2500*time.Millisecond) {
		log.Printf("jab: EHR logged out via posted Ctrl+L")
		return nil
	}

	// 3. Fallback: bring frame to foreground and inject Ctrl+L via SendInput (when Default is active).
	sendInputCtrlL(frame.hwnd)
	if waitForLoginDialog(hDesk, cfg.LoginDialog, cfg.AllowedPIDs, timeout) {
		log.Printf("jab: EHR logged out via SendInput Ctrl+L")
		return nil
	}
	return fmt.Errorf("ehr logout: timed out waiting for %q dialog to reappear after Ctrl+L", cfg.LoginDialog)
}

func waitForLoginDialog(hDesk uintptr, dialogTitle string, allowedPIDs []uint32, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, ok := findLoginDialog(hDesk, dialogTitle, allowedPIDs); ok {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// postCtrlL posts a Ctrl+L sequence to hwnd while setting VK_CONTROL in its attached
// thread keyboard state so Java Swing's AWT event loop sees ControlDown=true.
func postCtrlL(hwnd uintptr) {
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
		nextState[vkControl] |= 0x80
		pSetKeyboardState.Call(uintptr(unsafe.Pointer(&nextState[0])))
		defer pSetKeyboardState.Call(uintptr(unsafe.Pointer(&prevState[0])))
	}

	scanCtrl, _, _ := pMapVirtualKeyW.Call(vkControl, mapvkVkToVsc)
	scanL, _, _ := pMapVirtualKeyW.Call(vkL, mapvkVkToVsc)
	lpCtrlDown := uintptr(1 | (scanCtrl << 16))
	lpCtrlUp := uintptr(1 | (scanCtrl << 16) | (1 << 30) | (1 << 31))
	lpLDown := uintptr(1 | (scanL << 16))
	lpLUp := uintptr(1 | (scanL << 16) | (1 << 30) | (1 << 31))

	pPostMessageW.Call(hwnd, wmKeyDown, vkControl, lpCtrlDown)
	pPostMessageW.Call(hwnd, wmKeyDown, vkL, lpLDown)
	pPostMessageW.Call(hwnd, wmChar, 0x0C /* Ctrl+L */, lpLDown)
	time.Sleep(40 * time.Millisecond)
	pPostMessageW.Call(hwnd, wmKeyUp, vkL, lpLUp)
	pPostMessageW.Call(hwnd, wmKeyUp, vkControl, lpCtrlUp)
}

func sendInputCtrlL(hwnd uintptr) {
	if r, _, _ := pIsIconic.Call(hwnd); r != 0 {
		pShowWindow.Call(hwnd, swMaximize)
	}
	pSetForegroundWindow.Call(hwnd)
	time.Sleep(150 * time.Millisecond)

	inputs := [4]inputUnion{
		{itype: inputKeyboard, ki: keybdInput{wVk: vkControl}},
		{itype: inputKeyboard, ki: keybdInput{wVk: vkL}},
		{itype: inputKeyboard, ki: keybdInput{wVk: vkL, dwFlags: keyEventKeyUp}},
		{itype: inputKeyboard, ki: keybdInput{wVk: vkControl, dwFlags: keyEventKeyUp}},
	}
	pSendInput.Call(uintptr(len(inputs)), uintptr(unsafe.Pointer(&inputs[0])), unsafe.Sizeof(inputs[0]))
}
