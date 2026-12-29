//go:build windows

package ehr

import (
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modOle32            = windows.NewLazySystemDLL("ole32.dll")
	pCoInitializeEx     = modOle32.NewProc("CoInitializeEx")
	pCoUninitialize     = modOle32.NewProc("CoUninitialize")
	pCoCreateInstance   = modOle32.NewProc("CoCreateInstance")
	modOleAut32         = windows.NewLazySystemDLL("oleaut32.dll")
	pSysAllocStringLen  = modOleAut32.NewProc("SysAllocStringLen")
	pSysFreeString      = modOleAut32.NewProc("SysFreeString")
	pSysStringLen       = modOleAut32.NewProc("SysStringLen")
)

const (
	coinitMultithreaded = 0x0
	clsctxInprocServer  = 0x1

	// IUnknown
	vtblRelease = 2

	// IUIAutomation
	vtblUIAGetRootElement       = 5
	vtblUIAElementFromHandle    = 6
	vtblUIAGetControlViewWalker = 14

	// IUIAutomationTreeWalker
	vtblWalkerGetFirstChild  = 4
	vtblWalkerGetNextSibling = 6

	// IUIAutomationElement
	vtblElemSetFocus            = 3
	vtblElemGetCurrentPatternAs = 14
	vtblElemGetControlType      = 21
	vtblElemGetName             = 23
	vtblElemGetIsEnabled        = 28
	vtblElemGetAutomationID     = 29
	vtblElemGetClassName        = 30
	vtblElemGetIsPassword       = 35

	// Pattern interfaces
	vtblInvokePatternInvoke        = 3
	vtblValuePatternSetValue       = 3
	vtblLegacyDoDefaultAction      = 4
	vtblLegacySetValue             = 5

	// UIA pattern IDs
	uiaInvokePatternID            = 10000
	uiaValuePatternID             = 10002
	uiaLegacyIAccessiblePatternID = 10018

	// UIA control type IDs
	uiaButtonControlTypeID    = 50000
	uiaComboBoxControlTypeID  = 50003
	uiaEditControlTypeID      = 50004
	uiaHyperlinkControlTypeID = 50005
	uiaMenuItemControlTypeID  = 50011
	uiaCustomControlTypeID    = 50025

	uiaMaxDepth = 24
	uiaMaxNodes = 2500
)

var (
	clsidCUIAutomation          = windows.GUID{Data1: 0xFF48DBA4, Data2: 0x60EF, Data3: 0x4201, Data4: [8]byte{0xAA, 0x87, 0x54, 0x10, 0x3E, 0xEF, 0x59, 0x4E}}
	iidIUIAutomation            = windows.GUID{Data1: 0x30CBE57D, Data2: 0xD9D0, Data3: 0x452A, Data4: [8]byte{0xAB, 0x13, 0x7A, 0xC5, 0xAC, 0x48, 0x25, 0xEE}}
	iidValuePattern             = windows.GUID{Data1: 0xA94CD8B1, Data2: 0x0844, Data3: 0x4CD6, Data4: [8]byte{0x9D, 0x2D, 0x64, 0x05, 0x37, 0xAB, 0x39, 0xE9}}
	iidInvokePattern            = windows.GUID{Data1: 0xFB377FBE, Data2: 0x8EA6, Data3: 0x46D5, Data4: [8]byte{0x9C, 0x73, 0x64, 0x99, 0x64, 0x2D, 0x30, 0x59}}
	iidLegacyIAccessiblePattern = windows.GUID{Data1: 0x828055AD, Data2: 0x355B, Data3: 0x4435, Data4: [8]byte{0x86, 0xD5, 0x3B, 0x51, 0xC1, 0x4A, 0x9B, 0x1B}}
)

type comTask struct {
	fn   func() error
	done chan error
}

type uiaClient struct {
	mu      sync.Mutex
	started bool
	tasks   chan comTask
	uia     uintptr
	walker  uintptr
}

func newUIAClient() *uiaClient {
	return &uiaClient{
		tasks: make(chan comTask, 16),
	}
}

func (c *uiaClient) ensureStarted() error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return nil
	}
	c.started = true
	c.mu.Unlock()

	initCh := make(chan error, 1)
	go c.workerLoop(initCh)
	if err := <-initCh; err != nil {
		c.mu.Lock()
		c.started = false
		c.mu.Unlock()
		return err
	}
	return nil
}

func (c *uiaClient) workerLoop(initCh chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := pCoInitializeEx.Call(0, coinitMultithreaded)
	if int32(hr) < 0 && uint32(hr) != 0x80010106 /* RPC_E_CHANGED_MODE */ {
		initCh <- fmt.Errorf("CoInitializeEx failed: HRESULT 0x%08X", uint32(hr))
		return
	}
	if hr == 0 || hr == 1 {
		defer pCoUninitialize.Call()
	}

	var uia uintptr
	hr, _, _ = pCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidCUIAutomation)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIUIAutomation)),
		uintptr(unsafe.Pointer(&uia)),
	)
	if int32(hr) < 0 || uia == 0 {
		initCh <- fmt.Errorf("CoCreateInstance(CUIAutomation) failed: HRESULT 0x%08X", uint32(hr))
		return
	}
	defer comRelease(uia)

	var walker uintptr
	hr = comCall(uia, vtblUIAGetControlViewWalker, uintptr(unsafe.Pointer(&walker)))
	if int32(hr) < 0 || walker == 0 {
		initCh <- fmt.Errorf("get_ControlViewWalker failed: HRESULT 0x%08X", uint32(hr))
		return
	}
	defer comRelease(walker)

	c.uia = uia
	c.walker = walker
	initCh <- nil

	for task := range c.tasks {
		task.done <- task.fn()
	}
}

func (c *uiaClient) run(fn func() error) error {
	if err := c.ensureStarted(); err != nil {
		return err
	}
	done := make(chan error, 1)
	c.tasks <- comTask{fn: fn, done: done}
	return <-done
}

func (c *uiaClient) smokeCheck() error {
	return c.run(func() error {
		var root uintptr
		hr := comCall(c.uia, vtblUIAGetRootElement, uintptr(unsafe.Pointer(&root)))
		if int32(hr) < 0 || root == 0 {
			return fmt.Errorf("GetRootElement failed: HRESULT 0x%08X", uint32(hr))
		}
		comRelease(root)
		return nil
	})
}

type comObject struct {
	vtbl *[40]uintptr
}

func comCall(obj uintptr, slot int, args ...uintptr) uintptr {
	var p *comObject
	*(*uintptr)(unsafe.Pointer(&p)) = obj
	proc := p.vtbl[slot]
	all := make([]uintptr, 0, len(args)+1)
	all = append(all, obj)
	all = append(all, args...)
	r, _, _ := syscall.SyscallN(proc, all...)
	return r
}

func comRelease(obj uintptr) {
	if obj != 0 {
		comCall(obj, vtblRelease)
	}
}

// bstrToString reads a BSTR safely element-by-element via unsafe.Add (checkptr-safe).
func bstrToString(bstr uintptr) string {
	if bstr == 0 {
		return ""
	}
	defer pSysFreeString.Call(bstr)
	n, _, _ := pSysStringLen.Call(bstr)
	if n == 0 {
		return ""
	}
	var base unsafe.Pointer
	*(*uintptr)(unsafe.Pointer(&base)) = bstr
	buf := make([]uint16, n)
	for i := uintptr(0); i < n; i++ {
		buf[i] = *(*uint16)(unsafe.Add(base, i*2))
	}
	return strings.TrimSpace(windows.UTF16ToString(buf))
}

func withBSTR(s string, zeroAfter bool, fn func(bstr uintptr) error) error {
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		return err
	}
	defer clear(u16)
	charLen := len(u16) - 1
	var pSrc uintptr
	if charLen > 0 {
		pSrc = uintptr(unsafe.Pointer(&u16[0]))
	}
	bstr, _, _ := pSysAllocStringLen.Call(pSrc, uintptr(charLen))
	if bstr == 0 {
		return errors.New("SysAllocStringLen failed")
	}
	defer func() {
		if zeroAfter && charLen > 0 {
			var base unsafe.Pointer
			*(*uintptr)(unsafe.Pointer(&base)) = bstr
			for i := uintptr(0); i < uintptr(charLen); i++ {
				*(*uint16)(unsafe.Add(base, i*2)) = 0
			}
		}
		pSysFreeString.Call(bstr)
	}()
	return fn(bstr)
}

func (c *uiaClient) elementFromHandle(hwnd uintptr) (uintptr, error) {
	var elem uintptr
	hr := comCall(c.uia, vtblUIAElementFromHandle, hwnd, uintptr(unsafe.Pointer(&elem)))
	if int32(hr) < 0 || elem == 0 {
		return 0, fmt.Errorf("ElementFromHandle(0x%X) failed: HRESULT 0x%08X", hwnd, uint32(hr))
	}
	return elem, nil
}

func (c *uiaClient) firstChild(elem uintptr) uintptr {
	var child uintptr
	hr := comCall(c.walker, vtblWalkerGetFirstChild, elem, uintptr(unsafe.Pointer(&child)))
	if int32(hr) < 0 {
		return 0
	}
	return child
}

func (c *uiaClient) nextSibling(elem uintptr) uintptr {
	var sib uintptr
	hr := comCall(c.walker, vtblWalkerGetNextSibling, elem, uintptr(unsafe.Pointer(&sib)))
	if int32(hr) < 0 {
		return 0
	}
	return sib
}

type uiaElemInfo struct {
	controlType  int32
	name         string
	automationID string
	className    string
	isEnabled    bool
	isPassword   bool
}

func elemInfo(elem uintptr) uiaElemInfo {
	var info uiaElemInfo
	comCall(elem, vtblElemGetControlType, uintptr(unsafe.Pointer(&info.controlType)))

	var bName, bID, bClass uintptr
	if int32(comCall(elem, vtblElemGetName, uintptr(unsafe.Pointer(&bName)))) >= 0 {
		info.name = bstrToString(bName)
	}
	if int32(comCall(elem, vtblElemGetAutomationID, uintptr(unsafe.Pointer(&bID)))) >= 0 {
		info.automationID = bstrToString(bID)
	}
	if int32(comCall(elem, vtblElemGetClassName, uintptr(unsafe.Pointer(&bClass)))) >= 0 {
		info.className = bstrToString(bClass)
	}
	var enabled, pw int32
	if int32(comCall(elem, vtblElemGetIsEnabled, uintptr(unsafe.Pointer(&enabled)))) >= 0 {
		info.isEnabled = enabled != 0
	}
	if int32(comCall(elem, vtblElemGetIsPassword, uintptr(unsafe.Pointer(&pw)))) >= 0 {
		info.isPassword = pw != 0
	}
	return info
}

func (c *uiaClient) getPattern(elem uintptr, patternID int32, iid *windows.GUID) uintptr {
	var pat uintptr
	hr := comCall(elem, vtblElemGetCurrentPatternAs, uintptr(patternID), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&pat)))
	if int32(hr) < 0 {
		return 0
	}
	return pat
}

func (c *uiaClient) setElementText(hwnd, elem uintptr, value string, isSecret bool) error {
	var valErr error
	if pat := c.getPattern(elem, uiaValuePatternID, &iidValuePattern); pat != 0 {
		valErr = withBSTR(value, isSecret, func(bstr uintptr) error {
			hr := comCall(pat, vtblValuePatternSetValue, bstr)
			if int32(hr) < 0 {
				return fmt.Errorf("ValuePattern.SetValue HRESULT 0x%08X", uint32(hr))
			}
			return nil
		})
		comRelease(pat)
		if valErr == nil {
			return nil
		}
	}

	if pat := c.getPattern(elem, uiaLegacyIAccessiblePatternID, &iidLegacyIAccessiblePattern); pat != 0 {
		err := withBSTR(value, isSecret, func(bstr uintptr) error {
			hr := comCall(pat, vtblLegacySetValue, bstr)
			if int32(hr) < 0 {
				return fmt.Errorf("LegacyIAccessible.SetValue HRESULT 0x%08X", uint32(hr))
			}
			return nil
		})
		comRelease(pat)
		if err == nil {
			return nil
		}
	}

	// Fallback for WPF PasswordBox (which omits ValuePattern for security) and custom edits.
	focusWindow(hwnd)
	comCall(elem, vtblElemSetFocus)
	time.Sleep(50 * time.Millisecond)
	selectAllAndClear()
	sendUnicodeText(value)
	return nil
}

func (c *uiaClient) invokeElement(hwnd, elem uintptr) error {
	if pat := c.getPattern(elem, uiaInvokePatternID, &iidInvokePattern); pat != 0 {
		hr := comCall(pat, vtblInvokePatternInvoke)
		comRelease(pat)
		if int32(hr) >= 0 {
			return nil
		}
	}
	if pat := c.getPattern(elem, uiaLegacyIAccessiblePatternID, &iidLegacyIAccessiblePattern); pat != 0 {
		hr := comCall(pat, vtblLegacyDoDefaultAction)
		comRelease(pat)
		if int32(hr) >= 0 {
			return nil
		}
	}
	focusWindow(hwnd)
	comCall(elem, vtblElemSetFocus)
	time.Sleep(40 * time.Millisecond)
	sendVK(vkReturn)
	return nil
}

type uiaLoginHandles struct {
	user      uintptr
	userScore int
	pass      uintptr
	passScore int
	ok        uintptr
	okScore   int
}

func (h *uiaLoginHandles) releaseAll() {
	comRelease(h.user)
	comRelease(h.pass)
	comRelease(h.ok)
	*h = uiaLoginHandles{}
}

func (h *uiaLoginHandles) replaceUser(elem uintptr, score int) bool {
	if score <= h.userScore {
		return false
	}
	comRelease(h.user)
	h.user = elem
	h.userScore = score
	return true
}

func (h *uiaLoginHandles) replacePass(elem uintptr, score int) bool {
	if score <= h.passScore {
		return false
	}
	comRelease(h.pass)
	h.pass = elem
	h.passScore = score
	return true
}

func (h *uiaLoginHandles) replaceOK(elem uintptr, score int) bool {
	if score <= h.okScore {
		return false
	}
	comRelease(h.ok)
	h.ok = elem
	h.okScore = score
	return true
}

func matchFieldScore(info uiaElemInfo, wantID, wantName string, inCombo bool) int {
	if !info.isEnabled {
		return 0
	}
	if wantID != "" && strings.EqualFold(info.automationID, wantID) {
		return 100
	}
	if info.controlType != uiaEditControlTypeID {
		return 0
	}
	if wantName != "" {
		if strings.EqualFold(info.name, wantName) || strings.EqualFold(info.automationID, wantName) {
			return 80
		}
		if strings.Contains(strings.ToLower(info.name), strings.ToLower(wantName)) ||
			strings.Contains(strings.ToLower(info.automationID), strings.ToLower(wantName)) {
			return 60
		}
	}
	if inCombo {
		return 55
	}
	return 0
}

func matchActionScore(info uiaElemInfo, wantID, wantName string, allowMenu bool) int {
	if !info.isEnabled {
		return 0
	}
	if wantID != "" && strings.EqualFold(info.automationID, wantID) {
		return 100
	}
	okRole := info.controlType == uiaButtonControlTypeID ||
		info.controlType == uiaHyperlinkControlTypeID ||
		info.controlType == uiaCustomControlTypeID ||
		(allowMenu && info.controlType == uiaMenuItemControlTypeID)
	if !okRole || wantName == "" {
		return 0
	}
	if strings.EqualFold(info.name, wantName) || strings.EqualFold(info.automationID, wantName) {
		return 80
	}
	if strings.Contains(strings.ToLower(info.name), strings.ToLower(wantName)) {
		return 60
	}
	return 0
}

func (c *uiaClient) walkLogin(elem uintptr, cfg Config, inUserCombo bool, depth int, nodes *int, out *uiaLoginHandles) bool {
	if elem == 0 || depth > uiaMaxDepth || *nodes >= uiaMaxNodes {
		return false
	}
	*nodes++
	info := elemInfo(elem)
	retained := false

	comboMatch := inUserCombo
	if info.controlType == uiaComboBoxControlTypeID && cfg.UserField != "" &&
		(strings.EqualFold(info.name, cfg.UserField) || strings.EqualFold(info.automationID, cfg.UserField)) {
		comboMatch = true
	}

	if info.isEnabled {
		pScore := matchFieldScore(info, cfg.PassID, cfg.PassField, false)
		if pScore == 0 && info.controlType == uiaEditControlTypeID && info.isPassword {
			pScore = 40
		}
		if pScore > 0 && out.replacePass(elem, pScore) {
			retained = true
		} else {
			uScore := matchFieldScore(info, cfg.UserID, cfg.UserField, comboMatch)
			if uScore == 0 && cfg.UserID == "" && cfg.UserField == "" &&
				info.controlType == uiaEditControlTypeID && !info.isPassword {
				uScore = 20
			}
			if uScore > 0 && out.replaceUser(elem, uScore) {
				retained = true
			}
		}
		if !retained {
			if oScore := matchActionScore(info, cfg.OKID, cfg.OKButton, false); oScore > 0 && out.replaceOK(elem, oScore) {
				retained = true
			}
		}
	}

	for child := c.firstChild(elem); child != 0; {
		next := c.nextSibling(child)
		if !c.walkLogin(child, cfg, comboMatch, depth+1, nodes, out) {
			comRelease(child)
		}
		child = next
		if *nodes >= uiaMaxNodes {
			comRelease(child)
			break
		}
	}
	return retained
}

func (c *uiaClient) walkLogout(elem uintptr, cfg Config, depth int, nodes *int, best *uintptr, bestScore *int) bool {
	if elem == 0 || depth > uiaMaxDepth || *nodes >= uiaMaxNodes {
		return false
	}
	*nodes++
	info := elemInfo(elem)
	retained := false
	if score := matchActionScore(info, cfg.LogoutID, cfg.LogoutButton, true); score > *bestScore {
		comRelease(*best)
		*best = elem
		*bestScore = score
		retained = true
	}
	for child := c.firstChild(elem); child != 0; {
		next := c.nextSibling(child)
		if !c.walkLogout(child, cfg, depth+1, nodes, best, bestScore) {
			comRelease(child)
		}
		child = next
		if *nodes >= uiaMaxNodes {
			comRelease(child)
			break
		}
	}
	return retained
}

func (c *uiaClient) hasPasswordField(hwnd uintptr, cfg Config) bool {
	found := false
	_ = c.run(func() error {
		root, err := c.elementFromHandle(hwnd)
		if err != nil {
			return err
		}
		defer comRelease(root)
		var h uiaLoginHandles
		nodes := 0
		if !c.walkLogin(root, cfg, false, 0, &nodes, &h) {
			defer h.releaseAll()
		} else {
			// root itself matched; clear without double release
			h = uiaLoginHandles{}
		}
		found = h.pass != 0
		return nil
	})
	return found
}

func (c *uiaClient) isLoginScreenPresent(hDesk uintptr, cfg Config) bool {
	if cfg.LoginDialog != "" {
		_, ok := findLoginWindow(hDesk, cfg)
		return ok
	}
	win, ok := findMainWindow(hDesk, cfg)
	if !ok {
		return false
	}
	return c.hasPasswordField(win.hwnd, cfg)
}

func (c *uiaClient) waitForLoginGone(hDesk uintptr, dlgHWND uintptr, cfg Config, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cfg.LoginDialog != "" {
			if !isWindowAlive(dlgHWND) || !isWindowVisible(dlgHWND) {
				if _, ok := findLoginWindow(hDesk, cfg); !ok {
					return true
				}
			}
		} else if !c.hasPasswordField(dlgHWND, cfg) {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

func (c *uiaClient) waitForLoginBack(hDesk uintptr, cfg Config, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.isLoginScreenPresent(hDesk, cfg) {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

func (c *uiaClient) login(hDesk uintptr, cfg Config, username, password string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var target winInfo
	for {
		var ok bool
		if cfg.LoginDialog != "" {
			target, ok = findLoginWindow(hDesk, cfg)
		} else {
			target, ok = findMainWindow(hDesk, cfg)
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			want := cfg.LoginDialog
			if want == "" {
				want = cfg.WindowTitle
			}
			return fmt.Errorf("ehr login (%s): timed out waiting for %q window", cfg.Type, want)
		}
		time.Sleep(250 * time.Millisecond)
	}

	log.Printf("ehr (%s): found login window %q (hwnd=0x%X class=%q pid=%d)", cfg.Type, target.title, target.hwnd, target.class, target.pid)

	var lastErr error
	for attempt := 0; attempt < 20 && time.Now().Before(deadline); attempt++ {
		lastErr = c.run(func() error {
			root, err := c.elementFromHandle(target.hwnd)
			if err != nil {
				return err
			}
			defer comRelease(root)

			var h uiaLoginHandles
			nodes := 0
			rootRetained := c.walkLogin(root, cfg, false, 0, &nodes, &h)
			defer func() {
				if rootRetained {
					if h.user == root {
						h.user = 0
					}
					if h.pass == root {
						h.pass = 0
					}
					if h.ok == root {
						h.ok = 0
					}
				}
				h.releaseAll()
			}()

			if h.user == 0 || h.pass == 0 {
				return fmt.Errorf("login controls incomplete (user=%v pass=%v ok=%v nodes=%d)",
					h.user != 0, h.pass != 0, h.ok != 0, nodes)
			}
			if err := c.setElementText(target.hwnd, h.user, username, false); err != nil {
				return fmt.Errorf("set username failed: %w", err)
			}
			if err := c.setElementText(target.hwnd, h.pass, password, true); err != nil {
				return fmt.Errorf("set password failed: %w", err)
			}
			if h.ok != 0 {
				if err := c.invokeElement(target.hwnd, h.ok); err != nil {
					return fmt.Errorf("invoke submit failed: %w", err)
				}
				log.Printf("ehr (%s): submitted login for %q via button", cfg.Type, username)
			} else {
				focusWindow(target.hwnd)
				comCall(h.pass, vtblElemSetFocus)
				time.Sleep(40 * time.Millisecond)
				sendVK(vkReturn)
				log.Printf("ehr (%s): submitted login for %q via Enter", cfg.Type, username)
			}
			return nil
		})
		if lastErr == nil {
			break
		}
		time.Sleep(350 * time.Millisecond)
	}
	if lastErr != nil {
		return fmt.Errorf("ehr login (%s): %w", cfg.Type, lastErr)
	}

	if c.waitForLoginGone(hDesk, target.hwnd, cfg, 10*time.Second) {
		log.Printf("ehr (%s): login succeeded for %q", cfg.Type, username)
		if mainWin, ok := findMainWindow(hDesk, cfg); ok {
			maximizeWindow(mainWin.hwnd)
		}
		return nil
	}
	return fmt.Errorf("ehr login (%s): login UI remained visible after submitting credentials", cfg.Type)
}

func (c *uiaClient) logout(hDesk uintptr, cfg Config, timeout time.Duration) error {
	if c.isLoginScreenPresent(hDesk, cfg) {
		log.Printf("ehr (%s): already at login screen", cfg.Type)
		return nil
	}
	frame, ok := findMainWindow(hDesk, cfg)
	if !ok {
		return fmt.Errorf("ehr logout (%s): no %q window found", cfg.Type, cfg.WindowTitle)
	}
	log.Printf("ehr (%s): logging out of %q (hwnd=0x%X class=%q pid=%d)", cfg.Type, frame.title, frame.hwnd, frame.class, frame.pid)

	// 1. Named UIA logout control (button, menu item, hyperlink).
	if cfg.LogoutID != "" || cfg.LogoutButton != "" {
		err := c.run(func() error {
			root, err := c.elementFromHandle(frame.hwnd)
			if err != nil {
				return err
			}
			defer comRelease(root)
			var btn uintptr
			bestScore := 0
			nodes := 0
			rootRetained := c.walkLogout(root, cfg, 0, &nodes, &btn, &bestScore)
			if btn == 0 {
				return fmt.Errorf("logout control %q/%q not found", cfg.LogoutID, cfg.LogoutButton)
			}
			if !rootRetained {
				defer comRelease(btn)
			}
			return c.invokeElement(frame.hwnd, btn)
		})
		if err == nil {
			if c.waitForLoginBack(hDesk, cfg, timeout) {
				log.Printf("ehr (%s): logged out via UIA control", cfg.Type)
				return nil
			}
		} else {
			log.Printf("ehr (%s): UIA logout control failed (%v)", cfg.Type, err)
		}
	}

	// 2. Browser mode optional logout URL navigation via address bar (Ctrl+L).
	if cfg.Type == TypeBrowser && cfg.LogoutURL != "" {
		if err := ValidateLogoutURL(cfg.LogoutURL); err == nil {
			focusWindow(frame.hwnd)
			sendInputShortcut(frame.hwnd, Shortcut{Ctrl: true, VK: vkL})
			time.Sleep(120 * time.Millisecond)
			sendUnicodeText(cfg.LogoutURL)
			time.Sleep(40 * time.Millisecond)
			sendVK(vkReturn)
			if c.waitForLoginBack(hDesk, cfg, timeout) {
				log.Printf("ehr (%s): logged out via logout URL", cfg.Type)
				return nil
			}
		} else {
			log.Printf("ehr (%s): ignoring invalid logout URL: %v", cfg.Type, err)
		}
	}

	// 3. Configured logout keyboard shortcut (default Ctrl+L, or "none" to disable).
	sc, err := ParseShortcut(cfg.LogoutShortcut)
	if err != nil {
		return fmt.Errorf("ehr logout (%s): %w", cfg.Type, err)
	}
	if !sc.Disabled {
		postShortcut(frame.hwnd, sc)
		if c.waitForLoginBack(hDesk, cfg, 2500*time.Millisecond) {
			log.Printf("ehr (%s): logged out via posted %s", cfg.Type, cfg.LogoutShortcut)
			return nil
		}
		sendInputShortcut(frame.hwnd, sc)
		if c.waitForLoginBack(hDesk, cfg, timeout) {
			log.Printf("ehr (%s): logged out via SendInput %s", cfg.Type, cfg.LogoutShortcut)
			return nil
		}
	}

	return fmt.Errorf("ehr logout (%s): timed out waiting for login screen to reappear", cfg.Type)
}
