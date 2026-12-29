//go:build windows

package ehr

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type childCtrl struct {
	hwnd       uintptr
	id         int
	class      string
	text       string
	isPassword bool
	enabled    bool
}

var (
	enumChildMu   sync.Mutex
	enumChildList []childCtrl
	enumChildCB   = syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		if !isWindowVisible(hwnd) {
			return 1
		}
		id, _, _ := pGetDlgCtrlID.Call(hwnd)
		style, _, _ := pGetWindowLongPtrW.Call(hwnd, gwlStyle)
		enabled, _, _ := pIsWindowEnabled.Call(hwnd)
		enumChildList = append(enumChildList, childCtrl{
			hwnd:       hwnd,
			id:         int(int32(id)),
			class:      getWindowClass(hwnd),
			text:       getWindowTitle(hwnd),
			isPassword: (style & esPassword) != 0,
			enabled:    enabled != 0,
		})
		return 1
	})
)

func enumChildControls(parent uintptr) []childCtrl {
	enumChildMu.Lock()
	defer enumChildMu.Unlock()
	enumChildList = nil
	defer func() { enumChildList = nil }()
	pEnumChildWindows.Call(parent, enumChildCB, 0)
	out := make([]childCtrl, len(enumChildList))
	copy(out, enumChildList)
	return out
}

func isWin32Edit(class string) bool {
	c := strings.ToLower(class)
	return c == "edit" || strings.HasPrefix(c, "richedit") || strings.Contains(c, ".edit.") || strings.Contains(c, ".combobox.") || c == "combobox"
}

func isWin32Button(class string) bool {
	c := strings.ToLower(class)
	return c == "button" || strings.Contains(c, ".button.")
}

func isWin32Static(class string) bool {
	c := strings.ToLower(class)
	return c == "static" || strings.Contains(c, ".static.")
}

func parseCtrlID(s string) (int, bool) {
	v := strings.TrimSpace(s)
	if v == "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil
}

func setWin32Text(hwnd uintptr, value string, isSecret bool) error {
	u16, err := windows.UTF16FromString(value)
	if err != nil {
		return err
	}
	if isSecret {
		defer clear(u16)
	}
	pSendMessageW.Call(hwnd, wmSetText, 0, uintptr(unsafe.Pointer(&u16[0])))
	return nil
}

func clickWin32Button(hwnd uintptr) {
	pSendMessageW.Call(hwnd, bmClick, 0, 0)
}

func findWin32LoginControls(children []childCtrl, cfg Config) (user, pass, ok childCtrl) {
	userID, hasUserID := parseCtrlID(cfg.UserID)
	passID, hasPassID := parseCtrlID(cfg.PassID)
	okID, hasOKID := parseCtrlID(cfg.OKID)

	wantUser := strings.ToLower(stripMnemonic(cfg.UserField))
	wantPass := strings.ToLower(stripMnemonic(cfg.PassField))
	wantOK := strings.ToLower(stripMnemonic(cfg.OKButton))

	lastLabel := ""
	for _, ch := range children {
		if isWin32Static(ch.class) {
			lastLabel = strings.ToLower(stripMnemonic(ch.text))
			continue
		}
		if !ch.enabled {
			continue
		}
		if isWin32Edit(ch.class) {
			if hasPassID && ch.id == passID {
				pass = ch
			} else if pass.hwnd == 0 && (ch.isPassword || (wantPass != "" && strings.Contains(lastLabel, wantPass))) {
				pass = ch
			} else if hasUserID && ch.id == userID {
				user = ch
			} else if user.hwnd == 0 && wantUser != "" && strings.Contains(lastLabel, wantUser) {
				user = ch
			} else if user.hwnd == 0 && !ch.isPassword && !hasUserID && wantUser == "" {
				user = ch
			}
			lastLabel = ""
		} else if isWin32Button(ch.class) {
			btnText := strings.ToLower(stripMnemonic(ch.text))
			if hasOKID && ch.id == okID {
				ok = ch
			} else if ok.hwnd == 0 && wantOK != "" && (btnText == wantOK || strings.Contains(btnText, wantOK)) {
				ok = ch
			}
		}
	}
	return user, pass, ok
}

func findWin32LogoutButton(children []childCtrl, cfg Config) (childCtrl, bool) {
	logoutID, hasID := parseCtrlID(cfg.LogoutID)
	want := strings.ToLower(stripMnemonic(cfg.LogoutButton))
	if !hasID && want == "" {
		return childCtrl{}, false
	}
	for _, ch := range children {
		if !ch.enabled || !isWin32Button(ch.class) {
			continue
		}
		if hasID && ch.id == logoutID {
			return ch, true
		}
		if want != "" {
			txt := strings.ToLower(stripMnemonic(ch.text))
			if txt == want || strings.Contains(txt, want) {
				return ch, true
			}
		}
	}
	return childCtrl{}, false
}

func win32HasPasswordEdit(hwnd uintptr, cfg Config) bool {
	_, pass, _ := findWin32LoginControls(enumChildControls(hwnd), cfg)
	return pass.hwnd != 0
}

func win32Login(hDesk uintptr, cfg Config, username, password string, timeout time.Duration) error {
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
			return fmt.Errorf("ehr login (win32): timed out waiting for login window")
		}
		time.Sleep(250 * time.Millisecond)
	}

	user, pass, okBtn := findWin32LoginControls(enumChildControls(target.hwnd), cfg)
	if user.hwnd == 0 || pass.hwnd == 0 {
		return fmt.Errorf("ehr login (win32): login controls incomplete (user=%v pass=%v ok=%v)",
			user.hwnd != 0, pass.hwnd != 0, okBtn.hwnd != 0)
	}
	if err := setWin32Text(user.hwnd, username, false); err != nil {
		return fmt.Errorf("ehr login (win32): set username: %w", err)
	}
	if err := setWin32Text(pass.hwnd, password, true); err != nil {
		return fmt.Errorf("ehr login (win32): set password: %w", err)
	}
	if okBtn.hwnd != 0 {
		clickWin32Button(okBtn.hwnd)
		log.Printf("ehr (win32): clicked submit button %q for %q", okBtn.text, username)
	} else {
		focusWindow(target.hwnd)
		sendVK(vkReturn)
		log.Printf("ehr (win32): submitted login for %q via Enter", username)
	}

	closeDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(closeDeadline) {
		if cfg.LoginDialog != "" {
			if _, still := findLoginWindow(hDesk, cfg); !still {
				if mainWin, ok := findMainWindow(hDesk, cfg); ok {
					maximizeWindow(mainWin.hwnd)
				}
				return nil
			}
		} else if !win32HasPasswordEdit(target.hwnd, cfg) {
			maximizeWindow(target.hwnd)
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("ehr login (win32): login UI remained visible after submitting credentials")
}

func win32Logout(hDesk uintptr, cfg Config, timeout time.Duration) error {
	isAtLogin := func() bool {
		if cfg.LoginDialog != "" {
			_, ok := findLoginWindow(hDesk, cfg)
			return ok
		}
		if w, ok := findMainWindow(hDesk, cfg); ok {
			return win32HasPasswordEdit(w.hwnd, cfg)
		}
		return false
	}
	waitBack := func(d time.Duration) bool {
		dl := time.Now().Add(d)
		for time.Now().Before(dl) {
			if isAtLogin() {
				return true
			}
			time.Sleep(200 * time.Millisecond)
		}
		return false
	}

	if isAtLogin() {
		return nil
	}
	frame, ok := findMainWindow(hDesk, cfg)
	if !ok {
		return fmt.Errorf("ehr logout (win32): no %q window found", cfg.WindowTitle)
	}
	if btn, found := findWin32LogoutButton(enumChildControls(frame.hwnd), cfg); found {
		clickWin32Button(btn.hwnd)
		if waitBack(timeout) {
			log.Printf("ehr (win32): logged out via button %q", btn.text)
			return nil
		}
	}
	sc, err := ParseShortcut(cfg.LogoutShortcut)
	if err != nil {
		return fmt.Errorf("ehr logout (win32): %w", err)
	}
	if !sc.Disabled {
		postShortcut(frame.hwnd, sc)
		if waitBack(2500 * time.Millisecond) {
			return nil
		}
		sendInputShortcut(frame.hwnd, sc)
		if waitBack(timeout) {
			return nil
		}
	}
	return fmt.Errorf("ehr logout (win32): timed out waiting for login screen to reappear")
}
