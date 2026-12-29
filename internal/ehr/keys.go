//go:build windows

package ehr

import (
	"fmt"
	"log"
	"time"
)

// keysLogin focuses the matching login window and sends username, Tab, password, Enter.
func keysLogin(hDesk uintptr, cfg Config, username, password string, timeout time.Duration) error {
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
			return fmt.Errorf("ehr login (keys): timed out waiting for target window")
		}
		time.Sleep(250 * time.Millisecond)
	}

	focusWindow(target.hwnd)
	time.Sleep(150 * time.Millisecond)
	sendUnicodeText(username)
	time.Sleep(60 * time.Millisecond)
	sendVK(vkTab)
	time.Sleep(60 * time.Millisecond)
	sendUnicodeText(password)
	time.Sleep(60 * time.Millisecond)
	sendVK(vkReturn)
	log.Printf("ehr (keys): submitted login for %q into %q (hwnd=0x%X)", username, target.title, target.hwnd)

	if cfg.LoginDialog != "" {
		closeDeadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(closeDeadline) {
			if _, still := findLoginWindow(hDesk, cfg); !still {
				if mainWin, ok := findMainWindow(hDesk, cfg); ok {
					maximizeWindow(mainWin.hwnd)
				}
				return nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		return fmt.Errorf("ehr login (keys): %q dialog remained open after submitting credentials", cfg.LoginDialog)
	}
	maximizeWindow(target.hwnd)
	return nil
}

// keysLogout sends the configured logout shortcut and waits for ehr_login_dialog to reappear.
// Fails closed if ehr_login_dialog is unset, because logout cannot be verified without it.
func keysLogout(hDesk uintptr, cfg Config, timeout time.Duration) error {
	if cfg.LoginDialog != "" {
		if _, already := findLoginWindow(hDesk, cfg); already {
			return nil
		}
	}
	frame, ok := findMainWindow(hDesk, cfg)
	if !ok {
		return fmt.Errorf("ehr logout (keys): no %q window found", cfg.WindowTitle)
	}
	sc, err := ParseShortcut(cfg.LogoutShortcut)
	if err != nil {
		return fmt.Errorf("ehr logout (keys): %w", err)
	}
	if sc.Disabled {
		return fmt.Errorf("ehr logout (keys): ehr_logout_shortcut is disabled")
	}

	postShortcut(frame.hwnd, sc)
	if cfg.LoginDialog == "" {
		return fmt.Errorf("ehr logout (keys): cannot verify logout without ehr_login_dialog configured")
	}
	wait := func(d time.Duration) bool {
		dl := time.Now().Add(d)
		for time.Now().Before(dl) {
			if _, ok := findLoginWindow(hDesk, cfg); ok {
				return true
			}
			time.Sleep(200 * time.Millisecond)
		}
		return false
	}
	if wait(2500 * time.Millisecond) {
		return nil
	}
	sendInputShortcut(frame.hwnd, sc)
	if wait(timeout) {
		return nil
	}
	return fmt.Errorf("ehr logout (keys): timed out waiting for %q dialog after %s", cfg.LoginDialog, cfg.LogoutShortcut)
}
