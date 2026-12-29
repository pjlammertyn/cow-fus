//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"cow-fus/internal/ehr"
)

type ehrWorkerRequest struct {
	Action    string     `json:"action"` // "login" | "logout"
	Config    ehr.Config `json:"config"`
	Username  string     `json:"username,omitempty"`
	Password  string     `json:"password,omitempty"`
	TimeoutMs int        `json:"timeout_ms,omitempty"`
}

func validateEHRWorkerRequest(req ehrWorkerRequest) error {
	switch req.Action {
	case "login":
		if strings.TrimSpace(req.Username) == "" {
			return errors.New("ehr-worker: missing username for login")
		}
		if req.Password == "" {
			return errors.New("ehr-worker: missing password for login")
		}
		return nil
	case "logout":
		return nil
	default:
		return fmt.Errorf("ehr-worker: unsupported action %q", req.Action)
	}
}

func openDefaultDesktop() (uintptr, error) {
	name := windows.StringToUTF16Ptr("Default")
	h, _, err := procOpenDesktop.Call(uintptr(unsafe.Pointer(name)), 0, 0, uintptr(desktopClientAccess))
	if h != 0 {
		return h, nil
	}
	const desktopEnumRead = 0x0041 // DESKTOP_ENUMERATE | DESKTOP_READOBJECTS
	h, _, err = procOpenDesktop.Call(uintptr(unsafe.Pointer(name)), 0, 0, desktopEnumRead)
	if h == 0 {
		return 0, fmt.Errorf("OpenDesktopW(Default): %w", err)
	}
	return h, nil
}

func runEHRWorker(_ []string) {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ehr-worker: read stdin: %v\n", err)
		os.Exit(1)
	}
	var req ehrWorkerRequest
	err = json.Unmarshal(raw, &req)
	clear(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ehr-worker: decode request: %v\n", err)
		os.Exit(1)
	}
	defer func() { req.Password = "" }()

	if err := validateEHRWorkerRequest(req); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	hDesk, err := openDefaultDesktop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ehr-worker: %v\n", err)
		os.Exit(1)
	}
	defer procCloseDesktop.Call(hDesk)

	client := ehr.NewClient()
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	switch req.Action {
	case "login":
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		err = client.Login(hDesk, req.Config, req.Username, req.Password, timeout)
	case "logout":
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		err = client.Logout(hDesk, req.Config, timeout)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ehr-worker: %s failed: %v\n", req.Action, err)
		os.Exit(1)
	}
}
