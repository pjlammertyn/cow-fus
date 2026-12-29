//go:build windows

// Package ehr provides multi-toolkit Windows EHR SSO login and logout automation
// supporting Java Access Bridge (jab), WPF (.NET), general UI Automation (uia),
// Chromium/Firefox browsers (browser), classic Win32 controls (win32),
// keyboard-only fallback (keys), and automatic toolkit detection (auto).
package ehr

import (
	"errors"
	"fmt"
	"log"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cow-fus/internal/jab"
)

// Supported EHR automation backend types configured via ehr_type in cow-fus.toml.
const (
	TypeJAB     = "jab"
	TypeWPF     = "wpf"
	TypeUIA     = "uia"
	TypeBrowser = "browser"
	TypeWin32   = "win32"
	TypeKeys    = "keys"
	TypeAuto    = "auto"
)

// Config describes how cow-fus locates and automates an EHR application's login
// and logout UI across Java Swing, WPF/.NET, UIA, Browser, Win32, or Keys.
type Config struct {
	Type           string   // "jab" | "wpf" | "uia" | "browser" | "win32" | "keys" | "auto" (empty = "jab")
	DLLPath        string   // Optional explicit path to windowsaccessbridge-64.dll (jab/auto only)
	WindowTitle    string   // Main window title prefix/substring
	WindowClass    string   // Optional Win32 window class filter (exact or trailing '*' prefix)
	LoginDialog    string   // Separate login dialog title (empty = single-window login inside WindowTitle)
	UserField      string   // Username field accessible name / label text
	UserID         string   // Optional AutomationId (UIA/WPF/Browser) or numeric control ID (Win32)
	PassField      string   // Password field accessible name / label text
	PassID         string   // Optional AutomationId (UIA/WPF/Browser) or numeric control ID (Win32)
	OKButton       string   // Submit button accessible name / text
	OKID           string   // Optional AutomationId (UIA/WPF/Browser) or numeric control ID (Win32)
	LogoutButton   string   // Optional logout button/menu/link name
	LogoutID       string   // Optional AutomationId (UIA/WPF/Browser) or numeric control ID (Win32)
	LogoutShortcut string   // Optional logout hotkey, e.g. "Ctrl+L" or "none" (empty = "Ctrl+L")
	LogoutURL      string   // Optional http(s) logout URL navigated in browser mode
	AllowedPIDs    []uint32 // Optional allowlist of EHR process PIDs (from Job Object)
}

// NormalizeType returns the trimmed lowercase backend type, defaulting empty to TypeJAB.
func NormalizeType(t string) string {
	n := strings.ToLower(strings.TrimSpace(t))
	if n == "" {
		return TypeJAB
	}
	return n
}

// ValidateType validates an ehr_type TOML value and returns its normalized form.
func ValidateType(t string) (string, error) {
	n := NormalizeType(t)
	switch n {
	case TypeJAB, TypeWPF, TypeUIA, TypeBrowser, TypeWin32, TypeKeys, TypeAuto:
		return n, nil
	default:
		return "", fmt.Errorf("must be one of %q, %q, %q, %q, %q, %q, or %q, got %q",
			TypeJAB, TypeWPF, TypeUIA, TypeBrowser, TypeWin32, TypeKeys, TypeAuto, t)
	}
}

// ValidateLogoutURL checks that rawURL is empty or a valid http(s) URL with a non-empty host.
func ValidateLogoutURL(rawURL string) error {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return fmt.Errorf("must be an http:// or https:// URL with host, got %q", rawURL)
	}
	return nil
}

// WithDefaults returns a copy of c with Type normalized and backend-appropriate defaults applied.
// KWS Swing defaults are applied only for TypeJAB so non-Java configs are never polluted.
func (c Config) WithDefaults() Config {
	c.Type = NormalizeType(c.Type)
	c.DLLPath = strings.TrimSpace(c.DLLPath)
	c.WindowTitle = strings.TrimSpace(c.WindowTitle)
	c.WindowClass = strings.TrimSpace(c.WindowClass)
	c.LoginDialog = strings.TrimSpace(c.LoginDialog)
	c.UserField = strings.TrimSpace(c.UserField)
	c.UserID = strings.TrimSpace(c.UserID)
	c.PassField = strings.TrimSpace(c.PassField)
	c.PassID = strings.TrimSpace(c.PassID)
	c.OKButton = strings.TrimSpace(c.OKButton)
	c.OKID = strings.TrimSpace(c.OKID)
	c.LogoutButton = strings.TrimSpace(c.LogoutButton)
	c.LogoutID = strings.TrimSpace(c.LogoutID)
	c.LogoutShortcut = strings.TrimSpace(c.LogoutShortcut)
	c.LogoutURL = strings.TrimSpace(c.LogoutURL)

	if c.Type == TypeJAB {
		if c.WindowTitle == "" {
			c.WindowTitle = "KWS"
		}
		if c.LoginDialog == "" {
			c.LoginDialog = "Login"
		}
		if c.UserField == "" {
			c.UserField = "Loginnaam"
		}
		if c.PassField == "" {
			c.PassField = "Paswoord"
		}
		if c.OKButton == "" {
			c.OKButton = "OK"
		}
	}
	if c.LogoutShortcut == "" {
		c.LogoutShortcut = "Ctrl+L"
	}
	return c
}

func (c Config) toJABConfig() jab.Config {
	return jab.Config{
		DLLPath:      c.DLLPath,
		WindowTitle:  c.WindowTitle,
		LoginDialog:  c.LoginDialog,
		UserField:    c.UserField,
		PassField:    c.PassField,
		OKButton:     c.OKButton,
		LogoutButton: c.LogoutButton,
		AllowedPIDs:  c.AllowedPIDs,
	}
}

// SplitCommandLine splits a command line into executable path and arguments.
func SplitCommandLine(cmdLine string) (string, []string) {
	return jab.SplitCommandLine(cmdLine)
}

var chromiumExes = map[string]bool{
	"msedge.exe":   true,
	"chrome.exe":   true,
	"chromium.exe": true,
	"brave.exe":    true,
}

// PrepareAppCommand adjusts launch arguments when required by the configured backend.
// For Chromium browsers in browser/auto mode, it ensures --force-renderer-accessibility
// is present so the UIA DOM tree is exposed immediately.
func PrepareAppCommand(cfg Config, exe string, args []string) (string, []string) {
	t := NormalizeType(cfg.Type)
	needFlag := t == TypeBrowser || (t == TypeAuto && chromiumExes[strings.ToLower(filepath.Base(exe))])
	if !needFlag {
		return exe, args
	}
	const flag = "--force-renderer-accessibility"
	for _, a := range args {
		if strings.EqualFold(strings.TrimSpace(a), flag) || strings.HasPrefix(strings.ToLower(strings.TrimSpace(a)), flag+"=") {
			return exe, args
		}
	}
	out := make([]string, 0, len(args)+1)
	out = append(out, flag)
	out = append(out, args...)
	return exe, out
}

// EnsureBackendReady performs one-time backend setup required before launching the EHR.
func EnsureBackendReady(cfg Config) error {
	t := NormalizeType(cfg.Type)
	if t == TypeJAB || t == TypeAuto {
		return jab.EnsureAccessBridgeEnabled()
	}
	return nil
}

// IsLoginDialogVisible reports whether a configured login dialog is currently visible on hDesk.
func IsLoginDialogVisible(hDesk uintptr, cfg Config) bool {
	cfg = cfg.WithDefaults()
	if cfg.Type == TypeJAB {
		return jab.IsLoginDialogVisible(hDesk, cfg.toJABConfig())
	}
	if cfg.Type == TypeAuto && jab.IsLoginDialogVisible(hDesk, cfg.toJABConfig()) {
		return true
	}
	if cfg.LoginDialog == "" {
		return false
	}
	_, ok := findLoginWindow(hDesk, cfg)
	return ok
}

// IsEHRRunning reports whether a visible window matching cfg is present on hDesk.
func IsEHRRunning(hDesk uintptr, cfg Config) bool {
	cfg = cfg.WithDefaults()
	if cfg.Type == TypeJAB {
		return jab.IsEHRRunning(hDesk, cfg.toJABConfig())
	}
	if cfg.Type == TypeAuto && jab.IsEHRRunning(hDesk, cfg.toJABConfig()) {
		return true
	}
	if _, ok := findMainWindow(hDesk, cfg); ok {
		return true
	}
	if cfg.LoginDialog != "" {
		if _, ok := findLoginWindow(hDesk, cfg); ok {
			return true
		}
	}
	return false
}

// Client manages lazy per-backend automation clients for EHR login and logout.
type Client struct {
	mu  sync.Mutex
	jab *jab.Client
	uia *uiaClient
}

// NewClient constructs a multi-backend EHR automation client.
func NewClient() *Client {
	return &Client{}
}

func (c *Client) getJAB(dllPath string) *jab.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jab == nil {
		c.jab = jab.NewClient(dllPath)
	}
	return c.jab
}

func (c *Client) getUIA() *uiaClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.uia == nil {
		c.uia = newUIAClient()
	}
	return c.uia
}

func (c *Client) detectBackend(hDesk uintptr, cfg Config, timeout time.Duration) string {
	deadline := time.Now().Add(timeout)
	for {
		if w, ok := findLoginWindow(hDesk, cfg); ok {
			if t := detectToolkitByClass(w.class); t != "" {
				return t
			}
			return TypeUIA
		}
		if w, ok := findMainWindow(hDesk, cfg); ok {
			if t := detectToolkitByClass(w.class); t != "" {
				return t
			}
			return TypeUIA
		}
		if jab.IsEHRRunning(hDesk, cfg.toJABConfig()) {
			return TypeJAB
		}
		if time.Now().After(deadline) {
			return TypeUIA
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// Login authenticates into the configured EHR on hDesk using the selected backend.
func (c *Client) Login(hDesk uintptr, cfg Config, username, password string, timeout time.Duration) error {
	cfg = cfg.WithDefaults()
	if username == "" || password == "" {
		return errors.New("ehr login: empty username or password")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	targetType := cfg.Type
	if targetType == TypeAuto {
		targetType = c.detectBackend(hDesk, cfg, timeout)
		log.Printf("ehr: auto-detected backend %q for login", targetType)
	}

	switch targetType {
	case TypeJAB:
		if err := EnsureBackendReady(cfg); err != nil {
			log.Printf("ehr: EnsureAccessBridgeEnabled: %v", err)
		}
		return c.getJAB(cfg.DLLPath).Login(hDesk, cfg.toJABConfig(), username, password, timeout)
	case TypeWPF, TypeUIA, TypeBrowser:
		if cfg.Type == TypeAuto {
			sub := cfg
			sub.Type = targetType
			err := c.getUIA().login(hDesk, sub, username, password, timeout)
			if err == nil || targetType == TypeBrowser {
				return err
			}
			log.Printf("ehr: auto UIA login failed (%v), trying Win32 fallback", err)
			sub.Type = TypeWin32
			return win32Login(hDesk, sub, username, password, 10*time.Second)
		}
		return c.getUIA().login(hDesk, cfg, username, password, timeout)
	case TypeWin32:
		return win32Login(hDesk, cfg, username, password, timeout)
	case TypeKeys:
		return keysLogin(hDesk, cfg, username, password, timeout)
	default:
		return fmt.Errorf("ehr login: unsupported ehr_type %q", cfg.Type)
	}
}

// Logout signs out of the configured EHR on hDesk and verifies the login UI returns.
func (c *Client) Logout(hDesk uintptr, cfg Config, timeout time.Duration) error {
	cfg = cfg.WithDefaults()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	targetType := cfg.Type
	if targetType == TypeAuto {
		targetType = c.detectBackend(hDesk, cfg, 2*time.Second)
		log.Printf("ehr: auto-detected backend %q for logout", targetType)
	}

	switch targetType {
	case TypeJAB:
		if err := EnsureBackendReady(cfg); err != nil {
			log.Printf("ehr: EnsureAccessBridgeEnabled: %v", err)
		}
		return c.getJAB(cfg.DLLPath).Logout(hDesk, cfg.toJABConfig(), timeout)
	case TypeWPF, TypeUIA, TypeBrowser:
		if cfg.Type == TypeAuto {
			sub := cfg
			sub.Type = targetType
			err := c.getUIA().logout(hDesk, sub, timeout)
			if err == nil || targetType == TypeBrowser {
				return err
			}
			log.Printf("ehr: auto UIA logout failed (%v), trying Win32 fallback", err)
			sub.Type = TypeWin32
			return win32Logout(hDesk, sub, 5*time.Second)
		}
		return c.getUIA().logout(hDesk, cfg, timeout)
	case TypeWin32:
		return win32Logout(hDesk, cfg, timeout)
	case TypeKeys:
		return keysLogout(hDesk, cfg, timeout)
	default:
		return fmt.Errorf("ehr logout: unsupported ehr_type %q", cfg.Type)
	}
}
