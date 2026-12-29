//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStripTOMLComment(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"no comment", `domain = "azo.lan"`, `domain = "azo.lan"`},
		{"trailing comment", `domain = "azo.lan" # hospital`, `domain = "azo.lan" `},
		{"hash in single quotes", `app = 'foo#bar' # c`, `app = 'foo#bar' `},
		{"hash in double quotes", `app = "foo#bar" # c`, `app = "foo#bar" `},
		{"escaped quote in double quotes", `app = "a\"#b" # c`, `app = "a\"#b" `},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := stripTOMLComment(tc.in); got != tc.want {
				t.Fatalf("stripTOMLComment(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseTOMLValue(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"single quoted literal", `'C:\path\to\app'`, `C:\path\to\app`, false},
		{"double quoted escaped", `"a\\b\"c"`, `a\b"c`, false},
		{"unquoted raw", "120s", "120s", false},
		{"invalid escape", `"bad\q"`, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseTOMLValue(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("parseTOMLValue(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestLoadTOML(t *testing.T) {
	t.Run("valid full config with BOM and deprecated auth_timeout", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "cow-fus.toml")
		content := "\xef\xbb\xbf" + strings.Join([]string{
			`# header comment`,
			`[section]`,
			`addr = "127.0.0.1:9999"`,
			`app = 'C:\App\ehr.exe'`,
			`browser = 'C:\Edge\msedge.exe'`,
			`domain = "hospital.lan"`,
			`share = 'D:\'`,
			`share_shared = '\\fs\shared'`,
			`share_personal = '\\fs\u\{username}'`,
			`intranet_url = "https://intranet.hospital.lan"`,
			`auth_allowlist = "sso.hospital.lan"`,
			`tenant_id = "tid"`,
			`client_id = "cid"`,
			`badge_id_mode = "desfire"`,
			`desfire_key = "00112233445566778899AABBCCDDEEFF"`,
			`desfire_aid = "EE0003"`,
			`desfire_key_no = 2`,
			`desfire_file = 3`,
			`desfire_offset = 4`,
			`desfire_length = 6`,
			`desfire_format = "packed_bcd"`,
			`desfire_digits = 8`,
			`desfire_diversify = true`,
			`desfire_system_id = "HOSP01"`,
			`shift_ttl = "2h"`,
			`lock_user = "CowLockUI"`,
			`lock_password = "dpapi:dummy"`,
			`lock_profiles = 'C:\lock-profiles'`,
			`windowed = true`,
			`debug = true`,
			`t1 = "45s"`,
			`t2 = "10m"`,
			`auth_timeout = "60s"`,
			`close_grace = "7s"`,
			`profiles = 'C:\profiles'`,
			`sso_ehr = true`,
			`ehr_type = "wpf"`,
			`ehr_ad_attribute = "extensionAttribute2"`,
			`ehr_window_title = "EHR"`,
			`ehr_window_class = "HwndWrapper*"`,
			`ehr_login_dialog = "Sign In"`,
			`ehr_user_field = "User"`,
			`ehr_user_id = "txtUser"`,
			`ehr_pass_field = "Pass"`,
			`ehr_pass_id = "txtPass"`,
			`ehr_ok_button = "Go"`,
			`ehr_ok_id = "btnOk"`,
			`ehr_logout_button = "Logout"`,
			`ehr_logout_id = "btnLogout"`,
			`ehr_logout_shortcut = "Ctrl+Shift+L"`,
			`ehr_logout_url = "https://ehr.hospital.lan/logout"`,
			`ehr_jab_dll = 'C:\Java\jab.dll'`,
		}, "\n")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		var c Config
		if err := loadTOML(p, &c); err != nil {
			t.Fatalf("loadTOML failed: %v", err)
		}
		if c.Addr != "127.0.0.1:9999" || c.Domain != "hospital.lan" || !c.Windowed || !c.Debug || !c.SSOEHR {
			t.Fatalf("unexpected basic config: %+v", c)
		}
		if c.T1 != 45*time.Second || c.T2 != 10*time.Minute || c.CloseGrace != 7*time.Second {
			t.Fatalf("unexpected durations: t1=%v t2=%v grace=%v", c.T1, c.T2, c.CloseGrace)
		}
		if c.BadgeIDMode != "desfire" || c.Desfire.KeyNo != 2 || c.Desfire.FileNo != 3 ||
			c.Desfire.Offset != 4 || c.Desfire.Length != 6 || c.Desfire.Format != "packed_bcd" || c.Desfire.Digits != 8 ||
			!c.Desfire.Diversify || c.Desfire.SystemID != "HOSP01" {
			t.Fatalf("unexpected desfire config: %+v", c.Desfire)
		}
		if c.ShiftTTL != 2*time.Hour || c.LockUser != "CowLockUI" || c.LockPassword != "dpapi:dummy" || c.LockProfileRoot != `C:\lock-profiles` {
			t.Fatalf("unexpected shift/lock config: ttl=%v user=%q pass=%q prof=%q", c.ShiftTTL, c.LockUser, c.LockPassword, c.LockProfileRoot)
		}
		if c.EHRADAttribute != "extensionAttribute2" || c.EHR.Type != "wpf" || c.EHR.WindowTitle != "EHR" ||
			c.EHR.WindowClass != "HwndWrapper*" || c.EHR.LoginDialog != "Sign In" ||
			c.EHR.UserID != "txtUser" || c.EHR.PassID != "txtPass" || c.EHR.OKID != "btnOk" ||
			c.EHR.LogoutButton != "Logout" || c.EHR.LogoutID != "btnLogout" ||
			c.EHR.LogoutShortcut != "Ctrl+Shift+L" || c.EHR.LogoutURL != "https://ehr.hospital.lan/logout" ||
			c.EHR.DLLPath != `C:\Java\jab.dll` {
			t.Fatalf("unexpected EHR config: %+v", c.EHR)
		}
		if c.IntranetURL != "https://intranet.hospital.lan" || c.AuthAllowlist != "sso.hospital.lan" {
			t.Fatalf("unexpected intranet/allowlist: %q %q", c.IntranetURL, c.AuthAllowlist)
		}
	})

	errCases := []struct {
		name string
		body string
	}{
		{"unknown setting", `bogus = "1"`},
		{"missing equals", `not_a_kv`},
		{"invalid badge_id_mode", `badge_id_mode = "wedge"`},
		{"invalid desfire_format", `desfire_format = "hex"`},
		{"negative desfire_digits", `desfire_digits = -1`},
		{"negative shift_ttl", `shift_ttl = "-5m"`},
		{"bad duration", `t1 = "forever"`},
		{"bad bool", `debug = maybe`},
		{"invalid ehr_type", `ehr_type = "selenium"`},
		{"invalid ehr_logout_shortcut", `ehr_logout_shortcut = "Ctrl+Bogus"`},
		{"invalid ehr_logout_url", `ehr_logout_url = "javascript:alert(1)"`},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.toml")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			var c Config
			if err := loadTOML(p, &c); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRotatingFileWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	w := &rotatingFileWriter{path: path, maxSize: 10}

	if _, err := w.Write([]byte("123456")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatalf("second write: %v", err)
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read before rotate: %v", err)
	}
	if string(cur) != "123456abcd" {
		t.Fatalf("got %q, want %q", cur, "123456abcd")
	}

	if _, err := w.Write([]byte("X")); err != nil {
		t.Fatalf("rotating write: %v", err)
	}
	old, err := os.ReadFile(path + ".old")
	if err != nil {
		t.Fatalf("read .old: %v", err)
	}
	if string(old) != "123456abcd" {
		t.Fatalf(".old = %q, want %q", old, "123456abcd")
	}
	cur, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("read rotated: %v", err)
	}
	if string(cur) != "X" {
		t.Fatalf("rotated = %q, want %q", cur, "X")
	}
}

func TestResolveBadgeMode(t *testing.T) {
	var svcCfg Config
	if err := resolveBadgeMode("service", &svcCfg); err == nil {
		t.Fatal("expected service mode to fail closed when badge_id_mode and desfire_key are empty")
	}

	explicitUID := Config{BadgeIDMode: "uid"}
	if err := resolveBadgeMode("service", &explicitUID); err != nil || explicitUID.BadgeIDMode != "uid" {
		t.Fatalf("explicit uid in service mode failed: err=%v mode=%q", err, explicitUID.BadgeIDMode)
	}

	withKey := Config{Desfire: DesfireConfig{Key: "00112233445566778899AABBCCDDEEFF"}}
	if err := resolveBadgeMode("service", &withKey); err != nil || withKey.BadgeIDMode != "desfire" {
		t.Fatalf("desfire key should select desfire: err=%v mode=%q", err, withKey.BadgeIDMode)
	}

	var runCfg Config
	if err := resolveBadgeMode("run", &runCfg); err != nil || runCfg.BadgeIDMode != "uid" {
		t.Fatalf("run mode should fall back to uid: err=%v mode=%q", err, runCfg.BadgeIDMode)
	}
}

func TestIsTrustedInstallPath(t *testing.T) {
	t.Setenv("ProgramFiles", `C:\Program Files`)
	t.Setenv("ProgramFiles(x86)", `C:\Program Files (x86)`)
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"ProgramFiles", `C:\Program Files\cow-fus\cow-fus.exe`, true},
		{"ProgramFilesX86", `C:\Program Files (x86)\cow-fus\cow-fus.exe`, true},
		{"UserTemp", `C:\Users\admin\Downloads\cow-fus.exe`, false},
		{"UNC", `\\server\share\cow-fus.exe`, false},
		{"Traversal", `C:\Program Files\..\Temp\cow-fus.exe`, false},
		{"PrefixSpoof", `C:\Program FilesEvil\cow-fus.exe`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTrustedInstallPath(tc.path); got != tc.want {
				t.Fatalf("isTrustedInstallPath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}
