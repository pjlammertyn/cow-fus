//go:build windows

package jab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsTrustedProgramPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"ProgramFiles", `C:\Program Files\Java\jdk-21\bin\javaw.exe`, true},
		{"ProgramFilesX86", `C:\Program Files (x86)\JWS\Java Web Start\javaws.exe`, true},
		{"System32", `C:\Windows\System32\windowsaccessbridge-64.dll`, true},
		{"Empty", "", false},
		{"Relative", `windowsaccessbridge-64.dll`, false},
		{"UNC", `\\evil-server\share\windowsaccessbridge-64.dll`, false},
		{"UserTemp", `C:\Users\kiosk\AppData\Local\Temp\windowsaccessbridge-64.dll`, false},
		{"TraversalOutOfProgramFiles", `C:\Program Files\..\Temp\evil.dll`, false},
		{"PrefixSpoof", `C:\Program FilesEvil\javaw.exe`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTrustedProgramPath(tc.path); got != tc.want {
				t.Fatalf("isTrustedProgramPath(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestPIDAllowed(t *testing.T) {
	allowed := []uint32{1001, 2002}
	if !pidAllowed(1001, allowed) {
		t.Fatal("expected PID 1001 to be allowed")
	}
	if !pidAllowed(2002, allowed) {
		t.Fatal("expected PID 2002 to be allowed")
	}
	if pidAllowed(3003, allowed) {
		t.Fatal("expected PID 3003 to be rejected")
	}
	if pidAllowed(0, allowed) {
		t.Fatal("expected PID 0 to be rejected")
	}
}

func TestConfigWithDefaults(t *testing.T) {
	def := (Config{WindowTitle: "  ", LoginDialog: ""}).withDefaults()
	if def.WindowTitle != "KWS" || def.LoginDialog != "Login" || def.UserField != "Loginnaam" || def.PassField != "Paswoord" || def.OKButton != "OK" {
		t.Fatalf("unexpected defaults: %+v", def)
	}
	custom := (Config{
		WindowTitle: "MyEHR",
		LoginDialog: "SignOn",
		UserField:   "Account",
		PassField:   "Secret",
		OKButton:    "Submit",
	}).withDefaults()
	if custom.WindowTitle != "MyEHR" || custom.LoginDialog != "SignOn" || custom.UserField != "Account" || custom.PassField != "Secret" || custom.OKButton != "Submit" {
		t.Fatalf("custom fields overwritten: %+v", custom)
	}
}

func TestEnsureAccessBridgeEnabled(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)

	if err := EnsureAccessBridgeEnabled(); err != nil {
		t.Fatalf("first call: %v", err)
	}
	path := filepath.Join(tmp, ".accessibility.properties")
	b1, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read properties: %v", err)
	}
	if !strings.Contains(string(b1), "com.sun.java.accessibility.AccessBridge") {
		t.Fatalf("unexpected content: %q", string(b1))
	}

	// Idempotent when already enabled (keeps custom extra content).
	custom := string(b1) + "extra=1\r\n"
	if err := os.WriteFile(path, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureAccessBridgeEnabled(); err != nil {
		t.Fatalf("second call: %v", err)
	}
	b2, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b2) != custom {
		t.Fatalf("second call modified existing file: got %q, want %q", string(b2), custom)
	}
}
