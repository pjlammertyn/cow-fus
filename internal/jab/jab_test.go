//go:build windows

package jab

import "testing"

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
