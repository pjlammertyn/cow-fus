//go:build windows

package main

import "testing"

func TestElapsedTickMsWraparound(t *testing.T) {
	// 500 ms before 32-bit wraparound -> 500 ms after wraparound = 1000 ms elapsed
	last := uint32(0xFFFFFE0C) // 2^32 - 500
	now := uint32(499)         // wrapped around (+1 for 0)
	if got := elapsedTickMs(now, last); got != 999 {
		t.Fatalf("elapsedTickMs(%d, %d) = %d, want 999", now, last, got)
	}
	if got := elapsedTickMs(5000, 1200); got != 3800 {
		t.Fatalf("elapsedTickMs(5000, 1200) = %d, want 3800", got)
	}
}

func TestIsProtectedShellProcess(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	t.Setenv("ProgramFiles", `C:\Program Files`)
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"System32 conhost", `C:\Windows\System32\conhost.exe`, true},
		{"Windows explorer", `C:\Windows\explorer.exe`, true},
		{"SysWOW64 conhost", `C:\Windows\SysWOW64\conhost.exe`, true},
		{"SystemApps StartMenu", `C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe`, true},
		{"ProgramFiles cow-fus", `C:\Program Files\cow-fus\cow-fus.exe`, true},
		{"Writable Windows Tasks", `C:\Windows\Tasks\conhost.exe`, false},
		{"Writable Windows Temp", `C:\Windows\Temp\explorer.exe`, false},
		{"Writable Windows tracing", `C:\Windows\tracing\dwm.exe`, false},
		{"Nested System32 spool", `C:\Windows\System32\spool\drivers\color\conhost.exe`, false},
		{"Nested SystemApps subdir", `C:\Windows\SystemApps\sub\nested\StartMenuExperienceHost.exe`, false},
		{"Spoofed user conhost", `C:\Users\kiosk\Downloads\conhost.exe`, false},
		{"Spoofed temp cow-fus", `C:\Users\kiosk\AppData\Local\Temp\cow-fus.exe`, false},
		{"Relative", `conhost.exe`, false},
		{"UNC", `\\evil\share\conhost.exe`, false},
		{"Traversal", `C:\Windows\..\Users\kiosk\conhost.exe`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isProtectedShellProcess(tc.path); got != tc.want {
				t.Fatalf("isProtectedShellProcess(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}
