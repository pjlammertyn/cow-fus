//go:build windows

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSafeRemoveChildRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	for _, bad := range []string{"", ".", "..", `..\outside`, `a/b`, `a\b`} {
		if err := safeRemoveChild(root, bad); err == nil {
			t.Fatalf("expected safeRemoveChild(%q, %q) to fail", root, bad)
		}
	}

	// Legitimate child folder is removed cleanly
	childDir := filepath.Join(root, "prof1")
	if err := os.MkdirAll(childDir, 0o700); err != nil {
		t.Fatalf("mkdir child: %v", err)
	}
	if err := os.WriteFile(filepath.Join(childDir, "Preferences"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write pref: %v", err)
	}
	if err := safeRemoveChild(root, "prof1"); err != nil {
		t.Fatalf("safeRemoveChild valid child failed: %v", err)
	}
	if _, err := os.Stat(childDir); !os.IsNotExist(err) {
		t.Fatalf("expected child dir to be deleted, stat err=%v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("outside file should still exist: %v", err)
	}
}

func TestStateString(t *testing.T) {
	tests := []struct {
		st   state
		want string
	}{
		{stBoot, "BOOT"},
		{stReady, "READY"},
		{stActive, "ACTIVE"},
		{stLocked, "LOCKED"},
		{stResetting, "RESETTING"},
	}
	for _, tc := range tests {
		if got := tc.st.String(); got != tc.want {
			t.Fatalf("%d.String() = %q, want %q", tc.st, got, tc.want)
		}
	}
}

func TestIsSameOwner(t *testing.T) {
	m := &Machine{owner: "nurse1@example.org", ownerAD: "nurse1"}
	tests := []struct {
		name   string
		sub    string
		adUser string
		want   bool
	}{
		{"AD match case-insensitive", "other@example.org", "NURSE1", true},
		{"AD mismatch", "nurse1@example.org", "nurse2", false},
		{"UPN match without AD", "NURSE1@example.org", "", true},
		{"empty both", "", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := m.isSameOwner(tc.sub, tc.adUser); got != tc.want {
				t.Fatalf("isSameOwner(%q, %q) = %v, want %v", tc.sub, tc.adUser, got, tc.want)
			}
		})
	}
}

func TestBrowserArgs(t *testing.T) {
	h := newHub()
	h.mu.Lock()
	h.screenW, h.screenH = 1366, 768
	h.mu.Unlock()

	m := &Machine{cfg: Config{Domain: "azo.lan", Windowed: false}, hub: h}
	kiosk := m.browserArgs(`C:\prof`, "http://127.0.0.1:8765/authorize", true)
	if !slices.Contains(kiosk, "--kiosk") || !slices.Contains(kiosk, "--window-size=1366,768") {
		t.Fatalf("unexpected kiosk args: %v", kiosk)
	}

	m.cfg.Windowed = true
	win := m.browserArgs(`C:\prof`, "http://127.0.0.1:8765/authorize", true)
	if !slices.Contains(win, "--app=http://127.0.0.1:8765/authorize") || slices.Contains(win, "--kiosk") {
		t.Fatalf("unexpected windowed args: %v", win)
	}

	work := m.browserArgs(`C:\prof`, "http://127.0.0.1:8765/cb?code=1", false)
	joined := strings.Join(work, " ")
	if !strings.Contains(joined, "--auth-server-allowlist=*.azo.lan,") {
		t.Fatalf("work args missing domain allowlist: %v", work)
	}
	if strings.Contains(joined, "--auth-negotiate-delegate-allowlist") {
		t.Fatalf("work args must not forward TGT delegation: %v", work)
	}
}

func TestEHRUsernameAndADUsername(t *testing.T) {
	m := &Machine{owner: "upn@example.org", ownerAD: "aduser", ownerEHR: "  ehr1  "}
	if got := m.ehrUsername(); got != "ehr1" {
		t.Fatalf("ehrUsername = %q, want ehr1", got)
	}
	if got := m.adUsername(); got != "aduser" {
		t.Fatalf("adUsername = %q, want aduser", got)
	}
	m.ownerEHR = "   "
	if got := m.ehrUsername(); got != "aduser" {
		t.Fatalf("fallback ehrUsername = %q, want aduser", got)
	}
	m.ownerAD = ""
	if got := m.adUsername(); got != "upn@example.org" {
		t.Fatalf("fallback adUsername = %q, want upn@example.org", got)
	}
}

func TestDrainEventsPreservesSession(t *testing.T) {
	ev := make(chan event, 8)
	m := &Machine{ev: ev}
	ev <- event{kind: "lockbtn"}
	ev <- event{kind: "explorer"}
	ev <- event{kind: "session", et: 5}
	ev <- event{kind: "auth"}

	m.drainEvents()
	got := <-ev
	if got.kind != "session" || got.et != 5 {
		t.Fatalf("expected preserved session event, got %#v", got)
	}
}

func TestWipeChildren(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "child1", "sub")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "data"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := wipeChildren(root); err != nil {
		t.Fatalf("wipeChildren: %v", err)
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("expected empty root after wipeChildren, got %v", ents)
	}
}

func TestLogRingBuffer(t *testing.T) {
	logBufMu.Lock()
	start := logSeq
	logBufMu.Unlock()

	for i := 0; i < maxLogEntries+10; i++ {
		logf("ring-entry-%d", i)
	}
	all := getRecentLogs(0)
	if len(all) != maxLogEntries {
		t.Fatalf("len(getRecentLogs(0)) = %d, want %d", len(all), maxLogEntries)
	}
	filtered := getRecentLogs(start + int64(maxLogEntries+5))
	if len(filtered) != 5 {
		t.Fatalf("len(filtered) = %d, want 5", len(filtered))
	}
	if filtered[0].Msg != "ring-entry-305" {
		t.Fatalf("filtered[0].Msg = %q, want ring-entry-305", filtered[0].Msg)
	}
}
