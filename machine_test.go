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
	if !slices.Contains(kiosk, "--kiosk") || !slices.Contains(kiosk, "--window-size=1366,768") || !slices.Contains(kiosk, "--disable-dev-tools") {
		t.Fatalf("unexpected kiosk args: %v", kiosk)
	}

	m.cfg.Windowed = true
	win := m.browserArgs(`C:\prof`, "http://127.0.0.1:8765/authorize", true)
	if !slices.Contains(win, "--app=http://127.0.0.1:8765/authorize") || slices.Contains(win, "--kiosk") {
		t.Fatalf("unexpected windowed args: %v", win)
	}

	work := m.browserArgs(`C:\prof`, "http://127.0.0.1:8765/cb?code=1", false)
	joined := strings.Join(work, " ")
	if !strings.Contains(joined, "--auth-server-allowlist=*.azo.lan") {
		t.Fatalf("work args missing domain allowlist: %v", work)
	}
	if strings.Contains(joined, "azoudenaarde") || strings.Contains(joined, "microsoftazuread-sso") {
		t.Fatalf("work args leaked hardcoded or unconfigured Entra domains: %v", work)
	}
	if strings.Contains(joined, "--auth-negotiate-delegate-allowlist") {
		t.Fatalf("work args must not forward TGT delegation: %v", work)
	}

	m.cfg.TenantID = "tid"
	m.cfg.ClientID = "cid"
	m.cfg.AuthAllowlist = "sso.example.lan, *.intranet.lan"
	workEntra := strings.Join(m.browserArgs(`C:\prof`, "http://127.0.0.1:8765/cb?code=1", false), " ")
	if !strings.Contains(workEntra, "--auth-server-allowlist=*.azo.lan,*.microsoftazuread-sso.com,*.login.microsoftonline.com,sso.example.lan,*.intranet.lan") {
		t.Fatalf("unexpected Entra+custom allowlist: %s", workEntra)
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
	if len(ev) != 0 {
		t.Fatalf("expected all non-session events to be drained, %d left", len(ev))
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

	logf("line1\r\nline2\nline3")
	last := getRecentLogs(0)
	if strings.ContainsAny(last[len(last)-1].Msg, "\r\n") {
		t.Fatalf("logf did not strip newlines: %q", last[len(last)-1].Msg)
	}

	clearLogBuf()
	if got := getRecentLogs(0); len(got) != 0 {
		t.Fatalf("clearLogBuf left %d entries", len(got))
	}
}

func TestLockClearsOwnerPass(t *testing.T) {
	ev := make(chan event, 4)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	m := &Machine{cfg: Config{Addr: "127.0.0.1:8765"}, hub: h, idp: p, ev: ev, ownerPass: "supersecret"}
	m.lock("test")
	if m.ownerPass != "" {
		t.Fatal("lock() did not clear m.ownerPass")
	}
	if m.st != stLocked {
		t.Fatalf("state = %v, want LOCKED", m.st)
	}
}

func TestIsReparsePointNormalAndMissing(t *testing.T) {
	dir := t.TempDir()
	rp, err := isReparsePoint(dir)
	if err != nil || rp {
		t.Fatalf("normal temp dir: rp=%v err=%v", rp, err)
	}
	missing := filepath.Join(dir, "does-not-exist")
	rp, err = isReparsePoint(missing)
	if err != nil || rp {
		t.Fatalf("missing path: rp=%v err=%v", rp, err)
	}
}

func TestUnknownBadgeDoesNotResetActiveOrLocked(t *testing.T) {
	ev := make(chan event, 4)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	m := &Machine{cfg: Config{Addr: "127.0.0.1:8765"}, hub: h, idp: p, ev: ev, st: stActive, owner: "nurse1@example.org", ownerAD: "nurse1"}

	m.handle(event{kind: "badge_unknown", sub: "DEADBEEF1234"})
	if m.st != stActive || m.owner != "nurse1@example.org" {
		t.Fatalf("active session disrupted by unknown badge: st=%v owner=%q", m.st, m.owner)
	}
	if uid, ok := p.getPendingEnrollBadge(); ok || uid != "" {
		t.Fatalf("unknown badge should not arm enrollment while session is active: uid=%q ok=%v", uid, ok)
	}

	m.st = stLocked
	m.handle(event{kind: "badge_unknown", sub: "DEADBEEF1234"})
	if m.st != stLocked {
		t.Fatalf("locked session reset by unknown badge: st=%v", m.st)
	}
	if uid, ok := p.getPendingEnrollBadge(); !ok || uid != "DEADBEEF1234" {
		t.Fatalf("expected pending enroll badge on locked screen, got uid=%q ok=%v", uid, ok)
	}
}

func TestWriteLaunchFile(t *testing.T) {
	dir := t.TempDir()
	target := `http://127.0.0.1:8765/authorize?claim=abc&user_hint=a<b`
	fileURL, err := writeLaunchFile(dir, target)
	if err != nil {
		t.Fatalf("writeLaunchFile: %v", err)
	}
	if !strings.HasPrefix(fileURL, "file:///") || !strings.HasSuffix(fileURL, "/launch.html") {
		t.Fatalf("unexpected file URL: %q", fileURL)
	}
	b, err := os.ReadFile(filepath.Join(dir, "launch.html"))
	if err != nil {
		t.Fatalf("read launch.html: %v", err)
	}
	body := string(b)
	if !strings.Contains(body, "abc&amp;user_hint=a&lt;b") {
		t.Fatalf("launch.html did not escape target URL: %q", body)
	}
}
