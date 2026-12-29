//go:build windows

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAuthorizeClaimFlow(t *testing.T) {
	ev := make(chan event, 8)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	handler := p.Handler()

	flow := "testflow1234"
	claim := p.SetFlow(flow)
	if claim == "" {
		t.Fatal("expected non-empty claim token from SetFlow")
	}

	// 1. Unauthenticated GET without claim must be rejected without claiming the flow
	req := httptest.NewRequest(http.MethodGet, "/authorize?prompt=login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /authorize without claim: got %d, want 403", rec.Code)
	}

	// 2. Wrong claim token must be rejected
	req = httptest.NewRequest(http.MethodGet, "/authorize?claim=wrongtoken", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /authorize with wrong claim: got %d, want 403", rec.Code)
	}

	// 3. Valid claim token sets HttpOnly SameSite=Strict flow_tok cookie and redirects to /authorize?prompt=login
	req = httptest.NewRequest(http.MethodGet, "/authorize?claim="+claim+"&user_hint=nurse1", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET /authorize with valid claim: got %d, want 303", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if loc != "/authorize?prompt=login&user_hint=nurse1" {
		t.Fatalf("unexpected redirect location: %q", loc)
	}
	var flowCookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "flow_tok" {
			flowCookie = ck
		}
	}
	if flowCookie == nil || flowCookie.Value == "" {
		t.Fatal("expected flow_tok cookie to be set")
	}
	if !flowCookie.HttpOnly || flowCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("flow_tok cookie flags weak: HttpOnly=%v SameSite=%v", flowCookie.HttpOnly, flowCookie.SameSite)
	}

	// 4. Replay of the same claim token without cookie must be rejected
	req = httptest.NewRequest(http.MethodGet, "/authorize?claim="+claim, nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replayed claim: got %d, want 403", rec.Code)
	}

	// 5. Follow-up GET with flow_tok cookie succeeds and renders login page
	req = httptest.NewRequest(http.MethodGet, loc, nil)
	req.AddCookie(flowCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authorize with flow_tok cookie: got %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), flow) {
		t.Fatal("expected rendered login page to contain active flow ID")
	}
}

func TestBadgePollAuthAndLoggingInTransition(t *testing.T) {
	ev := make(chan event, 8)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	handler := p.Handler()

	flow := "flowbadge5678"
	claim := p.SetFlow(flow)

	// Claim flow to get legitimate lock-screen cookie
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?claim="+claim, nil))
	var flowCookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "flow_tok" {
			flowCookie = ck
		}
	}
	if flowCookie == nil {
		t.Fatal("missing flow_tok cookie")
	}

	// Simulate badge tap triggering instant login (clears active p.flow and sets badgeLoggingIn)
	p.triggerBadgeLoginWithPassword("nurse1", "nurse1@azo.lan", "n1", "secret")

	// Unauthenticated caller must get 403 even while badgeLoggingIn is set
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/badge-poll?flow="+flow, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated /badge-poll during logging_in: got %d, want 403", rec.Code)
	}

	// Legitimate lock-screen browser holding flow_tok still receives logging_in status
	req := httptest.NewRequest(http.MethodGet, "/badge-poll?flow="+flow, nil)
	req.AddCookie(flowCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated /badge-poll during logging_in: got %d, want 200", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /badge-poll json: %v", err)
	}
	if payload["status"] != "logging_in" || payload["sam"] != "nurse1" {
		t.Fatalf("unexpected /badge-poll response: %#v", payload)
	}
}

func TestHelperAckPropagatesErrors(t *testing.T) {
	ev := make(chan event, 8)
	h := newHub()
	h.mu.Lock()
	h.lastHB = time.Now()
	h.mu.Unlock()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	handler := p.Handler()

	// 1. Ack with error must cause hub.Send to return that error
	errCh := make(chan error, 1)
	go func() {
		errCh <- h.Send(helperCmd{Cmd: "ehrlogout"}, 2*time.Second)
	}()
	cmd := <-h.cmds
	req := httptest.NewRequest(http.MethodPost, "/helper/ack?id="+url.QueryEscape(cmd.ID)+"&err="+url.QueryEscape("logout timeout"), nil)
	req.Header.Set("X-Helper-Token", h.token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/helper/ack status: got %d, want 200", rec.Code)
	}
	err := <-errCh
	if err == nil || !strings.Contains(err.Error(), "logout timeout") {
		t.Fatalf("expected error containing 'logout timeout', got: %v", err)
	}

	// 2. Ack without error returns nil
	go func() {
		errCh <- h.Send(helperCmd{Cmd: "ehrlogout"}, 2*time.Second)
	}()
	cmd = <-h.cmds
	req = httptest.NewRequest(http.MethodPost, "/helper/ack?id="+url.QueryEscape(cmd.ID), nil)
	req.Header.Set("X-Helper-Token", h.token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if err := <-errCh; err != nil {
		t.Fatalf("expected nil error on clean ack, got: %v", err)
	}
}

func TestSecurityHeadersAndMethodEnforcement(t *testing.T) {
	ev := make(chan event, 8)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	handler := p.Handler()

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize", nil))
	if rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("Referrer-Policy") != "no-referrer" ||
		rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %#v", rec.Header())
	}

	// Wrong HTTP methods must be rejected with 405
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/authorize"},
		{http.MethodGet, "/badge-clear"},
		{http.MethodPost, "/badge-poll"},
		{http.MethodPost, "/cb"},
		{http.MethodGet, "/helper/ack"},
		{http.MethodGet, "/app/closed"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s: got %d, want 405", tc.method, tc.path, rec.Code)
		}
	}
}

func TestClearPendingKnownBadgeDoesNotPromoteToEnroll(t *testing.T) {
	ev := make(chan event, 8)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	p.setPendingBadgeWithUID("DEADBEEF", "nurse1", "nurse1@azo.lan", "Nurse One")
	p.clearPendingKnownBadge()
	if uid, ok := p.getPendingEnrollBadge(); ok || uid != "" {
		t.Fatalf("expected clearPendingKnownBadge NOT to populate badgeEnrollUID, got %q", uid)
	}
}

func TestLoginRateLimiterAndGenericError(t *testing.T) {
	ev := make(chan event, 8)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765", Domain: "azo.lan"}, h, ev)
	handler := p.Handler()

	flow := "ratelimitflow"
	claim := p.SetFlow(flow)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?claim="+claim, nil))
	var flowCookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "flow_tok" {
			flowCookie = ck
		}
	}
	if flowCookie == nil {
		t.Fatal("missing flow_tok cookie")
	}

	postLogin := func(u, pw string) *httptest.ResponseRecorder {
		form := url.Values{"u": {u}, "p": {pw}, "flow": {flow}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(flowCookie)
		r := httptest.NewRecorder()
		handler.ServeHTTP(r, req)
		return r
	}

	for i := 0; i < 5; i++ {
		r := postLogin("baduser", "wrongpass")
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, r.Code)
		}
		if strings.Contains(r.Body.String(), "ldap") || strings.Contains(r.Body.String(), "azo.lan") {
			t.Fatalf("error response leaked internal AD details: %s", r.Body.String())
		}
	}

	r := postLogin("baduser", "wrongpass")
	if r.Code != http.StatusTooManyRequests {
		t.Fatalf("6th attempt should be rate-limited (429), got %d", r.Code)
	}
}

func TestHelperCmdEncryptDecryptReplayProtection(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	enc, err := encryptHelperCmd(token, helperCmd{ID: "1", Cmd: "switch", Desktop: "lock"})
	if err != nil {
		t.Fatalf("encryptHelperCmd: %v", err)
	}
	dec, err := decryptHelperCmd(token, enc)
	if err != nil || dec.Cmd != "switch" || dec.Desktop != "lock" {
		t.Fatalf("decryptHelperCmd failed: dec=%#v err=%v", dec, err)
	}

	// Stale timestamp must be rejected
	staleEnc, err := encryptHelperCmd(token, helperCmd{
		ID:     "2",
		SentAt: time.Now().Add(-5 * time.Minute).Unix(),
		Cmd:    "switch",
	})
	if err != nil {
		t.Fatalf("encryptHelperCmd stale: %v", err)
	}
	if _, err := decryptHelperCmd(token, staleEnc); err == nil {
		t.Fatal("expected stale helper payload timestamp to be rejected")
	}
}
