//go:build windows

package main

import (
	"encoding/json"
	"fmt"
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

	// 3. Valid claim token sets HttpOnly SameSite=Strict flow_tok cookie and returns a same-origin meta-refresh to /authorize?prompt=login
	req = httptest.NewRequest(http.MethodGet, "/authorize?claim="+claim+"&user_hint=nurse1", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /authorize with valid claim: got %d, want 200", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /authorize with valid claim: Cache-Control=%q, want no-store", rec.Header().Get("Cache-Control"))
	}
	loc := "/authorize?prompt=login&user_hint=nurse1"
	wantMeta := `<meta http-equiv="refresh" content="0;url=/authorize?prompt=login&amp;user_hint=nurse1">`
	if !strings.Contains(rec.Body.String(), wantMeta) {
		t.Fatalf("GET /authorize body missing meta-refresh %q: %s", wantMeta, rec.Body.String())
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

	for i := 0; i < 3; i++ {
		r := postLogin("baduser", "wrongpass")
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, r.Code)
		}
		if strings.Contains(r.Body.String(), "ldap") || strings.Contains(r.Body.String(), "azo.lan") {
			t.Fatalf("error response leaked internal AD details: %s", r.Body.String())
		}
	}

	r := postLogin("baduser@external.example", "wrongpass")
	if r.Code != http.StatusTooManyRequests {
		t.Fatalf("4th attempt via external UPN alias should be rate-limited (429), got %d", r.Code)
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

func claimFlowCookie(t *testing.T, handler http.Handler, p *idp, flow string) *http.Cookie {
	t.Helper()
	claim := p.SetFlow(flow)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?claim="+claim, nil))
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "flow_tok" {
			return ck
		}
	}
	t.Fatal("missing flow_tok cookie")
	return nil
}

func TestCallbackAndAppSessionFlow(t *testing.T) {
	ev := make(chan event, 8)
	p := newIdP(Config{Addr: "127.0.0.1:8765", Domain: "azo.lan"}, newHub(), ev)
	handler := p.Handler()

	// Unauthenticated /app shows Not signed in
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Not signed in") {
		t.Fatalf("unauthenticated /app: code=%d body=%s", rec.Code, rec.Body.String())
	}

	sid := "sess123"
	p.mu.Lock()
	p.sess[sid] = "nurse1@example.org"
	p.sessAD[sid] = "nurse1"
	p.mu.Unlock()

	code := p.IssueCode(sid)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cb?code="+code, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /cb: code=%d, want 200", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /cb: Cache-Control=%q, want no-store", rec.Header().Get("Cache-Control"))
	}
	wantCBMeta := `<meta http-equiv="refresh" content="0;url=/app">`
	if !strings.Contains(rec.Body.String(), wantCBMeta) {
		t.Fatalf("GET /cb body missing meta-refresh %q: %s", wantCBMeta, rec.Body.String())
	}
	var sidCookie *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "sid" {
			sidCookie = ck
		}
	}
	if sidCookie == nil || !sidCookie.HttpOnly || sidCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("weak or missing sid cookie: %#v", sidCookie)
	}

	// Replay of the same code must fail
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cb?code="+code, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replayed /cb: got %d, want 403", rec.Code)
	}

	// Expired code must fail
	expCode := "expiredcode"
	p.mu.Lock()
	p.codes[expCode] = codeEntry{sid: sid, exp: time.Now().Add(-time.Second)}
	p.mu.Unlock()
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cb?code="+expCode, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired /cb: got %d, want 403", rec.Code)
	}

	// Authenticated /app renders cow-fus-app with expected attributes
	req := httptest.NewRequest(http.MethodGet, "/app", nil)
	req.AddCookie(sidCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		"<cow-fus-app",
		`data-sub="nurse1@example.org"`,
		`data-ad-display="azo.lan\nurse1"`,
		`login_hint=nurse1%40example.org`,
		`data-csrf="` + p.csrfToken(sid) + `"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/app body missing %q: %s", want, body)
		}
	}
}

func TestAppActionsCSRFProtection(t *testing.T) {
	ev := make(chan event, 8)
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, newHub(), ev)
	handler := p.Handler()

	sid := "csrfsess"
	p.mu.Lock()
	p.sess[sid] = "nurse1@example.org"
	p.sessAD[sid] = "nurse1"
	p.mu.Unlock()
	sidCk := &http.Cookie{Name: "sid", Value: sid}
	validToken := p.csrfToken(sid)

	doPost := func(path, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.AddCookie(sidCk)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		r := httptest.NewRecorder()
		handler.ServeHTTP(r, req)
		return r
	}

	for _, path := range []string{"/lock", "/explorer", "/signout"} {
		doPost(path, "")
		doPost(path, "wrong-token")
		select {
		case e := <-ev:
			t.Fatalf("%s without valid CSRF emitted event %#v", path, e)
		default:
		}
	}

	for _, tc := range []struct {
		path string
		kind string
	}{
		{"/lock", "lockbtn"},
		{"/explorer", "explorer"},
		{"/signout", "signout"},
	} {
		rec := doPost(tc.path, validToken)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s status = %d, want 303", tc.path, rec.Code)
		}
		select {
		case e := <-ev:
			if e.kind != tc.kind {
				t.Fatalf("%s emitted %q, want %q", tc.path, e.kind, tc.kind)
			}
		default:
			t.Fatalf("%s did not emit event", tc.path)
		}
	}

	// /app/hb and /app/closed require valid CSRF
	p.ResetAppState()
	doPost("/app/closed", "wrong")
	if p.AppTabClosed() {
		t.Fatal("invalid CSRF on /app/closed should not mark tab closed")
	}
	doPost("/app/closed", validToken)
	if !p.AppTabClosed() {
		t.Fatal("valid CSRF on /app/closed should mark tab closed")
	}
	doPost("/app/hb", validToken)
	if p.AppTabClosed() {
		t.Fatal("valid CSRF on /app/hb should refresh heartbeat")
	}
}

func TestBadgePollStatesAndClear(t *testing.T) {
	ev := make(chan event, 8)
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, newHub(), ev)
	handler := p.Handler()
	flow := "pollflow"
	ck := claimFlowCookie(t, handler, p, flow)

	poll := func() map[string]any {
		req := httptest.NewRequest(http.MethodGet, "/badge-poll?flow="+flow, nil)
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /badge-poll: got %d, want 200", rec.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out
	}

	if got := poll(); got["status"] != "none" {
		t.Fatalf("initial status = %v, want none", got["status"])
	}

	p.setBadgeIndicator("ok")
	p.setPendingBadge("nurse1", "nurse1@azo.lan", "Nurse One")
	got := poll()
	if got["status"] != "need_password" || got["sam"] != "nurse1" || got["indicator"] != "ok" || got["indicatorSeq"].(float64) < 1 {
		t.Fatalf("need_password poll = %#v", got)
	}

	// /badge-clear rejects unauthenticated request
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/badge-clear?flow="+flow, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated /badge-clear: got %d, want 403", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/badge-clear?flow="+flow, nil)
	req.AddCookie(ck)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated /badge-clear: got %d, want 200", rec.Code)
	}
	if got := poll(); got["status"] != "none" {
		t.Fatalf("after clear status = %v, want none", got["status"])
	}

	p.setPendingEnrollBadge("aabbccdd")
	if got := poll(); got["status"] != "enroll_badge" || got["badge"] != "AABBCCDD" {
		t.Fatalf("enroll_badge poll = %#v", got)
	}

	p.clearPendingBadge()
	p.setBadgeError("bad card")
	if got := poll(); got["status"] != "badge_error" || got["message"] != "bad card" {
		t.Fatalf("badge_error poll = %#v", got)
	}
}

func TestDebugLogsEndpoint(t *testing.T) {
	ev := make(chan event, 8)
	// Debug disabled -> 404
	pOff := newIdP(Config{Addr: "127.0.0.1:8765", Debug: false}, newHub(), ev)
	rec := httptest.NewRecorder()
	pOff.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug-logs", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("debug disabled: got %d, want 404", rec.Code)
	}

	p := newIdP(Config{Addr: "127.0.0.1:8765", Debug: true}, newHub(), ev)
	handler := p.Handler()

	// Unauthenticated -> 403
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug-logs", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated /debug-logs: got %d, want 403", rec.Code)
	}

	logBufMu.Lock()
	baseSeq := logSeq
	logBufMu.Unlock()
	logf("debug-endpoint-test-marker")

	flow := "dbgflow"
	flowCk := claimFlowCookie(t, handler, p, flow)
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/debug-logs?since=%d&flow=%s", baseSeq, flow), nil)
	req.AddCookie(flowCk)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("flow_tok /debug-logs: got %d, want 200", rec.Code)
	}
	var payload struct {
		Entries []logEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(payload.Entries) == 0 || payload.Entries[0].Msg != "debug-endpoint-test-marker" {
		t.Fatalf("unexpected entries via flow_tok: %#v", payload.Entries)
	}

	// Also accessible via sid cookie
	p.mu.Lock()
	p.sess["dbgsid"] = "nurse1@azo.lan"
	p.mu.Unlock()
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/debug-logs?since=%d", baseSeq), nil)
	req.AddCookie(&http.Cookie{Name: "sid", Value: "dbgsid"})
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sid /debug-logs: got %d, want 200", rec.Code)
	}
}

func TestHelperEndpointsAuthAndRoundtrip(t *testing.T) {
	ev := make(chan event, 8)
	h := newHub()
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, h, ev)
	handler := p.Handler()

	// All helper endpoints must reject missing/wrong token with 403
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/helper/hb"},
		{http.MethodGet, "/helper/poll"},
		{http.MethodPost, "/helper/ack?id=1"},
		{http.MethodPost, "/helper/lock"},
		{http.MethodPost, "/helper/explorer"},
	} {
		for _, tok := range []string{"", "wrong"} {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tok != "" {
				req.Header.Set("X-Helper-Token", tok)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s (tok=%q): got %d, want 403", tc.method, tc.path, tok, rec.Code)
			}
		}
	}

	// /helper/hb updates Alive, Idle, ScreenSize
	req := httptest.NewRequest(http.MethodPost, "/helper/hb?idle_ms=1500&sw=1280&sh=720", nil)
	req.Header.Set("X-Helper-Token", h.token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !h.Alive() || h.Idle() != 1500*time.Millisecond {
		t.Fatalf("hb failed: code=%d alive=%v idle=%v", rec.Code, h.Alive(), h.Idle())
	}
	if w, ht := h.ScreenSize(); w != 1280 || ht != 720 {
		t.Fatalf("ScreenSize = %dx%d, want 1280x720", w, ht)
	}

	// /helper/poll returns encrypted command decryptable with hub token
	h.cmds <- helperCmd{ID: "cmd1", Cmd: "switch", Desktop: "lock"}
	req = httptest.NewRequest(http.MethodGet, "/helper/poll", nil)
	req.Header.Set("X-Helper-Token", h.token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/helper/poll code = %d, want 200", rec.Code)
	}
	dec, err := decryptHelperCmd(h.token, rec.Body.Bytes())
	if err != nil || dec.ID != "cmd1" || dec.Cmd != "switch" || dec.Desktop != "lock" {
		t.Fatalf("decryptHelperCmd: dec=%#v err=%v", dec, err)
	}

	// /helper/lock and /helper/explorer emit events
	for _, tc := range []struct {
		path string
		kind string
	}{
		{"/helper/lock", "lockbtn"},
		{"/helper/explorer", "explorer"},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, nil)
		req.Header.Set("X-Helper-Token", h.token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s code = %d, want 200", tc.path, rec.Code)
		}
		e := <-ev
		if e.kind != tc.kind {
			t.Fatalf("%s emitted %q, want %q", tc.path, e.kind, tc.kind)
		}
	}
}

func TestLoginLimiterWindowAndReset(t *testing.T) {
	l := newLoginLimiter("azo.lan")
	for i := 0; i < 3; i++ {
		if !l.allow("Nurse1") {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
		l.recordFailure("nurse1")
	}
	for _, alias := range []string{"NURSE1", `azo\nurse1`, "nurse1@azo.lan", "nurse1@azoudenaarde.be"} {
		if l.allow(alias) {
			t.Fatalf("4th attempt for alias %q should be blocked", alias)
		}
	}
	l.resetUser(`AZO\Nurse1`)
	if !l.allow("nurse1") {
		t.Fatal("resetUser should clear per-user counter")
	}

	l2 := newLoginLimiter("azo.lan")
	for i := 0; i < 10; i++ {
		u := fmt.Sprintf("user%d", i)
		if !l2.allow(u) {
			t.Fatalf("global attempt %d should be allowed", i+1)
		}
		l2.recordFailure(u)
	}
	if l2.allow("brandnew") {
		t.Fatal("global 11th failure window should block new users")
	}
}

func TestConfirmPendingEnrollBadge(t *testing.T) {
	ev := make(chan event, 4)
	p := newIdP(Config{Addr: "127.0.0.1:8765"}, newHub(), ev)

	// No pending badge
	if _, ok := p.confirmPendingEnrollBadge("AABB", "1"); ok {
		t.Fatal("expected false when no badge is pending")
	}

	p.setPendingEnrollBadge("aabbccdd")
	if _, ok := p.confirmPendingEnrollBadge("AABBCCDD", ""); ok {
		t.Fatal("expected false when confirm checkbox is unset")
	}
	if _, ok := p.confirmPendingEnrollBadge("DEADBEEF", "1"); ok {
		t.Fatal("expected false when submitted UID mismatches pending UID")
	}
	got, ok := p.confirmPendingEnrollBadge("aabbccdd", "1")
	if !ok || got != "AABBCCDD" {
		t.Fatalf("expected confirmed AABBCCDD, got ok=%v uid=%q", ok, got)
	}
}

func TestAppIntranetURLSchemeFilter(t *testing.T) {
	ev := make(chan event, 4)
	p := newIdP(Config{Addr: "127.0.0.1:8765", IntranetURL: "javascript:alert(1)"}, newHub(), ev)
	p.mu.Lock()
	p.sess["s1"] = "nurse1@example.org"
	p.mu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/app", nil)
	req.AddCookie(&http.Cookie{Name: "sid", Value: "s1"})
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), "javascript:alert") {
		t.Fatalf("unsafe intranet URL leaked into /app: %s", rec.Body.String())
	}
}
