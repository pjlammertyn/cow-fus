//go:build windows

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var helperCmdAAD = []byte("cow-fus-helper-cmd-v1")

func encryptHelperCmd(token string, c helperCmd) ([]byte, error) {
	if c.SentAt == 0 {
		c.SentAt = time.Now().Unix()
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	key := sha256.Sum256([]byte("cow-fus-helper-ipc:" + token))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nonce, nonce, raw, helperCmdAAD)
	out := make([]byte, base64.StdEncoding.EncodedLen(len(ct)))
	base64.StdEncoding.Encode(out, ct)
	return out, nil
}

func decryptHelperCmd(token string, encoded []byte) (helperCmd, error) {
	var c helperCmd
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return c, err
	}
	key := sha256.Sum256([]byte("cow-fus-helper-ipc:" + token))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return c, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return c, err
	}
	ns := gcm.NonceSize()
	if len(ct) < ns {
		return c, fmt.Errorf("short helper payload")
	}
	pt, err := gcm.Open(nil, ct[:ns], ct[ns:], helperCmdAAD)
	if err != nil {
		return c, err
	}
	defer clear(pt)
	if err := json.Unmarshal(pt, &c); err != nil {
		return c, err
	}
	now := time.Now().Unix()
	if c.SentAt <= 0 || now-c.SentAt > 60 || c.SentAt-now > 60 {
		return helperCmd{}, fmt.Errorf("stale or invalid helper payload timestamp")
	}
	return c, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------- helper hub

type helperCmd struct {
	ID           string   `json:"id"`
	SentAt       int64    `json:"sent_at,omitempty"`
	Cmd          string   `json:"cmd"`               // "switch" | "closeapp" | "closeotherapps" | "openexplorer" | "mapdrives" | "unmapdrives" | "ehrlogin" | "ehrlogout"
	Desktop      string   `json:"desktop,omitempty"` // "lock" | "default"
	PIDs         []uint32 `json:"pids,omitempty"`
	KeepApp      string   `json:"keep_app,omitempty"`
	KeepTitle    string   `json:"keep_title,omitempty"`
	GraceMs      int      `json:"grace_ms,omitempty"`
	Domain       string   `json:"domain,omitempty"`
	Username     string   `json:"username,omitempty"`
	Password     string   `json:"password,omitempty"`
	Share        string   `json:"share,omitempty"`
	Shared       string   `json:"shared,omitempty"`
	Personal     string   `json:"personal,omitempty"`
	EHRType        string   `json:"ehr_type,omitempty"`
	WindowTitle    string   `json:"window_title,omitempty"`
	WindowClass    string   `json:"window_class,omitempty"`
	LoginDialog    string   `json:"login_dialog,omitempty"`
	UserField      string   `json:"user_field,omitempty"`
	UserID         string   `json:"user_id,omitempty"`
	PassField      string   `json:"pass_field,omitempty"`
	PassID         string   `json:"pass_id,omitempty"`
	OKButton       string   `json:"ok_button,omitempty"`
	OKID           string   `json:"ok_id,omitempty"`
	LogoutButton   string   `json:"logout_button,omitempty"`
	LogoutID       string   `json:"logout_id,omitempty"`
	LogoutShortcut string   `json:"logout_shortcut,omitempty"`
	LogoutURL      string   `json:"logout_url,omitempty"`
	JABDLL         string   `json:"jab_dll,omitempty"`
	TimeoutMs      int      `json:"timeout_ms,omitempty"`
}

type hub struct {
	token   string
	cmds    chan helperCmd
	mu      sync.Mutex
	acks    map[string]chan string
	lastHB  time.Time
	idle    time.Duration
	screenW int
	screenH int
}

func newHub() *hub {
	return &hub{token: randHex(16), cmds: make(chan helperCmd, 8), acks: map[string]chan string{}, screenW: 1920, screenH: 1080}
}

func (h *hub) ScreenSize() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.screenW <= 0 || h.screenH <= 0 {
		return 1920, 1080
	}
	return h.screenW, h.screenH
}

func (h *hub) Alive() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.lastHB.IsZero() && time.Since(h.lastHB) < 5*time.Second
}

func (h *hub) Idle() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.idle
}

func (h *hub) ResetHB() {
	h.mu.Lock()
	h.lastHB = time.Time{}
	h.idle = 0
	h.mu.Unlock()
	for {
		select {
		case <-h.cmds:
		default:
			return
		}
	}
}

// Send queues a command for the helper and waits for its ack.
func (h *hub) Send(c helperCmd, timeout time.Duration) error {
	if !h.Alive() {
		return fmt.Errorf("helper not alive")
	}
	c.ID = randHex(4)
	ch := make(chan string, 1)
	h.mu.Lock()
	h.acks[c.ID] = ch
	h.mu.Unlock()
	defer func() { h.mu.Lock(); delete(h.acks, c.ID); h.mu.Unlock() }()
	select {
	case h.cmds <- c:
	case <-time.After(timeout):
		return fmt.Errorf("helper queue full")
	}
	select {
	case ackErr := <-ch:
		if ackErr != "" {
			return fmt.Errorf("helper %s failed: %s", c.Cmd, ackErr)
		}
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("helper ack timeout for %s", c.Cmd)
	}
}

// --------------------------------------------------------------------- Login rate limiter

type loginLimiter struct {
	mu      sync.Mutex
	domain  string
	global  []time.Time
	perUser map[string][]time.Time
}

func newLoginLimiter(domain string) *loginLimiter {
	return &loginLimiter{domain: strings.ToLower(strings.TrimSpace(domain)), perUser: make(map[string][]time.Time)}
}

func (l *loginLimiter) normalizeKey(user string) string {
	key := strings.ToLower(strings.TrimSpace(user))
	if key == "" {
		return ""
	}
	if i := strings.IndexByte(key, '\\'); i >= 0 {
		key = key[i+1:]
	} else if i := strings.IndexByte(key, '@'); i >= 0 {
		key = key[:i]
	}
	return strings.TrimSpace(key)
}

func pruneWindow(ts []time.Time, cutoff time.Time) []time.Time {
	n := 0
	for _, t := range ts {
		if t.After(cutoff) {
			ts[n] = t
			n++
		}
	}
	return ts[:n]
}

func (l *loginLimiter) allow(user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-2 * time.Minute)
	l.global = pruneWindow(l.global, cutoff)
	if len(l.global) >= 10 {
		return false
	}
	key := l.normalizeKey(user)
	if key != "" {
		u := pruneWindow(l.perUser[key], cutoff)
		if len(u) == 0 {
			delete(l.perUser, key)
		} else {
			l.perUser[key] = u
		}
		if len(u) >= 3 {
			return false
		}
	}
	return true
}

func (l *loginLimiter) recordFailure(user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-2 * time.Minute)
	l.global = append(pruneWindow(l.global, cutoff), now)
	key := l.normalizeKey(user)
	if key != "" {
		l.perUser[key] = append(pruneWindow(l.perUser[key], cutoff), now)
	}
}

func (l *loginLimiter) resetUser(user string) {
	key := l.normalizeKey(user)
	if key == "" {
		return
	}
	l.mu.Lock()
	delete(l.perUser, key)
	l.mu.Unlock()
}

// --------------------------------------------------------------------- IdP

type idp struct {
	cfg            Config
	hub            *hub
	events         chan<- event
	csrfSecret     string
	limiter        *loginLimiter
	mu             sync.Mutex
	flow           string               // the only login flow currently accepted
	flowCookie     string               // HttpOnly cookie bound to the active lock-screen browser
	flowClaim      string               // single-use bootstrap token required to claim flowCookie on /authorize
	flowClaimed    bool                 // whether the lock-screen browser has claimed flowCookie
	prevFlow       string               // recently completed flow (retained briefly for logging_in status polling)
	prevFlowCookie string
	prevFlowTime   time.Time
	sess           map[string]string    // sid  -> sub   (server-side IdP sessions)
	sessAD         map[string]string    // sid  -> adUser
	codes          map[string]codeEntry // code -> sid   (one-time, 60 s)

	badgeMu        sync.Mutex
	badgeSAM       string
	badgeUPN       string
	badgeDisp      string
	badgeEnrollUID string
	badgeLastUID   string
	badgeLoggingIn string
	badgeError         string
	badgeErrorTime     time.Time
	badgeIndicator     string
	badgeIndicatorSeq  int64
	badgeIndicatorTime time.Time
	badgeTime          time.Time

	appMu     sync.Mutex
	appOpen   bool
	lastAppHB time.Time
}

func (p *idp) MarkAppOpened() {
	p.appMu.Lock()
	p.appOpen = true
	p.lastAppHB = time.Now()
	p.appMu.Unlock()
}

func (p *idp) ResetAppState() {
	p.appMu.Lock()
	p.appOpen = false
	p.lastAppHB = time.Time{}
	p.appMu.Unlock()
}

func (p *idp) AppTabClosed() bool {
	p.appMu.Lock()
	defer p.appMu.Unlock()
	if !p.appOpen {
		return false
	}
	return time.Since(p.lastAppHB) > 3*time.Second
}

func (p *idp) setPendingBadge(sam, upn, disp string) {
	p.setPendingBadgeWithUID("", sam, upn, disp)
}

func (p *idp) setPendingBadgeWithUID(uidHex, sam, upn, disp string) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	p.badgeSAM = sam
	p.badgeUPN = upn
	p.badgeDisp = disp
	p.badgeEnrollUID = ""
	p.badgeLoggingIn = ""
	p.badgeError = ""
	p.badgeLastUID = strings.ToUpper(strings.TrimSpace(uidHex))
	p.badgeTime = time.Now()
}

func (p *idp) setPendingEnrollBadge(uidHex string) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	p.badgeSAM, p.badgeUPN, p.badgeDisp, p.badgeLoggingIn, p.badgeError = "", "", "", "", ""
	u := strings.ToUpper(strings.TrimSpace(uidHex))
	p.badgeEnrollUID = u
	p.badgeLastUID = u
	p.badgeTime = time.Now()
}

func (p *idp) setBadgeError(msg string) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	p.badgeError = msg
	p.badgeErrorTime = time.Now()
}

func (p *idp) getBadgeError() (string, bool) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	if p.badgeError == "" || time.Since(p.badgeErrorTime) > 8*time.Second {
		p.badgeError = ""
		return "", false
	}
	return p.badgeError, true
}

func (p *idp) setBadgeIndicator(state string) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	p.badgeIndicator = state
	p.badgeIndicatorSeq++
	p.badgeIndicatorTime = time.Now()
}

func (p *idp) getBadgeIndicator() (string, int64) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	if p.badgeIndicator == "" || time.Since(p.badgeIndicatorTime) > 3*time.Second {
		p.badgeIndicator = ""
		return "", p.badgeIndicatorSeq
	}
	return p.badgeIndicator, p.badgeIndicatorSeq
}

func (p *idp) getBadgeLoggingIn() (string, bool) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	if p.badgeLoggingIn == "" || time.Since(p.badgeTime) > 10*time.Second {
		p.badgeLoggingIn = ""
		return "", false
	}
	return p.badgeLoggingIn, true
}

func (p *idp) getPendingEnrollBadge() (string, bool) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	if p.badgeEnrollUID == "" || time.Since(p.badgeTime) > 60*time.Second {
		p.badgeEnrollUID = ""
		return "", false
	}
	return p.badgeEnrollUID, true
}

func (p *idp) confirmPendingEnrollBadge(submittedUID, confirm string) (string, bool) {
	if confirm != "1" {
		return "", false
	}
	pendUID, ok := p.getPendingEnrollBadge()
	if !ok || pendUID == "" {
		return "", false
	}
	clean := strings.ToUpper(strings.TrimSpace(submittedUID))
	if subtle.ConstantTimeCompare([]byte(clean), []byte(pendUID)) != 1 {
		return "", false
	}
	return pendUID, true
}

func (p *idp) getPendingBadge() (sam, upn, disp string, ok bool) {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	if p.badgeSAM == "" || time.Since(p.badgeTime) > 60*time.Second {
		p.badgeSAM, p.badgeUPN, p.badgeDisp = "", "", ""
		return "", "", "", false
	}
	return p.badgeSAM, p.badgeUPN, p.badgeDisp, true
}

func (p *idp) clearPendingBadge() {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	p.badgeSAM, p.badgeUPN, p.badgeDisp, p.badgeEnrollUID, p.badgeLastUID, p.badgeLoggingIn, p.badgeError = "", "", "", "", "", "", ""
}

func (p *idp) clearPendingKnownBadge() {
	p.badgeMu.Lock()
	defer p.badgeMu.Unlock()
	p.badgeSAM, p.badgeUPN, p.badgeDisp, p.badgeEnrollUID, p.badgeLastUID = "", "", "", "", ""
}

func (p *idp) triggerBadgeLoginWithPassword(sam, upn, ehrUser, pass string) {
	p.mu.Lock()
	flow := p.flow
	p.mu.Unlock()
	p.clearPendingBadge()
	p.badgeMu.Lock()
	p.badgeLoggingIn = sam
	p.badgeTime = time.Now()
	p.badgeMu.Unlock()
	p.completeLogin(nil, upn, sam, ehrUser, pass, flow)
}

type codeEntry struct {
	sid string
	exp time.Time
}

func newIdP(cfg Config, h *hub, ev chan<- event) *idp {
	return &idp{
		cfg:        cfg,
		hub:        h,
		events:     ev,
		csrfSecret: randHex(32),
		limiter:    newLoginLimiter(cfg.Domain),
		sess:       map[string]string{},
		sessAD:     map[string]string{},
		codes:      map[string]codeEntry{},
	}
}

func (p *idp) entraEnabled() bool {
	return p.cfg.TenantID != "" && p.cfg.ClientID != ""
}

func (p *idp) SetFlow(f string) string {
	claim := randHex(16)
	p.mu.Lock()
	p.flow = f
	p.flowCookie = randHex(16)
	p.flowClaim = claim
	p.flowClaimed = false
	p.mu.Unlock()
	p.badgeMu.Lock()
	p.badgeLoggingIn = ""
	p.badgeMu.Unlock()
	return claim
}

func (p *idp) validFlowRequest(r *http.Request, flow string) bool {
	ck, err := r.Cookie("flow_tok")
	if err != nil || ck.Value == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.flow == "" || p.flowCookie == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(flow), []byte(p.flow)) != 1 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(ck.Value), []byte(p.flowCookie)) == 1
}

func (p *idp) validFlowOrRecentLogin(r *http.Request, flow string) bool {
	ck, err := r.Cookie("flow_tok")
	if err != nil || ck.Value == "" || flow == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.flow != "" && p.flowCookie != "" &&
		subtle.ConstantTimeCompare([]byte(flow), []byte(p.flow)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ck.Value), []byte(p.flowCookie)) == 1 {
		return true
	}
	if p.prevFlow != "" && p.prevFlowCookie != "" && time.Since(p.prevFlowTime) <= 15*time.Second &&
		subtle.ConstantTimeCompare([]byte(flow), []byte(p.prevFlow)) == 1 &&
		subtle.ConstantTimeCompare([]byte(ck.Value), []byte(p.prevFlowCookie)) == 1 {
		return true
	}
	return false
}

func (p *idp) csrfToken(sid string) string {
	sum := sha256.Sum256([]byte("cow-fus-csrf:" + sid + ":" + p.csrfSecret))
	return hex.EncodeToString(sum[:16])
}

func (p *idp) validCSRF(r *http.Request, sid string) bool {
	if sid == "" {
		return false
	}
	got := r.Header.Get("X-CSRF-Token")
	want := p.csrfToken(sid)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// WorkStartURL returns the initial URL for the work browser on winsta0\Default.
// When Entra ID is configured, the work browser itself runs the OIDC Authorization
// Code + PKCE flow against login.microsoftonline.com (login_hint + domain_hint), so
// the browser ends up with a real Entra ID web session (ESTSAUTH cookies). Because
// the work browser runs with the nurse's azo.lan Kerberos credentials, Entra ID
// Seamless SSO signs the user in silently if it is enabled for the tenant;
// otherwise Entra asks for the password (and MFA if required) once.
func (p *idp) WorkStartURL(sid, entraUPN string) string {
	code := p.IssueCode(sid)
	return "http://" + p.cfg.Addr + "/cb?code=" + code
}

// RP-initiated logout equivalent: destroy all IdP sessions of sub ("" = all).
func (p *idp) Logout(sub string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for sid, s := range p.sess {
		if sub == "" || s == sub {
			delete(p.sess, sid)
			delete(p.sessAD, sid)
		}
	}
	for code, ce := range p.codes {
		if sub == "" || p.sess[ce.sid] == "" {
			delete(p.codes, code)
		}
	}
}

func (p *idp) DropSession(sid string) {
	p.mu.Lock()
	delete(p.sess, sid)
	delete(p.sessAD, sid)
	p.mu.Unlock()
}

// IssueCode returns a one-time code the work browser exchanges for a cookie.
func (p *idp) IssueCode(sid string) string {
	c := randHex(16)
	now := time.Now()
	p.mu.Lock()
	for k, ce := range p.codes {
		if now.After(ce.exp) {
			delete(p.codes, k)
		}
	}
	p.codes[c] = codeEntry{sid: sid, exp: now.Add(60 * time.Second)}
	p.mu.Unlock()
	return c
}

func (p *idp) subFromCookie(r *http.Request) (string, string) {
	ck, err := r.Cookie("sid")
	if err != nil {
		return "", ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sess[ck.Value], ck.Value
}

func (p *idp) postEvent(e event) {
	select {
	case p.events <- e:
	default:
		logf("event queue full, dropped %s", e.kind)
	}
}

func (p *idp) helperAuth(w http.ResponseWriter, r *http.Request) bool {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Helper-Token")), []byte(p.hub.token)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

// writeSameOriginRedirect returns a 200 OK HTML meta-refresh instead of an HTTP 303.
// Browsers launched via a file:// launch.html start a cross-site navigation; an HTTP
// redirect preserves that cross-site initiator and withholds SameSite=Strict cookies
// on the target request, whereas a 200 OK document on this origin starts a fresh
// same-origin navigation so flow_tok / sid cookies are sent while keeping Strict.
func writeSameOriginRedirect(w http.ResponseWriter, target string) {
	escaped := html.EscapeString(target)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=` + escaped + `"><a href="` + escaped + `">Continue</a>`))
}

func (p *idp) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/static/", webStaticHandler())

	// --- login / lock screen (prompt=login: always asks for credentials or badge)
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		flow := r.URL.Query().Get("flow")
		hint := r.URL.Query().Get("user_hint")
		claim := r.URL.Query().Get("claim")
		w.Header().Set("Cache-Control", "no-store")

		p.mu.Lock()
		curFlow := p.flow
		curCookie := p.flowCookie
		claimed := p.flowClaimed
		claimOK := false
		if !claimed && curFlow != "" && p.flowClaim != "" && claim != "" &&
			subtle.ConstantTimeCompare([]byte(claim), []byte(p.flowClaim)) == 1 {
			p.flowClaimed = true
			p.flowClaim = ""
			claimOK = true
		}
		p.mu.Unlock()

		if curFlow == "" {
			http.Error(w, "no active login flow", http.StatusForbidden)
			return
		}
		if !claimed {
			if !claimOK {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     "flow_tok",
				Value:    curCookie,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			redirectTarget := "/authorize?prompt=login"
			if hint != "" {
				redirectTarget += "&user_hint=" + url.QueryEscape(hint)
			}
			writeSameOriginRedirect(w, redirectTarget)
			return
		}
		if flow == "" {
			flow = curFlow
		}
		if !p.validFlowRequest(r, flow) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		placeholderU := `gebruikersnaam (e.g. nurse1 of nurse1@` + p.cfg.Domain + `)`
		if mockIDPEnabled && !p.entraEnabled() {
			placeholderU = `user (nurse1 / nurse2)`
		}
		renderTemplate(w, "login.html", http.StatusOK, loginPageData{
			Flow:           flow,
			Hint:           hint,
			PlaceholderU:   placeholderU,
			HasReader:      isBadgeReaderPresent(),
			Debug:          p.cfg.Debug,
			DebugFlowQuery: debugFlowQuery(flow),
		})
	})

	// Live debug log polling endpoint (only enabled when debug = true)
	mux.HandleFunc("/debug-logs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !p.cfg.Debug {
			http.NotFound(w, r)
			return
		}
		sub, _ := p.subFromCookie(r)
		if sub == "" && !p.validFlowRequest(r, r.URL.Query().Get("flow")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		entries := getRecentLogs(since)
		if entries == nil {
			entries = []logEntry{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(map[string]any{"entries": entries})
	})

	// Polling endpoint for the lock screen to detect when a card arrives on a PC/SC reader
	mux.HandleFunc("/badge-poll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		reqFlow := r.URL.Query().Get("flow")
		if !p.validFlowOrRecentLogin(r, reqFlow) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		indState, indSeq := p.getBadgeIndicator()
		if logSam, okLog := p.getBadgeLoggingIn(); okLog {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			json.NewEncoder(w).Encode(map[string]any{
				"status":       "logging_in",
				"reader":       isBadgeReaderPresent(),
				"sam":          logSam,
				"indicator":    indState,
				"indicatorSeq": indSeq,
			})
			return
		}
		if !p.validFlowRequest(r, reqFlow) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		rdr := isBadgeReaderPresent()
		sam, upn, disp, ok := p.getPendingBadge()
		if ok {
			json.NewEncoder(w).Encode(map[string]any{
				"status":       "need_password",
				"reader":       rdr,
				"sam":          sam,
				"upn":          upn,
				"displayName":  disp,
				"indicator":    indState,
				"indicatorSeq": indSeq,
			})
			return
		}
		if enrollUID, okEnroll := p.getPendingEnrollBadge(); okEnroll {
			json.NewEncoder(w).Encode(map[string]any{
				"status":       "enroll_badge",
				"reader":       rdr,
				"badge":        enrollUID,
				"indicator":    indState,
				"indicatorSeq": indSeq,
			})
			return
		}
		if errMsg, okErr := p.getBadgeError(); okErr {
			json.NewEncoder(w).Encode(map[string]any{
				"status":       "badge_error",
				"reader":       rdr,
				"message":      errMsg,
				"indicator":    indState,
				"indicatorSeq": indSeq,
			})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"status":       "none",
			"reader":       rdr,
			"indicator":    indState,
			"indicatorSeq": indSeq,
		})
	})

	mux.HandleFunc("/badge-clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !p.validFlowRequest(r, r.URL.Query().Get("flow")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		p.clearPendingKnownBadge()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		renderRetry := func(status int, title, detail, flow string) {
			renderTemplate(w, "retry.html", status, retryPageData{
				Title:          title,
				Detail:         detail,
				Debug:          p.cfg.Debug,
				DebugFlowQuery: debugFlowQuery(flow),
			})
		}
		u, pw, flow := strings.TrimSpace(r.FormValue("u")), r.FormValue("p"), r.FormValue("flow")
		if !p.validFlowRequest(r, flow) {
			renderRetry(http.StatusUnauthorized, "Aanmeldsessie verlopen", "", flow)
			return
		}
		if !p.limiter.allow(u) {
			renderRetry(http.StatusTooManyRequests, "Te veel mislukte aanmeldpogingen", "Wacht 30 seconden en probeer opnieuw.", flow)
			return
		}

		if p.entraEnabled() || !mockIDPEnabled {
			adUser, entraUPN, ehrUser, err := p.resolveLoginIdentities(u, pw)
			if err != nil {
				p.limiter.recordFailure(u)
				logf("AD login failed (input_len=%d): %v", len(u), err)
				renderRetry(http.StatusUnauthorized, "Aanmelden mislukt", "Ongeldige gebruikersnaam of wachtwoord.", flow)
				return
			}
			p.limiter.resetUser(u)

			// Only link a new badge UID when explicitly confirmed by the user and matching the active 60-second window.
			if pendUID, ok := p.confirmPendingEnrollBadge(r.FormValue("enroll_badge"), r.FormValue("enroll_confirm")); ok {
				saveEnrolledBadge(pendUID, adUser, entraUPN, adUser, ehrUser)
			}

			// Password successfully verified: cache shift credentials for 12 hours
			saveShiftCredentialWithTTL(adUser, entraUPN, adUser, ehrUser, pw, p.cfg.ShiftTTL)
			p.clearPendingBadge()
			p.completeLogin(w, entraUPN, adUser, ehrUser, pw, flow)
			return
		}

		sub, baseUser, ok := authenticateMockUser(u, pw)
		if !ok {
			p.limiter.recordFailure(u)
			time.Sleep(700 * time.Millisecond)
			renderRetry(http.StatusUnauthorized, "Aanmelden mislukt", "Ongeldige gebruikersnaam of wachtwoord.", flow)
			return
		}
		p.limiter.resetUser(u)
		p.completeLogin(w, sub, baseUser, baseUser, pw, flow)
	})

	// Local work browser exchanging one-time code for session cookie
	mux.HandleFunc("/cb", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		code := r.URL.Query().Get("code")
		now := time.Now()
		p.mu.Lock()
		for k, v := range p.codes {
			if now.After(v.exp) {
				delete(p.codes, k)
			}
		}
		ce, ok := p.codes[code]
		delete(p.codes, code)
		p.mu.Unlock()
		if !ok || now.After(ce.exp) {
			http.Error(w, "invalid code", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: ce.sid, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		writeSameOriginRedirect(w, "/app")
	})

	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sub, sid := p.subFromCookie(r)
		w.Header().Set("Cache-Control", "no-store")
		if sub == "" {
			renderTemplate(w, "message.html", http.StatusOK, messagePageData{
				Title: "Not signed in",
			})
			return
		}
		p.MarkAppOpened()
		p.mu.Lock()
		adUser := p.sessAD[sid]
		p.mu.Unlock()
		adDisplay := sub
		if adUser != "" {
			if p.cfg.Domain != "" {
				adDisplay = p.cfg.Domain + `\` + adUser
			} else {
				adDisplay = adUser
			}
		}
		csrf := p.csrfToken(sid)
		outlookURL := "https://outlook.office.com/mail/"
		if strings.Contains(sub, "@") {
			outlookURL += "?login_hint=" + url.QueryEscape(sub)
		}
		intranetURL := strings.TrimSpace(p.cfg.IntranetURL)
		if !strings.HasPrefix(intranetURL, "https://") && !strings.HasPrefix(intranetURL, "http://") {
			intranetURL = ""
		}
		renderTemplate(w, "app.html", http.StatusOK, appPageData{
			Sub:         sub,
			ADDisplay:   adDisplay,
			OutlookURL:  outlookURL,
			IntranetURL: intranetURL,
			CSRF:        csrf,
			Debug:       p.cfg.Debug,
		})
	})
	mux.HandleFunc("/app/hb", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if sub, sid := p.subFromCookie(r); sub != "" && p.validCSRF(r, sid) {
			p.MarkAppOpened()
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/app/closed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if sub, sid := p.subFromCookie(r); sub != "" && p.validCSRF(r, sid) {
			p.appMu.Lock()
			p.appOpen = true
			p.lastAppHB = time.Now().Add(-10 * time.Second)
			p.appMu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/explorer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if sub, sid := p.subFromCookie(r); sub != "" && p.validCSRF(r, sid) {
			p.postEvent(event{kind: "explorer", sub: sub})
		}
		http.Redirect(w, r, "/app", http.StatusSeeOther)
	})
	mux.HandleFunc("/lock", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if sub, sid := p.subFromCookie(r); sub != "" && p.validCSRF(r, sid) {
			p.postEvent(event{kind: "lockbtn", sub: sub})
		}
		http.Redirect(w, r, "/app", http.StatusSeeOther)
	})
	mux.HandleFunc("/signout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if sub, sid := p.subFromCookie(r); sub != "" && p.validCSRF(r, sid) {
			p.mu.Lock()
			adUser := p.sessAD[sid]
			p.mu.Unlock()
			if adUser != "" {
				clearShiftCredential(adUser)
			}
			p.postEvent(event{kind: "signout", sub: sub})
		}
		http.Redirect(w, r, "/app", http.StatusSeeOther)
	})

	// --- helper API (token protected + AES-256-GCM encrypted payload)
	mux.HandleFunc("/helper/hb", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !p.helperAuth(w, r) {
			return
		}
		ms, _ := strconv.Atoi(r.URL.Query().Get("idle_ms"))
		sw, _ := strconv.Atoi(r.URL.Query().Get("sw"))
		sh, _ := strconv.Atoi(r.URL.Query().Get("sh"))
		p.hub.mu.Lock()
		p.hub.lastHB = time.Now()
		p.hub.idle = time.Duration(ms) * time.Millisecond
		if sw > 0 && sh > 0 {
			p.hub.screenW = sw
			p.hub.screenH = sh
		}
		p.hub.mu.Unlock()
	})
	mux.HandleFunc("/helper/poll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !p.helperAuth(w, r) {
			return
		}
		select {
		case c := <-p.hub.cmds:
			enc, err := encryptHelperCmd(p.hub.token, c)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(enc)
		case <-time.After(15 * time.Second):
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/helper/ack", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !p.helperAuth(w, r) {
			return
		}
		ackErr := r.URL.Query().Get("err")
		if len(ackErr) > 512 {
			ackErr = ackErr[:512]
		}
		p.hub.mu.Lock()
		ch := p.hub.acks[r.URL.Query().Get("id")]
		p.hub.mu.Unlock()
		if ch != nil {
			select {
			case ch <- ackErr:
			default:
			}
		}
	})
	mux.HandleFunc("/helper/explorer", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !p.helperAuth(w, r) {
			return
		}
		p.postEvent(event{kind: "explorer"})
	})
	mux.HandleFunc("/helper/lock", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !p.helperAuth(w, r) {
			return
		}
		p.postEvent(event{kind: "lockbtn"})
	})
	return securityHeaders(mux)
}

func (p *idp) completeLogin(w http.ResponseWriter, sub, adUser, ehrUser, pw, flow string) {
	sid := randHex(16)
	p.mu.Lock()
	p.sess[sid] = sub
	p.sessAD[sid] = adUser
	if p.flow != "" && p.flowCookie != "" {
		p.prevFlow = p.flow
		p.prevFlowCookie = p.flowCookie
		p.prevFlowTime = time.Now()
	}
	p.flow = "" // flow is single use
	p.flowCookie = ""
	p.flowClaim = ""
	p.flowClaimed = false
	p.mu.Unlock()
	select {
	case p.events <- event{kind: "auth", sub: sub, adUser: adUser, ehrUser: ehrUser, pass: pw, sid: sid, flow: flow}:
	case <-time.After(2 * time.Second):
		logf("event queue full, dropped auth event")
	}
	if w != nil {
		renderTemplate(w, "welcome.html", http.StatusOK, welcomePageData{Sub: sub})
	}
}

// resolveLoginIdentities takes whatever the user typed on the login form
// ("pietlamm", "azo\pietlamm", "pietlamm@azo.lan", or "Pieter-Jan.Lammertyn@azoudenaarde.be"),
// binds to the AD domain controller (azo.lan) to verify the password, and resolves:
//   - adUser   = sAMAccountName (e.g. "pietlamm")
//   - entraUPN = Entra ID UPN / mail (e.g. "Pieter-Jan.Lammertyn@azoudenaarde.be")
//   - ehrUser  = configured AD extensionAttribute value (e.g. "plamme3")
func (p *idp) resolveLoginIdentities(rawUser, password string) (adUser, entraUPN, ehrUser string, err error) {
	sam, upn, ehr, err := lookupADUser(p.cfg.Domain, rawUser, password, p.cfg.EHRADAttribute)
	if err == nil {
		logf("resolved AD user %s\\%s <-> Entra UPN %s (ehr=%q)", p.cfg.Domain, sam, upn, ehr)
		return sam, upn, ehr, nil
	}
	return "", "", "", err
}
