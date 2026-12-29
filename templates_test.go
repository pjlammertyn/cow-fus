//go:build windows

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestLoadPageTemplates(t *testing.T) {
	tests := []struct {
		name  string
		data  any
		want  string
		debug bool
	}{
		{
			name:  "login without debug",
			data:  loginPageData{Flow: "f1", Hint: "nurse1", PlaceholderU: "user", HasReader: true, Debug: false},
			want:  "<cow-fus-login",
			debug: false,
		},
		{
			name:  "login with debug",
			data:  loginPageData{Flow: "f1", Debug: true, DebugFlowQuery: "&flow=f1"},
			want:  "<cow-fus-login",
			debug: true,
		},
		{
			name:  "app without debug",
			data:  appPageData{Sub: "nurse1@azo.lan", ADDisplay: `azo.lan\nurse1`, OutlookURL: "https://outlook.office.com/mail/", CSRF: "tok"},
			want:  "<cow-fus-app",
			debug: false,
		},
		{
			name:  "retry with debug",
			data:  retryPageData{Title: "Failed", Detail: "Try again", Debug: true, DebugFlowQuery: "&flow=f2"},
			want:  "<cow-fus-retry",
			debug: true,
		},
		{
			name:  "welcome",
			data:  welcomePageData{Sub: "nurse1@azo.lan"},
			want:  "Welkom, nurse1@azo.lan",
			debug: false,
		},
		{
			name:  "message",
			data:  messagePageData{Title: "Not signed in", Detail: "Please log in"},
			want:  "Not signed in",
			debug: false,
		},
	}

	tmplMap := map[string]string{
		"login without debug": "login.html",
		"login with debug":    "login.html",
		"app without debug":   "app.html",
		"retry with debug":    "retry.html",
		"welcome":             "welcome.html",
		"message":             "message.html",
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			renderTemplate(rec, tmplMap[tc.name], http.StatusOK, tc.data)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "/static/style.css") {
				t.Fatalf("missing /static/style.css in %s", tmplMap[tc.name])
			}
			if !strings.Contains(body, tc.want) {
				t.Fatalf("body missing %q: %s", tc.want, body)
			}
			hasDebug := strings.Contains(body, "<cow-fus-debug-log")
			if hasDebug != tc.debug {
				t.Fatalf("debug panel presence = %v, want %v", hasDebug, tc.debug)
			}
		})
	}
}

func TestWebStaticHandler(t *testing.T) {
	h := webStaticHandler()
	assets := []struct {
		path string
		ct   string
	}{
		{"/static/login.js", "application/javascript; charset=utf-8"},
		{"/static/app.js", "application/javascript; charset=utf-8"},
		{"/static/retry.js", "application/javascript; charset=utf-8"},
		{"/static/debug.js", "application/javascript; charset=utf-8"},
		{"/static/style.css", "text/css; charset=utf-8"},
	}

	var loginBody string
	for _, a := range assets {
		t.Run(a.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, a.path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: status %d, want 200", a.path, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != a.ct {
				t.Fatalf("Content-Type = %q, want %q", got, a.ct)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
				t.Fatalf("Cache-Control = %q, want no-cache", got)
			}
			b, _ := io.ReadAll(rec.Result().Body)
			if len(b) == 0 {
				t.Fatalf("empty body for %s", a.path)
			}
			if a.path == "/static/login.js" {
				loginBody = string(b)
			}
		})
	}

	// Missing asset and raw templates must return 404.
	for _, bad := range []string{"/static/does-not-exist.js", "/static/login.html", "/static/package.json"} {
		t.Run("404 "+bad, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, bad, nil))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s: status %d, want 404", bad, rec.Code)
			}
		})
	}

	// Verify chunks imported by login.js resolve with JS MIME type.
	re := regexp.MustCompile(`\./chunks/[A-Za-z0-9_-]+\.js`)
	chunks := re.FindAllString(loginBody, -1)
	if len(chunks) == 0 {
		t.Fatal("expected login.js to import at least one chunk from ./chunks/")
	}
	for _, ch := range chunks {
		path := "/static/" + strings.TrimPrefix(ch, "./")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d, want 200", path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/javascript; charset=utf-8" {
			t.Fatalf("%s Content-Type = %q, want application/javascript; charset=utf-8", path, got)
		}
	}
}

func TestDebugFlowQuery(t *testing.T) {
	tests := []struct {
		name string
		flow string
		want string
	}{
		{"empty", "", ""},
		{"plain", "abc123", "&flow=abc123"},
		{"escaped", "a b&c=d", "&flow=a+b%26c%3Dd"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := debugFlowQuery(tc.flow); got != tc.want {
				t.Fatalf("debugFlowQuery(%q) = %q, want %q", tc.flow, got, tc.want)
			}
		})
	}
}

func TestRenderTemplate(t *testing.T) {
	t.Run("unknown template returns 500", func(t *testing.T) {
		rec := httptest.NewRecorder()
		renderTemplate(rec, "missing.html", http.StatusOK, nil)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	t.Run("preserves custom status and html content type", func(t *testing.T) {
		for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
			rec := httptest.NewRecorder()
			renderTemplate(rec, "retry.html", status, retryPageData{Title: "Err"})
			if rec.Code != status {
				t.Fatalf("status = %d, want %d", rec.Code, status)
			}
			if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", got)
			}
		}
	})
}
