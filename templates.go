//go:build windows

package main

import (
	"bytes"
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
)

//go:embed web/*.html web/dist
var webFS embed.FS

var pageTemplates = loadPageTemplates()

func loadPageTemplates() map[string]*template.Template {
	pages := []string{
		"login.html",
		"app.html",
		"retry.html",
		"welcome.html",
		"message.html",
	}
	out := make(map[string]*template.Template, len(pages))
	for _, name := range pages {
		out[name] = template.Must(template.ParseFS(webFS,
			"web/layout.html",
			"web/debug_panel.html",
			"web/"+name,
		))
	}
	return out
}

func webStaticHandler() http.Handler {
	sub, err := fs.Sub(webFS, "web/dist")
	if err != nil {
		panic(err)
	}
	fileSrv := http.FileServer(http.FS(sub))
	return http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		// Ensure ES modules always receive the correct MIME type on Windows
		// regardless of HKCR\.js registry overrides.
		if strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		} else if strings.HasSuffix(r.URL.Path, ".css") {
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		}
		fileSrv.ServeHTTP(w, r)
	}))
}

type loginPageData struct {
	Flow           string
	Hint           string
	PlaceholderU   string
	HasReader      bool
	Debug          bool
	DebugFlowQuery string
}

type appPageData struct {
	Sub            string
	ADDisplay      string
	OutlookURL     string
	IntranetURL    string
	CSRF           string
	Debug          bool
	DebugFlowQuery string
}

type retryPageData struct {
	Title          string
	Detail         string
	Debug          bool
	DebugFlowQuery string
}

type welcomePageData struct {
	Sub            string
	Debug          bool
	DebugFlowQuery string
}

type messagePageData struct {
	Title          string
	Detail         string
	Debug          bool
	DebugFlowQuery string
}

func debugFlowQuery(flow string) string {
	if flow == "" {
		return ""
	}
	return "&flow=" + url.QueryEscape(flow)
}

func renderTemplate(w http.ResponseWriter, name string, status int, data any) {
	tmpl, ok := pageTemplates[name]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		logf("template %s error: %v", name, err)
		http.Error(w, "template render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
	}
	_, _ = w.Write(buf.Bytes())
}
