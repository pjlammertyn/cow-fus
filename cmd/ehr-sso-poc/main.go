//go:build windows

// ehr-sso-poc is a standalone proof-of-concept tool to test automated EHR SSO
// login and logout across JAB, WPF (.NET), UIA, browser, Win32, keys, and auto
// backends (the same engine used by cow-fus).
// It reads EHR settings from cow-fus.toml, with any CLI flags taking precedence.
//
// Usage:
//
//	EHR_POC_PASS=<password> ehr-sso-poc.exe -user plamme3
//	ehr-sso-poc.exe -config C:\ProgramData\cow-fus\cow-fus.toml -type wpf -user alice
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"cow-fus/internal/ehr"
)

const (
	defaultApp = `"C:\Program Files (x86)\JWS\Java Web Start\javaws.exe" https://ehr.example.lan/jws/App.jnlp`
)

type pocConfig struct {
	App string
	EHR ehr.Config
}

func defaultPOCConfig() pocConfig {
	return pocConfig{
		App: defaultApp,
		EHR: ehr.Config{},
	}
}

func resolveConfigPath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	candidates := []string{"cow-fus.toml"}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "cow-fus.toml"))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		candidates = append(candidates, filepath.Join(pd, "cow-fus", "cow-fus.toml"))
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func loadTOML(path string, c *pocConfig) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimPrefix(sc.Text(), "\xef\xbb\xbf")
		line := strings.TrimSpace(stripTOMLComment(raw))
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val, err := parseTOMLValue(strings.TrimSpace(line[eq+1:]))
		if err != nil {
			return fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}
		switch key {
		case "app":
			if val != "" {
				c.App = val
			}
		case "ehr_type":
			t, err := ehr.ValidateType(val)
			if err != nil {
				return fmt.Errorf("line %d (ehr_type): %w", lineNo, err)
			}
			c.EHR.Type = t
		case "ehr_window_title":
			c.EHR.WindowTitle = strings.TrimSpace(val)
		case "ehr_window_class":
			c.EHR.WindowClass = strings.TrimSpace(val)
		case "ehr_login_dialog":
			c.EHR.LoginDialog = strings.TrimSpace(val)
		case "ehr_user_field":
			c.EHR.UserField = strings.TrimSpace(val)
		case "ehr_user_id":
			c.EHR.UserID = strings.TrimSpace(val)
		case "ehr_pass_field":
			c.EHR.PassField = strings.TrimSpace(val)
		case "ehr_pass_id":
			c.EHR.PassID = strings.TrimSpace(val)
		case "ehr_ok_button":
			c.EHR.OKButton = strings.TrimSpace(val)
		case "ehr_ok_id":
			c.EHR.OKID = strings.TrimSpace(val)
		case "ehr_logout_button":
			c.EHR.LogoutButton = strings.TrimSpace(val)
		case "ehr_logout_id":
			c.EHR.LogoutID = strings.TrimSpace(val)
		case "ehr_logout_shortcut":
			if s := strings.TrimSpace(val); s != "" {
				if _, err := ehr.ParseShortcut(s); err != nil {
					return fmt.Errorf("line %d (ehr_logout_shortcut): %w", lineNo, err)
				}
				c.EHR.LogoutShortcut = s
			} else {
				c.EHR.LogoutShortcut = ""
			}
		case "ehr_logout_url":
			if err := ehr.ValidateLogoutURL(val); err != nil {
				return fmt.Errorf("line %d (ehr_logout_url): %w", lineNo, err)
			}
			c.EHR.LogoutURL = strings.TrimSpace(val)
		case "ehr_jab_dll":
			c.EHR.DLLPath = strings.TrimSpace(val)
		}
	}
	return sc.Err()
}

func stripTOMLComment(s string) string {
	var inSingle, inDouble, escaped bool
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble {
			return s[:i]
		}
	}
	return s
}

func parseTOMLValue(raw string) (string, error) {
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1], nil
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return strconv.Unquote(raw)
	}
	return raw, nil
}

func readPasswordPrompt() (string, error) {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err == nil {
		fmt.Fprint(os.Stderr, "Password: ")
		noEcho := mode &^ windows.ENABLE_ECHO_INPUT
		if setErr := windows.SetConsoleMode(h, noEcho); setErr == nil {
			defer func() {
				_ = windows.SetConsoleMode(h, mode)
				fmt.Fprintln(os.Stderr)
			}()
		}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	cfgPath := flag.String("config", "", "Path to cow-fus.toml (default: auto-discover in current dir, exe dir, or ProgramData\\cow-fus)")
	user := flag.String("user", "", "KWS username (or pass as 1st positional arg)")
	appFlag := flag.String("app", "", "Override EHR command line from cow-fus.toml")
	jnlpURL := flag.String("url", "", "Optional extra URL/argument to pass to the EHR launcher")
	ehrType := flag.String("type", "", "Override ehr_type (jab, wpf, uia, browser, win32, keys, auto)")
	jabDLL := flag.String("jab-dll", "", "Override ehr_jab_dll from cow-fus.toml")
	winTitle := flag.String("window", "", "Override ehr_window_title from cow-fus.toml")
	winClass := flag.String("window-class", "", "Override ehr_window_class from cow-fus.toml")
	loginDlg := flag.String("login-dialog", "", "Override ehr_login_dialog from cow-fus.toml")
	userField := flag.String("user-field", "", "Override ehr_user_field from cow-fus.toml")
	userID := flag.String("user-id", "", "Override ehr_user_id from cow-fus.toml")
	passField := flag.String("pass-field", "", "Override ehr_pass_field from cow-fus.toml")
	passID := flag.String("pass-id", "", "Override ehr_pass_id from cow-fus.toml")
	okBtn := flag.String("ok-button", "", "Override ehr_ok_button from cow-fus.toml")
	okID := flag.String("ok-id", "", "Override ehr_ok_id from cow-fus.toml")
	logoutBtn := flag.String("logout-button", "", "Override ehr_logout_button from cow-fus.toml")
	logoutID := flag.String("logout-id", "", "Override ehr_logout_id from cow-fus.toml")
	logoutShortcut := flag.String("logout-shortcut", "", "Override ehr_logout_shortcut from cow-fus.toml")
	logoutURL := flag.String("logout-url", "", "Override ehr_logout_url from cow-fus.toml")
	firstWaitDur := flag.Duration("first-wait", 30*time.Second, "Wait time before logout after the first login")
	waitDur := flag.Duration("wait", 20*time.Second, "Wait time between login -> logout (after first cycle) and logout -> login")
	startTimeout := flag.Duration("start-timeout", 90*time.Second, "Max time to wait for EHR Login window on startup")
	noLaunch := flag.Bool("no-launch", false, "Skip launching EHR app (attach to already-running EHR)")
	flag.Parse()

	if *user == "" && flag.NArg() >= 1 {
		*user = flag.Arg(0)
		if flag.NArg() > 1 {
			fmt.Fprintln(os.Stderr, "Error: unexpected positional arguments; do not pass passwords on the command line (use EHR_POC_PASS or interactive prompt).")
			os.Exit(2)
		}
	} else if flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "Error: unexpected positional arguments; do not pass passwords on the command line (use EHR_POC_PASS or interactive prompt).")
		os.Exit(2)
	}
	password := os.Getenv("EHR_POC_PASS")
	_ = os.Unsetenv("EHR_POC_PASS")
	if password == "" {
		password = os.Getenv("KWS_POC_PASS")
	}
	_ = os.Unsetenv("KWS_POC_PASS")
	if *user != "" && password == "" {
		var err error
		password, err = readPasswordPrompt()
		if err != nil {
			log.Fatalf("Failed to read password: %v", err)
		}
	}
	if *user == "" || password == "" {
		fmt.Fprintf(os.Stderr, "Usage: %s [-config cow-fus.toml] -user <ehr_user> [flags]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "   Password is read from EHR_POC_PASS (or interactive prompt / stdin).\n\n")
		flag.PrintDefaults()
		os.Exit(2)
	}

	pc := defaultPOCConfig()
	if resolved := resolveConfigPath(*cfgPath); resolved != "" {
		if err := loadTOML(resolved, &pc); err != nil {
			log.Fatalf("Failed to read config %s: %v", resolved, err)
		}
		log.Printf("Loaded config from %s", resolved)
	} else if *cfgPath != "" {
		log.Fatalf("Config file not found: %s", *cfgPath)
	} else {
		log.Printf("No cow-fus.toml found; using built-in defaults")
	}

	// CLI flag overrides
	if *appFlag != "" {
		pc.App = *appFlag
	}
	if *ehrType != "" {
		t, err := ehr.ValidateType(*ehrType)
		if err != nil {
			log.Fatalf("Invalid -type: %v", err)
		}
		pc.EHR.Type = t
	}
	if *jabDLL != "" {
		pc.EHR.DLLPath = *jabDLL
	}
	if *winTitle != "" {
		pc.EHR.WindowTitle = *winTitle
	}
	if *winClass != "" {
		pc.EHR.WindowClass = *winClass
	}
	if *loginDlg != "" {
		pc.EHR.LoginDialog = *loginDlg
	}
	if *userField != "" {
		pc.EHR.UserField = *userField
	}
	if *userID != "" {
		pc.EHR.UserID = *userID
	}
	if *passField != "" {
		pc.EHR.PassField = *passField
	}
	if *passID != "" {
		pc.EHR.PassID = *passID
	}
	if *okBtn != "" {
		pc.EHR.OKButton = *okBtn
	}
	if *okID != "" {
		pc.EHR.OKID = *okID
	}
	if *logoutBtn != "" {
		pc.EHR.LogoutButton = *logoutBtn
	}
	if *logoutID != "" {
		pc.EHR.LogoutID = *logoutID
	}
	if *logoutShortcut != "" {
		if _, err := ehr.ParseShortcut(*logoutShortcut); err != nil {
			log.Fatalf("Invalid -logout-shortcut: %v", err)
		}
		pc.EHR.LogoutShortcut = *logoutShortcut
	}
	if *logoutURL != "" {
		if err := ehr.ValidateLogoutURL(*logoutURL); err != nil {
			log.Fatalf("Invalid -logout-url: %v", err)
		}
		pc.EHR.LogoutURL = *logoutURL
	}
	pc.EHR = pc.EHR.WithDefaults()

	if err := ehr.EnsureBackendReady(pc.EHR); err != nil {
		log.Printf("WARNING: backend setup (%s): %v", pc.EHR.Type, err)
	} else {
		log.Printf("EHR SSO backend ready: type=%s", pc.EHR.Type)
	}

	if !*noLaunch {
		if ehr.IsEHRRunning(0, pc.EHR) {
			log.Printf("EHR window (%q) already detected; skipping launch", pc.EHR.WindowTitle)
		} else {
			exe, args := ehr.SplitCommandLine(pc.App)
			if *jnlpURL != "" {
				args = append(args, *jnlpURL)
			}
			exe, args = ehr.PrepareAppCommand(pc.EHR, exe, args)
			log.Printf("Starting EHR: %q %v (dir=%q)", exe, args, filepath.Dir(exe))
			cmd := exec.Command(exe, args...)
			if dir := filepath.Dir(exe); dir != "" && dir != "." {
				cmd.Dir = dir
			}
			if err := cmd.Start(); err != nil {
				log.Fatalf("Failed to start %q: %v", exe, err)
			}
			log.Printf("Launched %s (PID %d)", filepath.Base(exe), cmd.Process.Pid)
		}
	}

	client := ehr.NewClient()

	waitForLoginScreen := func(maxWait time.Duration) error {
		if pc.EHR.LoginDialog == "" {
			return nil
		}
		deadline := time.Now().Add(maxWait)
		for {
			if ehr.IsLoginDialogVisible(0, pc.EHR) {
				log.Printf("Login dialog %q is ready", pc.EHR.LoginDialog)
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for %q dialog after %s", pc.EHR.LoginDialog, maxWait)
			}
			log.Printf("Waiting for %q dialog... (checking again in 1s)", pc.EHR.LoginDialog)
			time.Sleep(1 * time.Second)
		}
	}

	for cycle := 1; ; cycle++ {
		waitBudget := 20 * time.Second
		if cycle == 1 {
			waitBudget = *startTimeout
		}
		if err := waitForLoginScreen(waitBudget); err != nil {
			log.Printf("Cycle %d: %v (retrying...)", cycle, err)
			continue
		}

		log.Printf("=== Cycle %d: Logging into EHR as %q ===", cycle, *user)
		if err := client.Login(0, pc.EHR, *user, password, 20*time.Second); err != nil {
			log.Printf("Cycle %d: login failed: %v (retrying in 5s...)", cycle, err)
			time.Sleep(5 * time.Second)
			continue
		}
		logoutWait := *waitDur
		if cycle == 1 {
			logoutWait = *firstWaitDur
		}
		log.Printf("Cycle %d: Logged in! Waiting %s before logout...", cycle, logoutWait)
		time.Sleep(logoutWait)

		log.Printf("=== Cycle %d: Logging out of EHR ===", cycle)
		if err := client.Logout(0, pc.EHR, 15*time.Second); err != nil {
			log.Printf("Cycle %d: logout failed: %v (retrying in 5s...)", cycle, err)
			time.Sleep(5 * time.Second)
			continue
		}
		log.Printf("Cycle %d: Logged out! Waiting %s before next login...", cycle, *waitDur)
		time.Sleep(*waitDur)
	}
}
