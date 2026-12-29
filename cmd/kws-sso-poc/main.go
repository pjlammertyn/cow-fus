//go:build windows

// kws-sso-poc is a standalone proof-of-concept tool to test automated KWS Java 21
// SSO login and logout via Java Access Bridge (the same engine used by cow-fus).
// It reads EHR settings (app, ehr_window_title, ehr_login_dialog, ehr_user_field,
// ehr_pass_field, ehr_ok_button, ehr_logout_button, ehr_jab_dll) from cow-fus.toml,
// with any CLI flags taking precedence.
//
// Usage:
//
//	kws-sso-poc.exe -user plamme3 -pass "MyPassword"
//	kws-sso-poc.exe -config C:\ProgramData\cow-fus\cow-fus.toml plamme3 "MyPassword"
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cow-fus/internal/jab"
)

const (
	defaultApp = `"C:\Program Files (x86)\JWS\Java Web Start\javaws.exe" https://ehr.example.lan/jws/App.jnlp`
)

type pocConfig struct {
	App string
	EHR jab.Config
}

func defaultPOCConfig() pocConfig {
	return pocConfig{
		App: defaultApp,
		EHR: jab.Config{
			WindowTitle: "KWS",
			LoginDialog: "Login",
			UserField:   "Loginnaam",
			PassField:   "Paswoord",
			OKButton:    "OK",
		},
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
		case "ehr_window_title":
			if val != "" {
				c.EHR.WindowTitle = val
			}
		case "ehr_login_dialog":
			if val != "" {
				c.EHR.LoginDialog = val
			}
		case "ehr_user_field":
			if val != "" {
				c.EHR.UserField = val
			}
		case "ehr_pass_field":
			if val != "" {
				c.EHR.PassField = val
			}
		case "ehr_ok_button":
			if val != "" {
				c.EHR.OKButton = val
			}
		case "ehr_logout_button":
			c.EHR.LogoutButton = strings.TrimSpace(val)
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

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	cfgPath := flag.String("config", "", "Path to cow-fus.toml (default: auto-discover in current dir, exe dir, or ProgramData\\cow-fus)")
	user := flag.String("user", "", "KWS username (or pass as 1st positional arg)")
	pass := flag.String("pass", "", "KWS password (or pass as 2nd positional arg)")
	appFlag := flag.String("app", "", "Override EHR command line from cow-fus.toml")
	jnlpURL := flag.String("url", "", "Optional extra URL/argument to pass to the EHR launcher")
	jabDLL := flag.String("jab-dll", "", "Override ehr_jab_dll from cow-fus.toml")
	winTitle := flag.String("window", "", "Override ehr_window_title from cow-fus.toml")
	loginDlg := flag.String("login-dialog", "", "Override ehr_login_dialog from cow-fus.toml")
	userField := flag.String("user-field", "", "Override ehr_user_field from cow-fus.toml")
	passField := flag.String("pass-field", "", "Override ehr_pass_field from cow-fus.toml")
	okBtn := flag.String("ok-button", "", "Override ehr_ok_button from cow-fus.toml")
	logoutBtn := flag.String("logout-button", "", "Override ehr_logout_button from cow-fus.toml")
	firstWaitDur := flag.Duration("first-wait", 30*time.Second, "Wait time before logout after the first login")
	waitDur := flag.Duration("wait", 20*time.Second, "Wait time between login -> logout (after first cycle) and logout -> login")
	startTimeout := flag.Duration("start-timeout", 90*time.Second, "Max time to wait for KWS Login dialog on startup")
	noLaunch := flag.Bool("no-launch", false, "Skip launching EHR app (attach to already-running KWS)")
	flag.Parse()

	if *user == "" && flag.NArg() >= 1 {
		*user = flag.Arg(0)
	}
	cliPassSupplied := *pass != "" || flag.NArg() >= 2
	if *pass == "" && flag.NArg() >= 2 {
		*pass = flag.Arg(1)
	}
	if *pass == "" {
		*pass = os.Getenv("KWS_POC_PASS")
	}
	if cliPassSupplied {
		log.Printf("WARNING: password supplied via CLI argument (prefer KWS_POC_PASS env var to avoid process list exposure)")
	}
	if *user == "" || *pass == "" {
		fmt.Fprintf(os.Stderr, "Usage: %s [-config cow-fus.toml] -user <kws_user> [-pass <password>] [flags]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "   or: KWS_POC_PASS=<password> %s [-config cow-fus.toml] -user <kws_user>\n\n", os.Args[0])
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
		log.Printf("No cow-fus.toml found; using built-in KWS defaults")
	}

	// CLI flag overrides
	if *appFlag != "" {
		pc.App = *appFlag
	}
	if *jabDLL != "" {
		pc.EHR.DLLPath = *jabDLL
	}
	if *winTitle != "" {
		pc.EHR.WindowTitle = *winTitle
	}
	if *loginDlg != "" {
		pc.EHR.LoginDialog = *loginDlg
	}
	if *userField != "" {
		pc.EHR.UserField = *userField
	}
	if *passField != "" {
		pc.EHR.PassField = *passField
	}
	if *okBtn != "" {
		pc.EHR.OKButton = *okBtn
	}
	if *logoutBtn != "" {
		pc.EHR.LogoutButton = *logoutBtn
	}

	if err := jab.EnsureAccessBridgeEnabled(); err != nil {
		log.Printf("WARNING: could not ensure .accessibility.properties: %v", err)
	} else {
		log.Printf("Java Access Bridge enabled in %%USERPROFILE%%\\.accessibility.properties")
	}

	if !*noLaunch {
		if jab.IsEHRRunning(0, pc.EHR) {
			log.Printf("EHR window (%q) already detected; skipping launch", pc.EHR.WindowTitle)
		} else {
			exe, args := jab.SplitCommandLine(pc.App)
			if *jnlpURL != "" {
				args = append(args, *jnlpURL)
			}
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

	client := jab.NewClient(pc.EHR.DLLPath)

	waitForLoginScreen := func(maxWait time.Duration) error {
		deadline := time.Now().Add(maxWait)
		for {
			if jab.IsLoginDialogVisible(0, pc.EHR) {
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
		if err := client.Login(0, pc.EHR, *user, *pass, 20*time.Second); err != nil {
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
