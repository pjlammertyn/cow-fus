//go:build windows

package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"cow-fus/internal/ehr"
)

const svcName = "cow-fus"

func usage() {
	fmt.Fprint(os.Stderr, `cow-fus - Fast User Switching kiosk launcher

  cow-fus.exe run        [-config cow-fus.toml]   debug mode: everything in the current session
  cow-fus.exe install    [-config cow-fus.toml]   install the service (admin)
  cow-fus.exe uninstall                           remove the service
  cow-fus.exe service    [-config cow-fus.toml]   (started by the SCM, not by hand)
  cow-fus.exe helper     [flags]                  (started by the launcher, not by hand)
  cow-fus.exe ehr-worker                          (started by the launcher, not by hand)
`)
	os.Exit(2)
}

func defaultConfig(defProfiles string) Config {
	return Config{
		Addr:          "127.0.0.1:8765",
		App:           "",
		Browser:       `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		Domain:        "azo.lan",
		Share:         `::{20D04FE0-3AEA-1069-A2D8-08002B30309D}`,
		ShareShared:   `\\filesrvr1\Gedeeld`,
		SharePersonal: `\\filesrvr1\personal\{username}`,
		TenantID:       os.Getenv("COW_TENANT_ID"),
		ClientID:       os.Getenv("COW_CLIENT_ID"),
		SSOEHR:         false,
		EHRADAttribute: "extensionAttribute1",
		EHR: ehr.Config{},
		Desfire: DesfireConfig{
			AID:    "EE0003",
			KeyNo:  1,
			FileNo: 1,
			Offset: 0,
			Length: 3,
			Format: "binary_be",
			Digits: 6,
		},
		Windowed:        false,
		T1:              30 * time.Second,
		T2:              2 * time.Minute,
		CloseGrace:      5 * time.Second,
		ProfileRoot:     defProfiles,
		LockProfileRoot: filepath.Join(filepath.Dir(defProfiles), "lock-profiles"),
		ShiftTTL:        12 * time.Hour,
	}
}

func resolveConfigPath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	candidates := []string{"cow-fus.toml"}
	for _, name := range candidates {
		if _, err := os.Stat(name); err == nil {
			return name
		}
	}
	if exe, err := os.Executable(); err == nil {
		for _, name := range candidates {
			p := filepath.Join(filepath.Dir(exe), name)
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	for _, name := range candidates {
		p := filepath.Join(programData(), name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "cow-fus.toml"
}

func parseConfig(name string, args []string, defProfiles string) (Config, string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	var cfgPath string
	var badgeIDMode string
	var debugFlag bool
	fs.StringVar(&cfgPath, "config", "", "path to TOML configuration file (default: cow-fus.toml)")
	fs.StringVar(&badgeIDMode, "badge-id-mode", "", `badge identification mode: "uid" or "desfire" (overrides config)`)
	fs.BoolVar(&debugFlag, "debug", false, "enable live debug log panel on login and menu screens")
	fs.Parse(args)
	if cfgPath == "" && fs.NArg() > 0 {
		cfgPath = fs.Arg(0)
	}
	resolved := resolveConfigPath(cfgPath)
	c := defaultConfig(defProfiles)
	if err := loadTOML(resolved, &c); err != nil {
		if cfgPath != "" || !os.IsNotExist(err) {
			log.Fatalf("config %s: %v", resolved, err)
		}
	}
	if strings.HasPrefix(c.Desfire.Key, "dpapi:") {
		plain, err := dpapiUnprotectString(strings.TrimPrefix(c.Desfire.Key, "dpapi:"))
		if err != nil {
			log.Fatalf("config %s: decrypt desfire_key: %v", resolved, err)
		}
		c.Desfire.Key = plain
	}
	if strings.HasPrefix(c.LockPassword, "dpapi:") {
		plain, err := dpapiUnprotectString(strings.TrimPrefix(c.LockPassword, "dpapi:"))
		if err != nil {
			log.Fatalf("config %s: decrypt lock_password: %v", resolved, err)
		}
		c.LockPassword = plain
	}
	if c.LockUser != "" && c.LockPassword == "" {
		log.Fatalf("config %s: lock_user is set but lock_password is empty", resolved)
	}
	if debugFlag {
		c.Debug = true
	}
	if badgeIDMode != "" {
		mode := strings.ToLower(strings.TrimSpace(badgeIDMode))
		if mode != "uid" && mode != "desfire" {
			log.Fatalf("-badge-id-mode must be \"uid\" or \"desfire\", got %q", badgeIDMode)
		}
		c.BadgeIDMode = mode
	}
	if err := resolveBadgeMode(name, &c); err != nil {
		log.Fatalf("config %s: %v", resolved, err)
	}
	if c.BadgeIDMode == "desfire" {
		cleanKey := strings.TrimSpace(strings.ReplaceAll(c.Desfire.Key, "-", ""))
		keyBytes, err := hex.DecodeString(cleanKey)
		if err != nil || len(keyBytes) != 16 {
			log.Fatalf("config %s: badge_id_mode is \"desfire\" but desfire_key is missing or not a valid 16-byte (32 hex char) AES key", resolved)
		}
		clear(keyBytes)
		cleanAID := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(c.Desfire.AID), "0X"))
		aidBytes, err := hex.DecodeString(cleanAID)
		if err != nil || len(aidBytes) != 3 {
			log.Fatalf("config %s: desfire_aid must be 6 hex chars (3 bytes), got %q", resolved, c.Desfire.AID)
		}
		c.Desfire.AID = cleanAID
		if c.Desfire.Length == 0 || c.Desfire.Length > 64 {
			log.Fatalf("config %s: desfire_length must be between 1 and 64, got %d", resolved, c.Desfire.Length)
		}
		if (c.Desfire.Format == "binary_be" || c.Desfire.Format == "binary_le") && c.Desfire.Length > 8 {
			log.Fatalf("config %s: desfire_length for %s must be <= 8, got %d", resolved, c.Desfire.Format, c.Desfire.Length)
		}
		if c.Desfire.Diversify {
			sysID, serr := parseDesfireSystemID(c.Desfire.SystemID)
			if serr != nil {
				log.Fatalf("config %s: invalid desfire_system_id: %v", resolved, serr)
			}
			if 7+3+len(sysID) > 31 {
				log.Fatalf("config %s: AN10922 diversification input exceeds 31 bytes (len=%d)", resolved, 10+len(sysID))
			}
		}
	}
	if c.ProfileRoot == "" {
		c.ProfileRoot = defProfiles
	}
	if c.LockProfileRoot == "" && c.ProfileRoot != "" {
		c.LockProfileRoot = filepath.Join(filepath.Dir(c.ProfileRoot), "lock-profiles")
	}
	if _, err := os.Stat(c.Browser); err != nil {
		alt := `C:\Program Files\Microsoft\Edge\Application\msedge.exe`
		if _, err2 := os.Stat(alt); err2 == nil {
			c.Browser = alt
		}
	}
	if host, _, err := net.SplitHostPort(c.Addr); err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		log.Fatalf("addr must be a loopback ip:port, got %q", c.Addr)
	}
	if strings.Contains(strings.ToLower(c.App), "http://") {
		log.Printf("SECURITY WARNING: app command %q uses plaintext HTTP; switch to HTTPS to prevent code tampering", c.App)
	}
	if name == "service" && !mockIDPEnabled && strings.TrimSpace(c.Domain) == "" {
		log.Fatalf("domain must be configured when running as a production service")
	}
	if name == "service" && c.Debug {
		log.Printf("SECURITY WARNING: debug=true exposes the live debug log panel on the lock screen; disable in production")
	}
	if name == "service" && strings.TrimSpace(c.LockUser) == "" {
		log.Printf("SECURITY WARNING: lock_user not configured; CowLock browser shares the kiosk account (use deploy-remote.ps1 -IsolateLockUser)")
	}
	return c, resolved
}

func resolveBadgeMode(cmdName string, c *Config) error {
	if c.BadgeIDMode != "" {
		return nil
	}
	if strings.TrimSpace(c.Desfire.Key) != "" {
		c.BadgeIDMode = "desfire"
		return nil
	}
	if cmdName == "service" {
		return fmt.Errorf(`badge_id_mode must be explicitly set to "desfire" (with desfire_key) or "uid" in service mode`)
	}
	log.Printf("SECURITY WARNING: badge_id_mode not set and desfire_key empty; defaulting to unauthenticated 'uid' mode for local %s", cmdName)
	c.BadgeIDMode = "uid"
	return nil
}

func loadTOML(path string, c *Config) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimPrefix(sc.Text(), "\xef\xbb\xbf") // strip UTF-8 BOM if written by Windows PowerShell
		line := strings.TrimSpace(stripTOMLComment(raw))
		if line == "" || strings.HasPrefix(line, "[") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		rawVal := strings.TrimSpace(line[eq+1:])
		val, err := parseTOMLValue(rawVal)
		if err != nil {
			return fmt.Errorf("line %d (%s): %w", lineNo, key, err)
		}

		switch key {
		case "addr":
			c.Addr = val
		case "app":
			c.App = val
		case "browser":
			c.Browser = val
		case "domain":
			c.Domain = val
		case "share":
			c.Share = val
		case "share_shared":
			c.ShareShared = val
		case "share_personal":
			c.SharePersonal = val
		case "intranet_url":
			c.IntranetURL = strings.TrimSpace(val)
		case "auth_allowlist":
			c.AuthAllowlist = strings.TrimSpace(val)
		case "tenant_id":
			if val != "" {
				c.TenantID = val
			}
		case "client_id":
			if val != "" {
				c.ClientID = val
			}
		case "badge_id_mode":
			mode := strings.ToLower(strings.TrimSpace(val))
			if mode != "uid" && mode != "desfire" {
				return fmt.Errorf("line %d (badge_id_mode): must be \"uid\" or \"desfire\", got %q", lineNo, val)
			}
			c.BadgeIDMode = mode
		case "desfire_key":
			if val != "" {
				c.Desfire.Key = val
			}
		case "desfire_aid":
			if val != "" {
				c.Desfire.AID = strings.TrimSpace(val)
			}
		case "desfire_key_no":
			n, err := strconv.ParseUint(val, 10, 8)
			if err != nil {
				return fmt.Errorf("line %d (desfire_key_no): %w", lineNo, err)
			}
			c.Desfire.KeyNo = uint8(n)
		case "desfire_file":
			n, err := strconv.ParseUint(val, 10, 8)
			if err != nil {
				return fmt.Errorf("line %d (desfire_file): %w", lineNo, err)
			}
			c.Desfire.FileNo = uint8(n)
		case "desfire_offset":
			n, err := strconv.ParseUint(val, 10, 32)
			if err != nil {
				return fmt.Errorf("line %d (desfire_offset): %w", lineNo, err)
			}
			c.Desfire.Offset = uint32(n)
		case "desfire_length":
			n, err := strconv.ParseUint(val, 10, 32)
			if err != nil {
				return fmt.Errorf("line %d (desfire_length): %w", lineNo, err)
			}
			c.Desfire.Length = uint32(n)
		case "desfire_format":
			f := strings.ToLower(strings.TrimSpace(val))
			switch f {
			case "binary_be", "binary_le", "packed_bcd", "ascii":
				c.Desfire.Format = f
			default:
				return fmt.Errorf("line %d (desfire_format): must be \"binary_be\", \"binary_le\", \"packed_bcd\", or \"ascii\", got %q", lineNo, val)
			}
		case "desfire_digits":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return fmt.Errorf("line %d (desfire_digits): must be a non-negative integer, got %q", lineNo, val)
			}
			c.Desfire.Digits = n
		case "desfire_diversify":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("line %d (desfire_diversify): %w", lineNo, err)
			}
			c.Desfire.Diversify = b
		case "desfire_system_id":
			c.Desfire.SystemID = strings.TrimSpace(val)
		case "shift_ttl":
			d, err := time.ParseDuration(val)
			if err != nil || d < 0 {
				return fmt.Errorf("line %d (shift_ttl): must be a non-negative duration (0s disables cache), got %q", lineNo, val)
			}
			c.ShiftTTL = d
		case "lock_user":
			c.LockUser = strings.TrimSpace(val)
		case "lock_password":
			c.LockPassword = val
		case "lock_profiles":
			if val != "" {
				c.LockProfileRoot = val
			}
		case "windowed":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("line %d (windowed): %w", lineNo, err)
			}
			c.Windowed = b
		case "debug":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("line %d (debug): %w", lineNo, err)
			}
			c.Debug = b
		case "t1":
			d, err := time.ParseDuration(val)
			if err != nil {
				return fmt.Errorf("line %d (t1): %w", lineNo, err)
			}
			c.T1 = d
		case "t2":
			d, err := time.ParseDuration(val)
			if err != nil {
				return fmt.Errorf("line %d (t2): %w", lineNo, err)
			}
			c.T2 = d
		case "auth_timeout":
			// Deprecated/ignored: login screen no longer auto-refreshes.
		case "close_grace":
			d, err := time.ParseDuration(val)
			if err != nil {
				return fmt.Errorf("line %d (close_grace): %w", lineNo, err)
			}
			c.CloseGrace = d
		case "profiles":
			if val != "" {
				c.ProfileRoot = val
			}
		case "sso_ehr":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("line %d (sso_ehr): %w", lineNo, err)
			}
			c.SSOEHR = b
		case "ehr_ad_attribute":
			c.EHRADAttribute = strings.TrimSpace(val)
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
		default:
			return fmt.Errorf("line %d: unknown setting %q", lineNo, key)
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

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return filepath.Join(p, "cow-fus")
	}
	return `C:\ProgramData\cow-fus`
}

type rotatingFileWriter struct {
	mu      sync.Mutex
	path    string
	maxSize int64
}

func (w *rotatingFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if fi, err := os.Stat(w.path); err == nil && fi.Size()+int64(len(p)) > w.maxSize {
		_ = os.Rename(w.path, w.path+".old")
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Write(p)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, rest := os.Args[1], os.Args[2:]
	switch cmd {
	case "run":
		cfg, _ := parseConfig("run", rest, filepath.Join(os.TempDir(), "cow-fus-profiles"))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		newApp(cfg, true).Run(ctx)
	case "service":
		cfg, _ := parseConfig("service", rest, filepath.Join(programData(), "profiles"))
		os.MkdirAll(programData(), 0o750)
		log.SetOutput(&rotatingFileWriter{
			path:    filepath.Join(programData(), "launcher.log"),
			maxSize: 5 * 1024 * 1024,
		})
		if err := svc.Run(svcName, &winSvc{cfg: cfg}); err != nil {
			log.Fatalf("service: %v", err)
		}
	case "helper":
		runHelper(rest)
	case "ehr-worker":
		runEHRWorker(rest)
	case "install":
		install(rest)
	case "uninstall":
		uninstall()
	default:
		usage()
	}
}

// ---------------------------------------------------------------------- app

type App struct {
	cfg Config
	m   *Machine
	srv *http.Server
}

func newApp(cfg Config, debug bool) *App {
	ev := make(chan event, 32)
	h := newHub()
	p := newIdP(cfg, h, ev)
	m := &Machine{cfg: cfg, sp: &Spawner{debug: debug}, hub: h, idp: p, ev: ev}
	srv := &http.Server{
		Handler:           p.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    65536,
	}
	return &App{cfg: cfg, m: m, srv: srv}
}

func (a *App) Run(ctx context.Context) {
	ln, err := net.Listen("tcp", a.cfg.Addr)
	if err != nil {
		log.Fatalf("listen %s: %v", a.cfg.Addr, err)
	}
	go a.srv.Serve(ln)

	// Prune expired badge enrollments (>12h) on startup and every 10 minutes
	pruneEnrolledBadges()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pruneEnrolledBadges()
			}
		}
	}()

	logf("cow-fus starting: addr=%s domain=%s badge_id_mode=%s desfire(aid=%s key_no=%d file=%d offset=%d len=%d format=%s digits=%d) debug=%v",
		a.cfg.Addr, a.cfg.Domain, a.cfg.BadgeIDMode, a.cfg.Desfire.AID, a.cfg.Desfire.KeyNo,
		a.cfg.Desfire.FileNo, a.cfg.Desfire.Offset, a.cfg.Desfire.Length, a.cfg.Desfire.Format, a.cfg.Desfire.Digits, a.cfg.Debug)

	// Start PC/SC smartcard reader watcher in the background (DT584TM integrated RFID/Mifare & DESFire EV1)
	startSmartCardReader(a.cfg.BadgeIDMode, a.cfg.Desfire, a.cfg.Debug, func(uid []byte, badgeNum string) {
		a.m.idp.setBadgeIndicator("ok")
		var candidates []string
		var badgeKey string
		if a.cfg.BadgeIDMode == "desfire" {
			candidates = []string{badgeNum}
			badgeKey = badgeNum
		} else {
			candidates = uidCandidateValues(uid)
			badgeKey = fmt.Sprintf("%X", uid)
		}
		sam, upn, disp, ehrUser, err := searchADByCandidates(a.cfg.Domain, candidates, a.cfg.EHRADAttribute)
		if err != nil {
			logf("smartcard badge (mode=%s, id=%s) not recognized (%v)", a.cfg.BadgeIDMode, maskBadgeID(badgeKey), err)
			a.m.ev <- event{kind: "badge_unknown", sub: badgeKey}
			return
		}
		logf("smartcard badge (mode=%s, id=%s) matched AD user %s (%s, %s, ehr=%q)", a.cfg.BadgeIDMode, maskBadgeID(badgeKey), sam, upn, disp, ehrUser)

		// Check if we have active cached shift credentials for this nurse,
		// and re-verify against AD so password resets or lockouts revoke cached unlock.
		if cred, ok := getShiftCredential(sam); ok && cred.password != "" {
			if a.cfg.Domain != "" && (a.m.idp.entraEnabled() || !mockIDPEnabled) {
				if verifiedSAM, verifiedUPN, verifiedEHR, verr := lookupADUser(a.cfg.Domain, sam, cred.password, a.cfg.EHRADAttribute); verr != nil {
					logf("cached shift credential for %s rejected by AD (%v) - clearing cache and prompting for password", sam, verr)
					clearShiftCredential(sam)
				} else {
					sam = verifiedSAM
					if verifiedUPN != "" {
						upn = verifiedUPN
					}
					if verifiedEHR != "" {
						ehrUser = verifiedEHR
					} else if ehrUser == "" {
						ehrUser = cred.ehrUser
					}
					logf("active shift password re-verified with AD for %s - unlocking", sam)
					a.m.idp.triggerBadgeLoginWithPassword(sam, upn, ehrUser, cred.password)
					return
				}
			} else {
				if ehrUser == "" {
					ehrUser = cred.ehrUser
				}
				logf("active shift password found for %s - unlocking instantly with credentials", sam)
				a.m.idp.triggerBadgeLoginWithPassword(sam, upn, ehrUser, cred.password)
				return
			}
		}
		logf("no active shift password for %s - notifying login screen to prompt for password", sam)
		a.m.idp.setPendingBadgeWithUID(badgeKey, sam, upn, disp)
		a.m.ev <- event{kind: "badge_prompt", sub: upn, adUser: sam}
	}, func(err error, transient bool) {
		a.m.idp.setBadgeIndicator("fail")
		if !transient && a.cfg.BadgeIDMode == "desfire" {
			a.m.idp.setBadgeError("Deze badge wordt niet herkend. Gebruik een geldige ziekenhuisbadge of meld handmatig aan.")
		}
	})

	a.m.Run(ctx)
	sc, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	a.srv.Shutdown(sc)
}

// ------------------------------------------------------------------ service

type winSvc struct{ cfg Config }

func (w *winSvc) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app := newApp(w.cfg, false)
	done := make(chan struct{})
	go func() { app.Run(ctx); close(done) }()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			s <- c.CurrentStatus
		case svc.SessionChange:
			app.m.Post(event{kind: "session", et: c.EventType})
		case svc.Stop, svc.Shutdown:
			s <- svc.Status{State: svc.StopPending}
			cancel()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
			}
			return false, 0
		}
	}
	return false, 0
}

// ------------------------------------------------------------ install/remove

// isTrustedInstallPath reports whether exe is a clean, local absolute path inside
// Program Files or Program Files (x86) so a SYSTEM service cannot be registered
// from a user-writable directory.
func isTrustedInstallPath(exe string) bool {
	s := strings.TrimSpace(exe)
	if s == "" || strings.HasPrefix(s, `\\`) || !filepath.IsAbs(s) {
		return false
	}
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg == ".." {
			return false
		}
	}
	clean := strings.ToLower(filepath.Clean(s))
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	pf86 := os.Getenv("ProgramFiles(x86)")
	if pf86 == "" {
		pf86 = `C:\Program Files (x86)`
	}
	for _, r := range []string{pf, pf86} {
		rc := strings.ToLower(filepath.Clean(r))
		if !strings.HasSuffix(rc, `\`) {
			rc += `\`
		}
		if strings.HasPrefix(clean, rc) {
			return true
		}
	}
	return false
}

func install(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	var cfgPath string
	var kioskUser string
	fs.StringVar(&cfgPath, "config", "", "path to TOML configuration file")
	fs.StringVar(&kioskUser, "kiosk-user", "", `domain\user account granted Modify access on profiles directory`)
	_ = fs.Parse(args)
	var parseArgs []string
	if cfgPath != "" {
		parseArgs = append(parseArgs, "-config", cfgPath)
	}
	parseArgs = append(parseArgs, fs.Args()...)

	cfg, srcCfg := parseConfig("install", parseArgs, filepath.Join(programData(), "profiles"))
	exe, _ := os.Executable()
	if !isTrustedInstallPath(exe) {
		log.Fatalf("refusing to register service from %q: copy cow-fus.exe to C:\\Program Files\\cow-fus\\cow-fus.exe before running install", exe)
	}
	if err := os.MkdirAll(cfg.ProfileRoot, 0o750); err != nil {
		log.Fatal(err)
	}
	// The generic kiosk user must be able to traverse C:\ProgramData\cow-fus
	// and write throwaway browser profiles in C:\ProgramData\cow-fus\profiles (Modify, not Full Control).
	// Disable inheritance on C:\ProgramData\cow-fus so files inside it (cow-fus.toml, launcher.log, badges.json)
	// do not inherit Users:RX from C:\ProgramData.
	if out, err := exec.Command(system32Exe("icacls.exe"), programData(), "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:RX").CombinedOutput(); err != nil {
		log.Fatalf("icacls %s: %v\n%s", programData(), err, out)
	}

	dstCfg := filepath.Join(programData(), "cow-fus.toml")
	if b, err := os.ReadFile(srcCfg); err == nil {
		protected, perr := protectTOMLSecrets(string(b))
		if perr != nil {
			log.Fatalf("protect config secrets: %v", perr)
		}
		if filepath.Clean(srcCfg) != filepath.Clean(dstCfg) || protected != string(b) {
			if werr := os.WriteFile(dstCfg, []byte(protected), 0o600); werr != nil {
				log.Fatalf("write config %s: %v", dstCfg, werr)
			}
		}
	}
	if out, err := exec.Command(system32Exe("icacls.exe"), dstCfg, "/inheritance:r",
		"/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F").CombinedOutput(); err != nil {
		log.Fatalf("icacls %s: %v\n%s", dstCfg, err, out)
	}

	profICACLS := []string{cfg.ProfileRoot, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"}
	if strings.TrimSpace(kioskUser) != "" {
		u := strings.TrimSpace(kioskUser)
		// Grant RX on profiles root itself and inherit-only Modify on children so the
		// kiosk account cannot rename, delete, or turn profiles into a junction.
		profICACLS = append(profICACLS, u+":RX", u+":(OI)(CI)(IO)M")
	} else {
		log.Printf("NOTE: -kiosk-user not specified; %s restricted to SYSTEM/Administrators only", cfg.ProfileRoot)
	}
	out, err := exec.Command(system32Exe("icacls.exe"), profICACLS...).CombinedOutput()
	if err != nil {
		log.Fatalf("icacls %s: %v\n%s", cfg.ProfileRoot, err, out)
	}
	if strings.TrimSpace(cfg.LockUser) != "" && cfg.LockProfileRoot != "" {
		if err := os.MkdirAll(cfg.LockProfileRoot, 0o750); err != nil {
			log.Fatal(err)
		}
		lu := strings.TrimSpace(cfg.LockUser)
		lockICACLS := []string{cfg.LockProfileRoot, "/inheritance:r", "/grant:r",
			"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", lu + ":RX", lu + ":(OI)(CI)(IO)M"}
		if out, err := exec.Command(system32Exe("icacls.exe"), lockICACLS...).CombinedOutput(); err != nil {
			log.Fatalf("icacls %s: %v\n%s", cfg.LockProfileRoot, err, out)
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		log.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.CreateService(svcName, exe,
		mgr.Config{DisplayName: "cow-fus Kiosk Launcher", StartType: mgr.StartAutomatic},
		"service", "-config", dstCfg)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 2 * time.Second}}, 86400)
	fmt.Println("installed. start with: sc start", svcName)
}

func uninstall() {
	m, err := mgr.Connect()
	if err != nil {
		log.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		log.Fatal(err)
	}
	fmt.Println("removed")
}

// ------------------------------------------------------------ DPAPI helpers

var (
	modCrypt32            = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData  = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = modCrypt32.NewProc("CryptUnprotectData")
	dpapiDesfireEntropy   = []byte("cow-fus-desfire-v1")
)

type dpapiBlob struct {
	cbData uint32
	pbData *byte
}

func makeDPAPIBlob(b []byte) dpapiBlob {
	if len(b) == 0 {
		return dpapiBlob{}
	}
	return dpapiBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

// dpapiProtectString encrypts plaintext with Windows DPAPI (LocalMachine scope + app entropy)
// and returns a base64-encoded ciphertext string.
func dpapiProtectString(plain string) (string, error) {
	const (
		cryptProtectUIForbidden  = 0x1
		cryptProtectLocalMachine = 0x4
	)
	inBytes := []byte(plain)
	defer clear(inBytes)
	inBlob := makeDPAPIBlob(inBytes)
	entBlob := makeDPAPIBlob(dpapiDesfireEntropy)
	var outBlob dpapiBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(&entBlob)),
		0,
		0,
		cryptProtectUIForbidden|cryptProtectLocalMachine,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return "", fmt.Errorf("CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.pbData)))
	outBytes := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	return base64.StdEncoding.EncodeToString(outBytes), nil
}

// dpapiUnprotectString decrypts a base64-encoded DPAPI blob encrypted with dpapiProtectString.
func dpapiUnprotectString(b64 string) (string, error) {
	const cryptProtectUIForbidden = 0x1
	cipherBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(cipherBytes) == 0 {
		return "", fmt.Errorf("empty ciphertext")
	}
	inBlob := makeDPAPIBlob(cipherBytes)
	entBlob := makeDPAPIBlob(dpapiDesfireEntropy)
	var outBlob dpapiBlob
	r, _, werr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		uintptr(unsafe.Pointer(&entBlob)),
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return "", fmt.Errorf("CryptUnprotectData: %w", werr)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.pbData)))
	outBytes := unsafe.Slice(outBlob.pbData, outBlob.cbData)
	plain := string(outBytes)
	clear(outBytes)
	return plain, nil
}

// protectTOMLSecrets replaces plaintext non-empty desfire_key and lock_password
// values in a TOML configuration string with DPAPI-protected "dpapi:<base64>" values.
func protectTOMLSecrets(tomlText string) (string, error) {
	lines := strings.Split(tomlText, "\n")
	for i, rawLine := range lines {
		hasCR := strings.HasSuffix(rawLine, "\r")
		lineNoCR := strings.TrimSuffix(rawLine, "\r")
		stripped := stripTOMLComment(lineNoCR)
		comment := lineNoCR[len(stripped):]
		trimmed := strings.TrimSpace(stripped)
		if trimmed == "" || strings.HasPrefix(trimmed, "[") {
			continue
		}
		eq := strings.IndexByte(stripped, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(stripped[:eq])
		if key != "desfire_key" && key != "lock_password" {
			continue
		}
		rawVal := strings.TrimSpace(stripped[eq+1:])
		val, err := parseTOMLValue(rawVal)
		if err != nil {
			return "", err
		}
		val = strings.TrimSpace(val)
		if val == "" || strings.HasPrefix(val, "dpapi:") {
			continue
		}
		b64, err := dpapiProtectString(val)
		if err != nil {
			return "", err
		}
		eqIdx := strings.IndexByte(lineNoCR, '=')
		newLine := lineNoCR[:eqIdx+1] + ` "dpapi:` + b64 + `"`
		if comment != "" {
			newLine += " " + strings.TrimLeft(comment, " \t")
		}
		if hasCR {
			newLine += "\r"
		}
		lines[i] = newLine
	}
	return strings.Join(lines, "\n"), nil
}

func protectTOMLDesfireKey(tomlText string) (string, error) {
	return protectTOMLSecrets(tomlText)
}
