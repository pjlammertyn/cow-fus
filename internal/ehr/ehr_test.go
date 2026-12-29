//go:build windows

package ehr

import (
	"reflect"
	"testing"
)

func TestValidateAndNormalizeType(t *testing.T) {
	if got := NormalizeType(""); got != TypeJAB {
		t.Fatalf("NormalizeType(\"\") = %q, want %q", got, TypeJAB)
	}
	for _, valid := range []string{"", "jab", "JAB", "wpf", "uia", "browser", "win32", "keys", "auto", " WPF "} {
		if _, err := ValidateType(valid); err != nil {
			t.Fatalf("ValidateType(%q) unexpected error: %v", valid, err)
		}
	}
	for _, bad := range []string{"selenium", "powershell", "unknown"} {
		if _, err := ValidateType(bad); err == nil {
			t.Fatalf("ValidateType(%q) expected error, got nil", bad)
		}
	}
}

func TestValidateLogoutURL(t *testing.T) {
	for _, ok := range []string{"", "https://ehr.hospital.lan/logout", "http://intranet.lan/signout"} {
		if err := ValidateLogoutURL(ok); err != nil {
			t.Fatalf("ValidateLogoutURL(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"javascript:alert(1)", "file:///C:/foo.html", "https://", "not-a-url"} {
		if err := ValidateLogoutURL(bad); err == nil {
			t.Fatalf("ValidateLogoutURL(%q) expected error, got nil", bad)
		}
	}
}

func TestConfigWithDefaults(t *testing.T) {
	jabCfg := (Config{}).WithDefaults()
	if jabCfg.Type != TypeJAB || jabCfg.WindowTitle != "KWS" || jabCfg.LoginDialog != "Login" ||
		jabCfg.UserField != "Loginnaam" || jabCfg.PassField != "Paswoord" || jabCfg.OKButton != "OK" ||
		jabCfg.LogoutShortcut != "Ctrl+L" {
		t.Fatalf("unexpected jab defaults: %+v", jabCfg)
	}

	for _, typ := range []string{TypeWPF, TypeUIA, TypeBrowser, TypeWin32, TypeKeys, TypeAuto} {
		cfg := (Config{Type: typ}).WithDefaults()
		if cfg.Type != typ || cfg.WindowTitle != "" || cfg.LoginDialog != "" || cfg.UserField != "" ||
			cfg.PassField != "" || cfg.OKButton != "" || cfg.LogoutShortcut != "Ctrl+L" {
			t.Fatalf("non-jab type %q got unexpected KWS defaults: %+v", typ, cfg)
		}
	}
}

func TestPrepareAppCommand(t *testing.T) {
	exe, args := PrepareAppCommand(Config{Type: TypeBrowser}, `C:\Program Files\Microsoft\Edge\Application\msedge.exe`, []string{"https://ehr.lan"})
	want := []string{"--force-renderer-accessibility", "https://ehr.lan"}
	if !reflect.DeepEqual(args, want) || exe == "" {
		t.Fatalf("browser PrepareAppCommand args = %v, want %v", args, want)
	}
	// Idempotent when already present.
	_, args2 := PrepareAppCommand(Config{Type: TypeBrowser}, exe, args)
	if !reflect.DeepEqual(args2, want) {
		t.Fatalf("browser PrepareAppCommand duplicated flag: %v", args2)
	}
	// Auto mode adds flag for known Chromium browsers.
	_, autoArgs := PrepareAppCommand(Config{Type: TypeAuto}, `C:\Program Files\Google\Chrome\Application\chrome.exe`, []string{"--kiosk"})
	if len(autoArgs) != 2 || autoArgs[0] != "--force-renderer-accessibility" {
		t.Fatalf("auto chrome args = %v", autoArgs)
	}
	// Non-browser mode leaves args untouched.
	_, wpfArgs := PrepareAppCommand(Config{Type: TypeWPF}, `C:\Program Files\MyEHR\ehr.exe`, []string{"/prod"})
	if !reflect.DeepEqual(wpfArgs, []string{"/prod"}) {
		t.Fatalf("wpf args modified: %v", wpfArgs)
	}
}

func TestParseShortcut(t *testing.T) {
	for _, dis := range []string{"", "none", "OFF"} {
		sc, err := ParseShortcut(dis)
		if err != nil || !sc.Disabled {
			t.Fatalf("ParseShortcut(%q) = %+v, %v; want disabled", dis, sc, err)
		}
	}
	sc, err := ParseShortcut("Ctrl+Shift+L")
	if err != nil || !sc.Ctrl || !sc.Shift || sc.Alt || sc.Win || sc.VK != 'L' || sc.Disabled {
		t.Fatalf("ParseShortcut(Ctrl+Shift+L) = %+v, %v", sc, err)
	}
	sc2, err := ParseShortcut("Alt+F4")
	if err != nil || !sc2.Alt || sc2.VK != 0x73 {
		t.Fatalf("ParseShortcut(Alt+F4) = %+v, %v", sc2, err)
	}
	for _, bad := range []string{"Ctrl+", "Ctrl+L+Q", "Ctrl+UnknownKey", "++"} {
		if _, err := ParseShortcut(bad); err == nil {
			t.Fatalf("ParseShortcut(%q) expected error, got nil", bad)
		}
	}
}

func TestWindowMatchersAndHelpers(t *testing.T) {
	if got := detectToolkitByClass("SunAwtDialog"); got != TypeJAB {
		t.Fatalf("SunAwtDialog -> %q", got)
	}
	if got := detectToolkitByClass("HwndWrapper[EHR.exe;;1234]"); got != TypeWPF {
		t.Fatalf("HwndWrapper -> %q", got)
	}
	if got := detectToolkitByClass("Chrome_WidgetWin_1"); got != TypeBrowser {
		t.Fatalf("Chrome_WidgetWin_1 -> %q", got)
	}
	if got := detectToolkitByClass("MozillaWindowClass"); got != TypeBrowser {
		t.Fatalf("MozillaWindowClass -> %q", got)
	}
	if got := detectToolkitByClass("WinFormsForm"); got != "" {
		t.Fatalf("WinFormsForm -> %q", got)
	}
	if !matchesClass("HwndWrapper[App;;abc]", "HwndWrapper*") || matchesClass("Notepad", "HwndWrapper*") {
		t.Fatal("matchesClass prefix check failed")
	}
	if !matchesTitle("My EHR - Sign In", "my ehr") || matchesTitle("Other App", "my ehr") {
		t.Fatal("matchesTitle failed")
	}
	if stripMnemonic("&Sign In") != "Sign In" {
		t.Fatal("stripMnemonic failed")
	}
	if !isTrustedProgramPath(`C:\Program Files\MyEHR\ehr.exe`) || isTrustedProgramPath(`C:\Temp\evil.exe`) {
		t.Fatal("isTrustedProgramPath failed")
	}
	if !pidAllowed(42, []uint32{42}) || pidAllowed(99, []uint32{42}) || pidAllowed(0, []uint32{0}) {
		t.Fatal("pidAllowed failed")
	}
}

func TestUIAClientSmoke(t *testing.T) {
	c := newUIAClient()
	if err := c.smokeCheck(); err != nil {
		t.Fatalf("UIA COM smokeCheck failed: %v", err)
	}
}
