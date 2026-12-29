//go:build windows

package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestBuildEnvBlock(t *testing.T) {
	t.Run("nil base with extra vars", func(t *testing.T) {
		got, err := buildEnvBlock(nil, []string{"A=1", "B=2"})
		if err != nil {
			t.Fatalf("buildEnvBlock: %v", err)
		}
		var want []uint16
		for _, kv := range []string{"A=1", "B=2"} {
			u, _ := windows.UTF16FromString(kv)
			want = append(want, u...)
		}
		want = append(want, 0)
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("existing base with extra vars", func(t *testing.T) {
		base, _ := windows.UTF16FromString("BASE=ok")
		base = append(base, 0) // double-NUL terminator
		got, err := buildEnvBlock(&base[0], []string{"EXTRA=yes"})
		if err != nil {
			t.Fatalf("buildEnvBlock: %v", err)
		}
		var want []uint16
		for _, kv := range []string{"BASE=ok", "EXTRA=yes"} {
			u, _ := windows.UTF16FromString(kv)
			want = append(want, u...)
		}
		want = append(want, 0)
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("empty base block", func(t *testing.T) {
		base := []uint16{0, 0}
		got, err := buildEnvBlock(&base[0], []string{"ONLY=1"})
		if err != nil {
			t.Fatalf("buildEnvBlock: %v", err)
		}
		want, _ := windows.UTF16FromString("ONLY=1")
		want = append(want, 0)
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("NUL byte in extra var returns error", func(t *testing.T) {
		if _, err := buildEnvBlock(nil, []string{"BAD=\x00val"}); err == nil {
			t.Fatal("expected error for embedded NUL byte")
		}
	})
}

func TestSplitDomainUser(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		defDomain string
		wantDom   string
		wantUser  string
	}{
		{"backslash", `azo\nurse1`, "fallback.lan", "azo", "nurse1"},
		{"upn", "nurse1@azo.lan", "fallback.lan", "azo.lan", "nurse1"},
		{"plain with default", "nurse1", "azo.lan", "azo.lan", "nurse1"},
		{"plain empty default", "nurse1", "", ".", "nurse1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dom, usr := splitDomainUser(tc.raw, tc.defDomain)
			if dom != tc.wantDom || usr != tc.wantUser {
				t.Fatalf("splitDomainUser(%q, %q) = (%q, %q), want (%q, %q)",
					tc.raw, tc.defDomain, dom, usr, tc.wantDom, tc.wantUser)
			}
		})
	}
}

func TestLDAPEscape(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"normal", "nurse1", "nurse1"},
		{"special chars", `\*(a)` + "\x00", `\5c\2a\28a\29\00`},
		{"injection attempt", "admin)(objectClass=*", `admin\29\28objectClass=\2a`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ldapEscape(tc.in); got != tc.want {
				t.Fatalf("ldapEscape(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSystem32Exe(t *testing.T) {
	got := system32Exe("net.exe")
	if !strings.HasSuffix(strings.ToLower(got), strings.ToLower(filepath.Join("System32", "net.exe"))) {
		t.Fatalf("system32Exe(net.exe) = %q", got)
	}
}

func TestWindowsExe(t *testing.T) {
	got := windowsExe("explorer.exe")
	if !strings.HasSuffix(strings.ToLower(got), "explorer.exe") {
		t.Fatalf("windowsExe(explorer.exe) = %q", got)
	}
}

func TestProtectedProcessSDDLValid(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(protectedProcessSDDL)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", protectedProcessSDDL, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL(): %v", err)
	}
	if dacl == nil {
		t.Fatal("expected non-nil protected DACL")
	}
}
