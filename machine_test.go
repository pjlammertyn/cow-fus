//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSafeRemoveChildRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	for _, bad := range []string{"", ".", "..", `..\outside`, `a/b`, `a\b`} {
		if err := safeRemoveChild(root, bad); err == nil {
			t.Fatalf("expected safeRemoveChild(%q, %q) to fail", root, bad)
		}
	}

	// Legitimate child folder is removed cleanly
	childDir := filepath.Join(root, "prof1")
	if err := os.MkdirAll(childDir, 0o700); err != nil {
		t.Fatalf("mkdir child: %v", err)
	}
	if err := os.WriteFile(filepath.Join(childDir, "Preferences"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write pref: %v", err)
	}
	if err := safeRemoveChild(root, "prof1"); err != nil {
		t.Fatalf("safeRemoveChild valid child failed: %v", err)
	}
	if _, err := os.Stat(childDir); !os.IsNotExist(err) {
		t.Fatalf("expected child dir to be deleted, stat err=%v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("outside file should still exist: %v", err)
	}
}
