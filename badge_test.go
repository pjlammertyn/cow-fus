//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerifyDesfireAuthStep2(t *testing.T) {
	cardKey := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE}
	wrongKey := []byte{0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00}
	iv := []byte{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF}
	rndA := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00}

	rndArot := append(append([]byte(nil), rndA[1:]...), rndA[0])
	validC2, err := aesCBCEncrypt(cardKey, iv, rndArot)
	if err != nil {
		t.Fatalf("aesCBCEncrypt: %v", err)
	}

	if err := verifyDesfireAuthStep2(cardKey, iv, validC2, rndA); err != nil {
		t.Fatalf("expected valid step 2 to pass, got: %v", err)
	}

	// Wrong key must fail
	if err := verifyDesfireAuthStep2(wrongKey, iv, validC2, rndA); err == nil {
		t.Fatal("expected wrong card key to fail verification")
	}

	// Tampered ciphertext must fail
	tampered := append([]byte(nil), validC2...)
	tampered[0] ^= 0x01
	if err := verifyDesfireAuthStep2(cardKey, iv, tampered, rndA); err == nil {
		t.Fatal("expected tampered c2 to fail verification")
	}

	// Wrong IV (e.g., zero IV) must fail
	if err := verifyDesfireAuthStep2(cardKey, make([]byte, 16), validC2, rndA); err == nil {
		t.Fatal("expected zero IV to fail verification")
	}
}

func TestVerifyDesfireReadData(t *testing.T) {
	payload := []byte{0x00, 0x0E, 0xDF}
	crcInput := append(append([]byte(nil), payload...), 0x00)
	wantCRC := ^crc32.ChecksumIEEE(crcInput)

	makeBlock := func(pad []byte) []byte {
		buf := make([]byte, 16)
		copy(buf, payload)
		binary.LittleEndian.PutUint32(buf[len(payload):len(payload)+4], wantCRC)
		copy(buf[len(payload)+4:], pad)
		return buf
	}

	// 1. Standard fixed-length zero padding
	got, err := verifyDesfireReadData(makeBlock(make([]byte, 9)), uint32(len(payload)))
	if err != nil {
		t.Fatalf("zero-padded ReadData failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %X want %X", got, payload)
	}

	// 2. ISO/IEC 9797-1 Method 2 padding (0x80 followed by 0x00)
	isoPad := make([]byte, 9)
	isoPad[0] = 0x80
	got, err = verifyDesfireReadData(makeBlock(isoPad), uint32(len(payload)))
	if err != nil {
		t.Fatalf("0x80-padded ReadData failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %X want %X", got, payload)
	}

	// 3. Flipped payload byte must fail CRC32
	badPayload := makeBlock(make([]byte, 9))
	badPayload[1] ^= 0x04
	if _, err := verifyDesfireReadData(badPayload, uint32(len(payload))); err == nil {
		t.Fatal("expected flipped payload byte to fail CRC32")
	}

	// 4. Corrupted padding must fail
	badPad := make([]byte, 9)
	badPad[3] = 0x01
	if _, err := verifyDesfireReadData(makeBlock(badPad), uint32(len(payload))); err == nil {
		t.Fatal("expected non-zero trailing padding to fail")
	}

	// 5. Truncated buffer must fail
	if _, err := verifyDesfireReadData(payload, uint32(len(payload))); err == nil {
		t.Fatal("expected truncated buffer without CRC32 to fail")
	}
}

func TestLoadEnrolledBadgesLockedKeepsNewestAndPrunesExpired(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("ProgramData", tmp)
	if err := os.MkdirAll(filepath.Join(tmp, "cow-fus"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	now := time.Now()
	entries := map[string]enrolledBadge{
		"OLD_DUP": {
			SAM:         "nurse1",
			UPN:         "nurse1@azo.lan",
			DisplayName: "Nurse One",
			UpdatedAt:   now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
		"NEW_DUP": {
			SAM:         "nurse1",
			UPN:         "nurse1@azo.lan",
			DisplayName: "Nurse One",
			UpdatedAt:   now.Add(-5 * time.Minute).Format(time.RFC3339),
		},
		"EXPIRED": {
			SAM:         "nurse2",
			UPN:         "nurse2@azo.lan",
			DisplayName: "Nurse Two",
			UpdatedAt:   now.Add(-13 * time.Hour).Format(time.RFC3339),
		},
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(enrolledBadgeStorePath(), raw, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	enrollMu.Lock()
	loaded := loadEnrolledBadgesLocked()
	enrollMu.Unlock()

	if _, ok := loaded["EXPIRED"]; ok {
		t.Fatal("expected expired entry to be pruned")
	}
	if _, ok := loaded["OLD_DUP"]; ok {
		t.Fatal("expected older duplicate entry to be removed")
	}
	if got, ok := loaded["NEW_DUP"]; !ok || got.SAM != "nurse1" {
		t.Fatalf("expected newest duplicate entry NEW_DUP to be retained, got %#v", loaded)
	}
}
