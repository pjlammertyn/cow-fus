//go:build windows

package main

import "testing"

func TestElapsedTickMsWraparound(t *testing.T) {
	// 500 ms before 32-bit wraparound -> 500 ms after wraparound = 1000 ms elapsed
	last := uint32(0xFFFFFE0C) // 2^32 - 500
	now := uint32(499)         // wrapped around (+1 for 0)
	if got := elapsedTickMs(now, last); got != 999 {
		t.Fatalf("elapsedTickMs(%d, %d) = %d, want 999", now, last, got)
	}
	if got := elapsedTickMs(5000, 1200); got != 3800 {
		t.Fatalf("elapsedTickMs(5000, 1200) = %d, want 3800", got)
	}
}
