//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/agent"
)

func TestRepromptBackoff(t *testing.T) {
	for n, want := range []time.Duration{10 * time.Minute, time.Hour, 24 * time.Hour, 24 * time.Hour} {
		if got := repromptDelay(n); got != want {
			t.Errorf("closed %d times: %v, want %v", n, got, want)
		}
	}
}

func TestWithoutUnknown(t *testing.T) {
	need := []agent.DesktopVolume{{Device: "/dev/a", UUID: "u1"}, {Device: "/dev/b", UUID: "u2"}}
	f := filepath.Join(t.TempDir(), "escrow-unknown")
	if got := withoutUnknown(need, f); len(got) != 2 {
		t.Fatalf("no file: %v", got)
	}
	if err := os.WriteFile(f, []byte("u1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := withoutUnknown(need, f); len(got) != 1 || got[0].UUID != "u2" {
		t.Fatalf("got %v", got)
	}
}
