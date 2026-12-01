package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnrollWithBackoff(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rejected := errors.New("enroll rejected")
	for _, c := range []struct {
		name    string
		results []error // one per attempt; the last repeats
		calls   int
		wantErr error
	}{
		{"first try", []error{nil}, 1, nil},
		{"after two failures", []error{rejected, rejected, nil}, 3, nil},
		{"config removed meanwhile", []error{rejected, os.ErrNotExist}, 2, os.ErrNotExist},
		{"stopped while waiting", []error{rejected}, 0, rejected},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		calls := 0
		err := enrollWithBackoff(ctx, log, time.Millisecond, func() error {
			r := c.results[min(calls, len(c.results)-1)]
			calls++
			return r
		})
		cancel()
		if !errors.Is(err, c.wantErr) || c.wantErr == nil && err != nil {
			t.Errorf("%s: err %v, want %v", c.name, err, c.wantErr)
		}
		if c.calls > 0 && calls != c.calls {
			t.Errorf("%s: %d attempts, want %d", c.name, calls, c.calls)
		}
		if c.calls == 0 && calls < 3 { // waits double from a millisecond: several tries in 200 ms, not thousands
			t.Errorf("%s: only %d attempts", c.name, calls)
		}
	}
}

func TestWantsHelp(t *testing.T) {
	for args, want := range map[string]bool{"help": true, "enroll -h": true, "check --help": true, "run": false, "enroll --server x": false} {
		if got := wantsHelp(strings.Fields(args)); got != want {
			t.Errorf("%q: %v", args, got)
		}
	}
}

func TestReadToken(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("  lmt_file \nsecond line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path, stdin, want string
		ok                      bool
	}{
		{"file", file, "", "lmt_file", true},
		{"standard input", "-", "lmt_stdin\n", "lmt_stdin", true},
		{"standard input without newline", "-", "lmt_eof", "lmt_eof", true},
		{"empty input", "-", "\n", "", false},
		{"missing file", file + ".missing", "", "", false},
	} {
		got, err := readToken(c.path, strings.NewReader(c.stdin))
		if got != c.want || (err == nil) != c.ok {
			t.Errorf("%s: %q %v", c.name, got, err)
		}
	}
}
