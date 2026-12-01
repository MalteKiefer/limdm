package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A user's FIFO, device link or link out of the home must neither block nor
// be read by root.
func TestReadUserFile(t *testing.T) {
	home := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("DCONF_PROFILE=x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "plain"), []byte("DCONF_PROFILE=user"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(home, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outside, filepath.Join(home, "out"))
	_ = os.Symlink("/dev/zero", filepath.Join(home, "zero"))
	_ = os.Symlink("plain", filepath.Join(home, "inside"))
	uid := os.Getuid()
	for name, want := range map[string]string{
		"plain": "DCONF_PROFILE=user", "inside": "DCONF_PROFILE=user",
		"fifo": "", "out": "", "zero": "", "missing": "",
	} {
		done := make(chan string, 1)
		go func() { done <- readUserFile(home, name, uid) }()
		select {
		case got := <-done:
			if got != want {
				t.Errorf("%s: got %q, want %q", name, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: read blocked", name)
		}
	}
	if got := readUserFile(home, "plain", uid+1); uid != 0 && got != "" {
		t.Errorf("another user's file was read: %q", got)
	}
}
