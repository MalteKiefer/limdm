package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Only a saved retired state releases the removal: a marker made by hand
// on a managed device does not.
func TestStateRetired(t *testing.T) {
	for _, tc := range []struct {
		state string
		want  bool
	}{
		{`{"retired":true,"signed_seq":{}}`, true},
		{`{"signed_seq":{}}`, false},
		{`{"retired":false}`, false},
		{``, false},
		{`not json`, false},
	} {
		if got := stateRetired(tc.state); got != tc.want {
			t.Errorf("%q: %v, want %v", tc.state, got, tc.want)
		}
	}
}

func TestPacmanHookFindings(t *testing.T) {
	write := func(root, p, s string) {
		t.Helper()
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// not installed with pacman: nothing to check
	if got := pacmanHookFindings(t.TempDir()); got != nil {
		t.Fatalf("%q", got)
	}
	root := t.TempDir()
	write(root, "/var/lib/pacman/local/limdm-agent-0.31.0-1/desc", "")
	write(root, pacmanHooksDir+"/"+removeHook, "[Trigger]\n")
	write(root, "/etc/pacman.conf", "[options]\n#HookDir = /etc/pacman.d/hooks/\n")
	if got := pacmanHookFindings(root); got != nil {
		t.Fatalf("intact hook: %q", got)
	}
	// an override in the default directory and one in a HookDir
	write(root, "/etc/pacman.d/hooks/"+removeHook, "")
	write(root, "/etc/pacman.conf", "[options]\nHookDir = /srv/hooks/\n")
	write(root, "/srv/hooks/"+removeHook, "")
	got := strings.Join(pacmanHookFindings(root), "; ")
	if !strings.Contains(got, "overridden by /etc/pacman.d/hooks/"+removeHook) || !strings.Contains(got, "overridden by /srv/hooks/"+removeHook) {
		t.Fatalf("overrides: %q", got)
	}
	_ = os.Remove(filepath.Join(root, pacmanHooksDir, removeHook))
	if got := strings.Join(pacmanHookFindings(root), "; "); !strings.Contains(got, "is missing") {
		t.Fatalf("missing: %q", got)
	}
}

// The backup keeps the previous state through a hard link, so a save
// writes the state once.
func TestLinkBackup(t *testing.T) {
	dir := t.TempDir()
	file, backup := filepath.Join(dir, "state.json"), filepath.Join(dir, "state.json.bak")
	if _, err := writeIfChanged(file, "old", 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 { // a leftover link from a failed save is replaced
		if err := linkBackup(file, backup); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writeIfChanged(file, "new", 0o600); err != nil {
		t.Fatal(err)
	}
	if readFile(backup) != "old" || readFile(file) != "new" {
		t.Fatalf("backup %q, state %q", readFile(backup), readFile(file))
	}
	if exists(backup + ".tmp") {
		t.Fatal("temporary link left behind")
	}
}
