package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStaleStatus(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { x := now.Add(-d); return &x }
	for _, c := range []struct {
		last  *time.Time
		every int
		want  bool
	}{
		{nil, 300, false},
		{ago(time.Hour), 0, false},
		{ago(14 * time.Minute), 60, false}, // three intervals passed, but under 15 minutes
		{ago(16 * time.Minute), 60, true},
		{ago(14 * time.Minute), 300, false},
		{ago(16 * time.Minute), 300, true},
		{ago(2 * time.Hour), 3600, false},
		{ago(4 * time.Hour), 3600, true},
	} {
		if got := staleStatus(c.last, c.every, now); got != c.want {
			t.Errorf("last %v every %d: got %v", c.last, c.every, got)
		}
	}
}

func TestOSLabel(t *testing.T) {
	for _, c := range [][3]string{
		{"Ubuntu 26.10", "26.10", "Ubuntu 26.10"},
		{"Debian GNU/Linux 13 (trixie)", "13", "Debian GNU/Linux 13 (trixie)"},
		{"Manjaro Linux", "25.0.3", "Manjaro Linux 25.0.3"},
		{"Arch Linux", "", "Arch Linux"},
	} {
		if got := osLabel(c[0], c[1]); got != c[2] {
			t.Errorf("%q %q: got %q", c[0], c[1], got)
		}
	}
}

func TestNoShebangHint(t *testing.T) {
	for _, c := range []struct {
		body string
		exit int
		sh   string
		hint bool
	}{
		{"[[ -d /etc ]]\n", 2, "/usr/bin/dash", true},
		{"[[ -d /etc ]]\n", 0, "/usr/bin/dash", false},
		{"[[ -d /etc ]]\n", -1, "/usr/bin/dash", false}, // timed out
		{"[[ -d /etc ]]\n", 2, "/usr/bin/bash", false},
		{"#!/bin/sh\nexit 2\n", 2, "/usr/bin/dash", false},
		{"exit 2\n", 2, "", false},
	} {
		if got := noShebangHint(c.body, c.exit, c.sh); (got != "") != c.hint {
			t.Errorf("%q exit %d sh %q: %q", c.body, c.exit, c.sh, got)
		}
	}
}

// readUserSessions asks for all sessions of the uid in one show-session
// call, and one call each when a session vanished in between.
func TestReadUserSessionsBatched(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := `#!/bin/sh
echo "$*" >> ` + log + `
case "$1" in
list-sessions) printf '  2 1000 p37 seat0 9564 user tty2 yes 8min ago\n  3 1000 p37 - 9830 manager - no -\n413 1000 p37 - 55619 user - no -\n  7 1001 eve seat0 1 user tty3 no -\n'; exit 0;;
esac
ids=0
for a in "$@"; do case "$a" in 2|3|413) ids=$((ids+1));; esac; done
[ -n "$FAIL_BATCH" ] && [ $ids -gt 1 ] && exit 1
for a in "$@"; do case "$a" in
2) printf 'Active=yes\nRemote=no\nSeat=seat0\nClass=user\nService=gdm-password\nLockedHint=no\n\n';;
3) printf 'Active=yes\nRemote=no\nSeat=\nClass=manager\nService=systemd-user\nLockedHint=no\n\n';;
413) printf 'Active=yes\nRemote=yes\nSeat=\nClass=user\nService=sshd\nLockedHint=no\n\n';;
esac; done
`
	if err := os.WriteFile(filepath.Join(dir, "loginctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/bin:/usr/bin")
	for _, batch := range []bool{true, false} {
		_ = os.Remove(log)
		if batch {
			t.Setenv("FAIL_BATCH", "")
		} else {
			t.Setenv("FAIL_BATCH", "1")
		}
		local, other, present := readUserSessions(1000)
		if !local || !other || !present {
			t.Errorf("batch %v: got %v %v %v", batch, local, other, present)
		}
		b, _ := os.ReadFile(log)
		calls := strings.Split(strings.TrimSpace(string(b)), "\n")
		want := 2 // list-sessions, show-session 2 3 413
		if !batch {
			want = 5 // and one call each after the failed batch
		}
		if len(calls) != want {
			t.Errorf("batch %v: %d calls %q", batch, len(calls), calls)
		}
	}
}
