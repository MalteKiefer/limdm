package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// a new login session is left to XDG autostart for helperGrace
func TestSessionYoung(t *testing.T) {
	sessionsDir = t.TempDir()
	defer func() { sessionsDir = "/run/systemd/sessions" }()
	now := time.Unix(1_800_000_000, 0)
	at := func(d time.Duration) string {
		return "REALTIME=" + strconv.FormatInt(now.Add(-d).UnixMicro(), 10) + "\n"
	}
	_ = os.WriteFile(sessionsDir+"/1", []byte(at(30*time.Second)), 0o644)
	_ = os.WriteFile(sessionsDir+"/2", []byte(at(10*time.Minute)), 0o644)
	_ = os.WriteFile(sessionsDir+"/3", []byte("UID=1000\n"), 0o644)
	for id, want := range map[string]bool{"1": true, "2": false, "3": false, "proc-1000": false} {
		if got := sessionYoung(id, now); got != want {
			t.Errorf("sessionYoung(%s) = %v", id, got)
		}
	}
}

// a process the session bus started counts as bus activated, also deeper down
func TestBusActivated(t *testing.T) {
	root := t.TempDir()
	proc := func(pid, comm, ppid string) {
		_ = os.MkdirAll(root+"/"+pid, 0o755)
		_ = os.WriteFile(root+"/"+pid+"/stat", []byte(pid+" ("+comm+") S "+ppid+" 1 1 0"), 0o644)
	}
	proc("10", "gnome-session-b", "1")
	proc("11", "limdm-desktop", "10")
	proc("20", "dbus-daemon", "1")
	proc("21", "python3", "20")
	proc("22", "limdm (x) y", "21") // a comm with spaces and parentheses
	proc("30", "dbus-broker", "1")
	proc("31", "sh", "30")
	for pid, want := range map[string]bool{"11": false, "21": true, "22": true, "31": true, "99": false} {
		if got := busActivated(root, pid); got != want {
			t.Errorf("busActivated(%s) = %v", pid, got)
		}
	}
}

// elogind leaves Desktop empty for GDM sessions: the session's desktop
// counts together with LockedHint only
func TestLockedByDesktop(t *testing.T) {
	gnome := []string{"DISPLAY=:1", "XDG_CURRENT_DESKTOP=GNOME"}
	for _, c := range []struct {
		desktop string
		locked  bool
		env     []string
		want    bool
	}{
		{"gnome", false, nil, true},
		{"", true, gnome, true},
		{"", false, gnome, false},
		{"", true, []string{"XDG_CURRENT_DESKTOP=sway"}, false},
		{"", true, nil, false},
		{"sway", true, gnome, false}, // a Desktop logind knows wins
	} {
		if got := lockedByDesktop(c.desktop, c.locked, c.env); got != c.want {
			t.Errorf("lockedByDesktop(%q, %v, %q) = %v", c.desktop, c.locked, c.env, got)
		}
	}
}

// the diagnostics read the helper's log, never a link a user put there
func TestDesktopLogs(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(root+"/1000", 0o700)
	_ = os.MkdirAll(root+"/1001", 0o700)
	_ = os.WriteFile(root+"/1000/"+DesktopLogName, []byte("limdm-desktop: tray failed\n"), 0o600)
	secret := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(secret, []byte("do not read"), 0o600)
	_ = os.Symlink(secret, root+"/1001/"+DesktopLogName)
	got := desktopLogs(root, 1<<10)
	if !strings.Contains(got, "tray failed") || strings.Contains(got, "do not read") {
		t.Fatalf("got %q", got)
	}
}
