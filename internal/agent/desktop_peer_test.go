package agent

import (
	"os"
	"slices"
	"testing"
	"time"
)

// Apps the desktop starts under user@.service (the tray, the desktop app,
// the agent's reboot dialog) are local while the person sits at an unlocked
// seat session, also when the same user has an SSH session. The sign in
// confirmations keep the strict rule, and a seatless runuser session stays
// remote.
func TestRemoteRequest(t *testing.T) {
	sessionsDir = t.TempDir()
	defer func() { sessionsDir = "/run/systemd/sessions" }()
	os.WriteFile(sessionsDir+"/3", []byte("SCOPE=session-3.scope\nUID=1000\nTYPE=wayland\nSEAT=seat0\nREMOTE=0\n"), 0o644)
	os.WriteFile(sessionsDir+"/9", []byte("SCOPE=session-9.scope\nUID=1000\nTYPE=unspecified\nREMOTE=0\nSERVICE=runuser\n"), 0o644)
	const (
		tray    = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-limdm\\x2ddesktop-4546.scope\n"
		dialog  = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/limdm-reboot-dialog-1.service\n"
		runuser = "0::/user.slice/user-1000.slice/session-9.scope\n"
		seat    = "0::/user.slice/user-1000.slice/session-3.scope\n"
	)
	for _, c := range []struct {
		cgroup, op     string
		other, present bool
		want           bool
	}{
		{tray, "shell-end", true, true, false},
		{dialog, "reboot-defer", true, true, false},
		{tray, "app-install", true, false, true}, // seat session locked or gone
		{tray, "sso-confirm", true, true, true},
		{tray, "pam-auth", true, true, true},
		{tray, "escrow", true, true, true}, // strict: an SSH login of the user makes it remote
		{tray, "sso-confirm", false, true, false},
		{runuser, "reboot-defer", false, true, true},
		{seat, "reboot-defer", true, false, false},
		{"", "status", false, true, true},
	} {
		if got := remoteRequest(c.cgroup, c.op, c.other, c.present); got != c.want {
			t.Errorf("%s %q other=%v present=%v: remote %v, want %v", c.op, c.cgroup, c.other, c.present, got, c.want)
		}
	}
}

// The reboot dialog runs in the user's service manager, ends after its
// lifetime and gets the session's display environment.
func TestManagerArgv(t *testing.T) {
	got := managerArgv("anna", "limdm-reboot-dialog-1", []string{"WAYLAND_DISPLAY=wayland-0"}, time.Hour, "/usr/bin/limdm-desktop", "--reboot-at=15:04")
	want := []string{"systemd-run", "--user", "--machine=anna@.host", "--collect", "--quiet", "--unit=limdm-reboot-dialog-1",
		"--property=RuntimeMaxSec=3600", "--setenv=WAYLAND_DISPLAY=wayland-0", "/usr/bin/limdm-desktop", "--reboot-at=15:04"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if slices.ContainsFunc(managerArgv("anna", "u", nil, 0, "p"), func(s string) bool { return s == "--property=RuntimeMaxSec=0" }) {
		t.Error("no lifetime without one")
	}
}

// GNOME Shell gets the AppIndicator extension as tray host; other desktops
// and servers do not.
func TestTrayHostDependency(t *testing.T) {
	gnome := func(c string) bool { return c == "gnome-shell" }
	if p := missingPackages("arch", true, false, gnome); !slices.Contains(p, "gnome-shell-extension-appindicator") {
		t.Fatalf("gnome: %v", p)
	}
	if p := missingPackages("debian", true, false, func(string) bool { return false }); slices.Contains(p, "gnome-shell-extension-appindicator") {
		t.Fatalf("no gnome: %v", p)
	}
}
