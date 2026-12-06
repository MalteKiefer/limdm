package agent

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// user programs (dialogs, lockers) leave the agent's cgroup: a scope in the
// user's slice around runuser; without systemd plain runuser.
func TestSessionArgv(t *testing.T) {
	now := time.Unix(0, 42)
	argv, unit := sessionArgv("anna", "1000", true, now, []string{"DISPLAY=:0"}, "", "/usr/bin/limdm-desktop", "--message-stdin")
	want := []string{"systemd-run", "--scope", "--quiet", "--collect", "--unit=limdm-user-1000-42.scope", "--slice=user-1000.slice", "--",
		"runuser", "-u", "anna", "--", "sh", "-c", `umask 022 && exec "$@"`, "sh", "env", "DISPLAY=:0", "/usr/bin/limdm-desktop", "--message-stdin"}
	if unit != "limdm-user-1000-42.scope" || !slices.Equal(argv, want) {
		t.Fatalf("got %q %q", unit, argv)
	}
	argv, unit = sessionArgv("anna", "1000", false, now, nil, "", "swaylock")
	if unit != "" || !slices.Equal(argv, []string{"runuser", "-u", "anna", "--", "sh", "-c", `umask 022 && exec "$@"`, "sh", "env", "swaylock"}) {
		t.Fatalf("got %q %q", unit, argv)
	}
	// a confined user's program runs in the user's SELinux context
	argv, _ = sessionArgv("anna", "1000", false, now, []string{"-i"}, "user_u:user_r:user_t:s0", "swaylock")
	if !slices.Equal(argv, []string{"runuser", "-u", "anna", "--", "sh", "-c", `umask 022 && exec "$@"`, "sh", "env", "-i", "runcon", "user_u:user_r:user_t:s0", "swaylock"}) {
		t.Fatalf("label: %q", argv)
	}
}

// runAs puts a user's program into a scope in the user's slice, dropping
// to the user only after systemd-run created it. flatpak runs as a
// transient service instead, outside the agent's mount namespace, with
// its environment passed explicitly.
func TestUserScopeArgs(t *testing.T) {
	cred := &syscall.Credential{Uid: 1000, Gid: 100}
	got := userScopeArgs("limdm-user-1000-1.scope", cred, "", []string{"HOME=/home/anna"}, "notify-send", []string{"hi"})
	want := []string{"--scope", "--quiet", "--collect", "--unit=limdm-user-1000-1.scope", "--slice=user-1000.slice", "--uid=1000", "--gid=100", "--", "notify-send", "hi"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	got = userScopeArgs("u.scope", cred, "staff_u:staff_r:staff_t:s0", nil, "xset", nil)
	if !slices.Equal(got[len(got)-3:], []string{"runcon", "staff_u:staff_r:staff_t:s0", "xset"}) {
		t.Fatalf("label: %q", got)
	}
	got = userScopeArgs("limdm-user-1000-2.service", cred, "", []string{"HOME=/home/anna", "LC_ALL=C"}, "flatpak", []string{"--user", "install"})
	want = []string{"--wait", "--pipe", "--quiet", "--collect", "--setenv=HOME=/home/anna", "--setenv=LC_ALL=C",
		"--unit=limdm-user-1000-2.service", "--slice=user-1000.slice", "--uid=1000", "--gid=100", "--", "flatpak", "--user", "install"}
	if !slices.Equal(got, want) {
		t.Fatalf("service: %q", got)
	}
	if killGraceFor(cred) != userKillGrace || killGraceFor(nil) != killGrace || userKillGrace > 10*time.Second {
		t.Fatal("a user's program must get a short kill grace, a transaction the long one")
	}
}

// Only unix socket addresses of the user's session bus pass; autolaunch
// and unixexec would start a program the user chose.
func TestSessionBus(t *testing.T) {
	def := "unix:path=/run/user/1000/bus"
	for bus, want := range map[string]string{
		"":                                  def,
		"unix:path=/tmp/dbus-x,guid=ab":     "unix:path=/tmp/dbus-x,guid=ab",
		"unix:abstract=/tmp/dbus-y":         "unix:abstract=/tmp/dbus-y",
		"autolaunch:":                       def,
		"unixexec:path=/home/anna/evil":     def,
		"unix:path=/tmp/a;autolaunch:":      def,
		"tcp:host=127.0.0.1,port=1":         def,
		"unix:path=/run/user/1000/bus\nX=1": def,
	} {
		if got := sessionBus(bus, "1000"); got != want {
			t.Errorf("%q: got %q", bus, got)
		}
	}
}

// Only confined SELinux users get a label; unconfined and system contexts
// leave the program as it is.
func TestConfinedLabel(t *testing.T) {
	for label, want := range map[string]string{
		"user_u:user_r:user_t:s0\x00":                   "user_u:user_r:user_t:s0",
		"staff_u:staff_r:staff_t:s0-s0:c0.c1023\n":      "staff_u:staff_r:staff_t:s0-s0:c0.c1023",
		"unconfined_u:unconfined_r:unconfined_t:s0\x00": "",
		"system_u:system_r:unconfined_service_t:s0":     "",
		"":       "",
		"kernel": "",
	} {
		if got := confinedLabel(label); got != want {
			t.Errorf("%q: got %q", label, got)
		}
	}
}

func TestPolkitAdmin(t *testing.T) {
	for _, tc := range []struct {
		granted string
		want    bool
	}{
		{"", false},
		{"org.freedesktop.policykit.exec", true},
		{"org.freedesktop.systemd1.manage-units", true},
		{"org.freedesktop.login1.reboot", false},
	} {
		got := polkitAdmin("alice", func(a string) bool { return a == tc.granted })
		if (got != "") != tc.want {
			t.Errorf("%q: got %q", tc.granted, got)
		}
	}
}

func TestJournalReader(t *testing.T) {
	groups := map[uint32][]string{1000: {"anna", "users"}, 1001: {"bob", "adm"}, 1002: {"systemd-journal"}}
	lookup := func(uid uint32) []string { return groups[uid] }
	for uid, want := range map[uint32]bool{0: true, 1000: false, 1001: true, 1002: true, 1003: false} {
		if got := journalReader(uid, lookup); got != want {
			t.Errorf("uid %d: got %v", uid, got)
		}
	}
}

// a directory swapped for a symlink between inventory and removal must not
// redirect the unlink to the link's target.
func TestRemoveRegularNoFollow(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "opt")
	home := filepath.Join(root, "home")
	for _, d := range []string{other, home} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	victim := filepath.Join(other, "x.AppImage")
	if err := os.WriteFile(victim, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(home, "Apps")); err != nil {
		t.Fatal(err)
	}
	if removeRegularNoFollow(filepath.Join(home, "Apps", "x.AppImage")) == nil {
		t.Fatal("removed through a symlinked directory")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("target removed:", err)
	}
	if err := os.Symlink(victim, filepath.Join(home, "link.AppImage")); err != nil {
		t.Fatal(err)
	}
	if removeRegularNoFollow(filepath.Join(home, "link.AppImage")) == nil {
		t.Fatal("removed a symlink")
	}
	if err := removeRegularNoFollow(victim); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
}

func TestRemoveScriptLeftovers(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"script-123", "state.json"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removeScriptLeftovers(dir)
	if _, err := os.Stat(filepath.Join(dir, "script-123")); !os.IsNotExist(err) {
		t.Fatal("script left")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal("other file removed")
	}
}

// the PTY slave belongs to the shell account, so tools that reopen it work.
func TestOwnTTY(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	f, err := os.CreateTemp(t.TempDir(), "pts")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := ownTTY(f, "nobody"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := f.Stat(); fi.Mode().Perm() != 0o620 {
		t.Fatalf("mode %v", fi.Mode())
	}
}
