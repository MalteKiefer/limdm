package agent

import (
	"slices"
	"testing"
	"time"
)

// Fedora's systemd ships a drop in for every service that only sets
// TimeoutStopFailureMode: no tamper. Anything else in the package
// directories, and every drop in in /etc or /run, still counts.
func TestVendorDropIn(t *testing.T) {
	const fedora = "# This file is part of the systemd package.\n#   sudo ln -sv /dev/null /etc/systemd/system/service.d/10-timeout-abort.conf\n\n[Service]\nTimeoutStopFailureMode=abort\n"
	const global = "/usr/lib/systemd/system/service.d/10-timeout-abort.conf"
	for _, c := range []struct {
		name, path, content string
		want                bool
	}{
		{"fedora timeout abort", global, fedora, true},
		{"usrmerge lib", "/lib/systemd/system/service.d/10-timeout-abort.conf", fedora, true},
		{"same file in etc", "/etc/systemd/system/service.d/10-timeout-abort.conf", fedora, false},
		{"same file in run", "/run/systemd/system/service.d/10-timeout-abort.conf", fedora, false},
		{"unit drop in in lib", "/usr/lib/systemd/system/limdm-agent.service.d/x.conf", fedora, false},
		{"exec start", global, "[Service]\nExecStart=\nExecStart=/bin/true\n", false},
		{"restart", global, fedora + "Restart=no\n", false},
		{"unit section", global, "[Unit]\nRefuseManualStop=no\n", false},
		{"continued line", global, "[Service]\nTimeoutStopFailureMode=abort \\\nExecStart=/bin/true\n", false},
		{"comments only", global, "# nothing\n", false},
	} {
		if got := vendorDropIn(c.path, c.content); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	files := map[string]string{"/usr/lib/systemd/system/limdm-agent.service": "packaged", global: fedora}
	read := func(p string) string { return files[p] }
	if got := overridesOf(agentUnit, "packaged", "/usr/lib/systemd/system/limdm-agent.service", []string{global}, false, read); len(got) != 0 {
		t.Errorf("fedora drop in reported: %q", got)
	}
}

// escrow-unknown raises one event per uid and volume an hour.
func TestUnknownOnce(t *testing.T) {
	d := &desktopServer{}
	now := time.Now()
	for i, c := range []struct {
		uid  uint32
		uuid string
		at   time.Duration
		want bool
	}{
		{1000, "u1", 0, true},
		{1000, "u1", time.Minute, false},
		{1001, "u1", time.Minute, true},
		{1000, "u2", time.Minute, true},
		{1000, "u1", 61 * time.Minute, true},
	} {
		if got := d.unknownOnce(c.uid, c.uuid, now.Add(c.at)); got != c.want {
			t.Errorf("%d: %v, want %v", i, got, c.want)
		}
	}
}

// Only paths below /etc that exist are relabeled.
func TestEtcRelabelArgs(t *testing.T) {
	if got := etcRelabelArgs([]string{"/etc", "/tmp/x", "/etc/limdm-no-such-dir/x"}); got != nil {
		t.Errorf("got %q", got)
	}
	if !exists("/etc/hosts") {
		t.Skip("no /etc/hosts")
	}
	if got := etcRelabelArgs([]string{"/etc/hosts", "/var/x"}); !slices.Equal(got, []string{"-F", "--", "/etc/hosts"}) {
		t.Errorf("got %q", got)
	}
	if got := missingDirs("/etc"); got != nil {
		t.Errorf("missingDirs: %q", got)
	}
}
