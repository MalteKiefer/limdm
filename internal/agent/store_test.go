package agent

import (
	"path"
	"strings"
	"testing"
)

// lockDenies mirrors both matchers: the JavaScript rule (exact id, or
// prefix for an entry ending in *) and the pkla Action globs.
func lockDenies(actions []string, id string) (js, pkla bool) {
	for _, d := range actions {
		if p, ok := strings.CutSuffix(d, "*"); ok && strings.HasPrefix(id, p) || d == id {
			js = true
		}
		if ok, _ := path.Match(d, id); ok {
			pkla = true
		}
	}
	return js, pkla
}

// The store lock denies every fwupd action (GNOME Software enabled the
// LVFS testing remote without sudo) and the other store paths.
func TestStoreLockFirmwareAndStorePaths(t *testing.T) {
	actions := storeLockSet(true, false, false)
	for _, id := range []string{
		"org.freedesktop.fwupd.modify-remote",
		"org.freedesktop.fwupd.modify-config",
		"org.freedesktop.fwupd.update-internal",
		"org.freedesktop.fwupd.downgrade-hotplug",
		"org.freedesktop.fwupd.set-approved-firmware",
		"org.freedesktop.fwupd.set-bios-settings",
		"org.freedesktop.fwupd.some-future-action",
		"org.projectatomic.rpmostree1.install-uninstall-packages",
		"org.projectatomic.rpmostree1.rebase",
		"org.debian.apt.install-or-remove-packages",
		"org.debian.apt.change-repository",
		"com.ubuntu.softwareproperties.applychanges",
		"com.ubuntu.pkexec.synaptic",
		"org.manjaro.pamac.commit",
		"org.manjaro.pamac.write_pamac_config",
		"org.rpm.dnf.v0.rpm.Repo.enable_disable",
		"org.fedoraproject.thirdparty.run",
		"org.freedesktop.packagekit.system-sources-configure",
	} {
		if js, pkla := lockDenies(actions, id); !js || !pkla {
			t.Errorf("%s: rule %v, pkla %v", id, js, pkla)
		}
	}
	for _, id := range []string{"org.freedesktop.fwupd", "org.freedesktop.fwupdx.modify-remote", "org.freedesktop.packagekit.system-sources-refresh", "org.freedesktop.login1.reboot"} {
		if js, pkla := lockDenies(actions, id); js || pkla {
			t.Errorf("%s denied: rule %v, pkla %v", id, js, pkla)
		}
	}
	r, p := storeLockRule(actions), storeLockPkla(actions)
	if !strings.Contains(r, `"org.freedesktop.fwupd.*"`) || !strings.Contains(p, ";org.freedesktop.fwupd.*;") || !strings.Contains(r, `subject.user != "root"`) {
		t.Fatalf("rule or pkla misses fwupd:\n%s\n%s", r, p)
	}
	// without the lock only the update actions remain, firmware stays open
	if js, _ := lockDenies(storeLockSet(false, true, true), "org.freedesktop.fwupd.modify-remote"); js {
		t.Error("fwupd denied without the store lock")
	}
}

// DOC-11: with the store lock on, users may not run fwupdmgr update.
func TestFirmwareUpdateHint(t *testing.T) {
	if !strings.Contains(firmwareUpdateHint(true), "IT script") || firmwareUpdateHint(false) != " (fwupdmgr update)" {
		t.Fatal(firmwareUpdateHint(true), firmwareUpdateHint(false))
	}
}
