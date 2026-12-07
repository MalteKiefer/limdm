package agent

import (
	"strings"
	"testing"
)

// A user's own disable-lock-screen makes GNOME, Cinnamon and MATE ignore
// the lock request: locked by the system while the device is locked, and
// always with a screen lock declaration.
func TestLockScreenLockdown(t *testing.T) {
	settings, locks := lockdownFiles()
	_, slLocks := dconfLockFiles(300)
	for _, dir := range lockdownDirs {
		if !strings.Contains(settings, "["+dir+"]\ndisable-lock-screen=false") {
			t.Fatalf("%s not set: %s", dir, settings)
		}
		key := "/" + dir + "/disable-lock-screen\n"
		if !strings.Contains(locks, key) || !strings.Contains(slLocks, key) {
			t.Fatalf("%s not locked", dir)
		}
	}
}

// A compositor started headless from a text console drives no display: its
// session is a console session and ends on a lock.
func TestHeadlessCompositor(t *testing.T) {
	for _, c := range []struct {
		cmdline, environ string
		want             bool
	}{
		{"sway\x00", "HOME=/home/a\x00WLR_BACKENDS=headless\x00", true},
		{"sway\x00", "WLR_BACKENDS=headless,libinput\x00", true},
		{"weston\x00--backend=headless\x00", "", true},
		{"weston\x00-Bheadless-backend.so\x00", "", true},
		{"gnome-shell\x00--headless\x00", "", true},
		{"kwin_wayland\x00--virtual\x00", "", true},
		{"sway\x00", "HOME=/home/a\x00", false},
		{"sway\x00", "WLR_BACKENDS=drm,libinput\x00", false},
		{"/usr/lib/xorg/Xorg\x00:0\x00vt1\x00", "", false},
	} {
		if got := headless(c.cmdline, c.environ); got != c.want {
			t.Errorf("headless(%q, %q) = %v", c.cmdline, c.environ, got)
		}
	}
	if displayCompositor("self") {
		t.Error("the test binary drives no display")
	}
}
