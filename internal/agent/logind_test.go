package agent

import "testing"

// A systemd-run --user job counts as remote even when the user has no SSH
// session any more; desktop apps in scopes and packaged services stay local.
func TestUserJob(t *testing.T) {
	const mgr = "0::/user.slice/user-1001.slice/user@1001.service/"
	for cg, want := range map[string]bool{
		mgr + "app.slice/run-u12.service\n":                                           true,
		mgr + "app.slice/run-r0123abcd.service\n":                                     true,
		mgr + "app.slice/app-gnome-org.gnome.Terminal-4242.scope\n":                   false,
		mgr + "app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope\n":            false,
		mgr + "app.slice/limdm-desktop.service\n":                                     false,
		"0::/user.slice/user-1001.slice/session-3.scope\n":                            false,
		"0::/user.slice/user-1001.slice/user@x/../1001.service/app.slice/a.service\n": false,
	} {
		if got := userJob(cg); got != want {
			t.Errorf("%q: %v, want %v", cg, got, want)
		}
	}
	if !remotePeer(mgr+"app.slice/run-u12.service\n", false) {
		t.Error("remotePeer: transient user job without SSH session")
	}
}
