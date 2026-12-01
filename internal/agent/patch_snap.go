package agent

import (
	"strings"
	"time"
)

// Snap refreshes LiMDM runs itself. With snap_refresh=hold snapd never
// refreshes on its own, so the OS update runs in the window (and the
// console's update command) refresh the snaps by name: a refresh by name
// passes the hold, which stays for every other time.

// snapGet reads one system option of snapd; empty when it is unset.
func snapGet(key string) string {
	out, err := sh("snap", "get", "system", key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// snapRefreshHolds reports whether snapd still has the setting LiMDM set
// (want as in state.SnapRefresh): "hold" holds forever, "timer=…" is the
// refresh timer.
func snapRefreshHolds(want, hold, timer string) bool {
	if want == "hold" {
		return hold == "forever"
	}
	t, ok := strings.CutPrefix(want, "timer=")
	return ok && t == timer
}

// parseSnapRefreshList reads the names of snap refresh --list
// ("Name Version Rev Size Publisher Notes" or "All snaps up to date.").
func parseSnapRefreshList(out string) []string {
	var names []string
	header := false
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
		case f[0] == "Name":
			header = true
		case header:
			names = append(names, f[0])
		}
	}
	return names
}

// snapRefresh refreshes every snap with an update, by name; without snapd
// or updates it does nothing.
func snapRefresh() (string, error) {
	if !hasCmd("snap") {
		return "", nil
	}
	out, err := run(5*time.Minute, "snap", "refresh", "--list")
	if err != nil {
		return "", err
	}
	names := parseSnapRefreshList(out)
	if len(names) == 0 {
		return "", nil
	}
	return run(time.Hour, "snap", append([]string{"refresh", "--"}, names...)...)
}
