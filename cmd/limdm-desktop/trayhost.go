//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/maltekiefer/limdm/internal/agent"
)

// statusNotifierWatcher is the D-Bus name of the tray host: without it the
// tray icon is invisible (GNOME without the AppIndicator extension, which
// openSUSE and Void Linux do not package).
const statusNotifierWatcher = "org.kde.StatusNotifierWatcher"

// trayHintEvery is how long the tray host hint stays away after it showed.
const trayHintEvery = 30 * 24 * time.Hour

// trayHostHint tells the user when nothing shows the tray icon, with an
// action that opens the app: otherwise the helper runs unseen and the app
// grid entry is the only way to state, sync and compliance. It comes back
// every trayHintEvery while there is still no tray host; the reminders for
// a recovery key and the company account do not need the tray.
func trayHostHint() {
	time.Sleep(30 * time.Second) // the shell registers its watcher after login
	marker := trayHintFile()
	if marker == "" || shownWithin(marker, trayHintEvery, time.Now()) || trayHostPresent() {
		return
	}
	now := time.Now()
	if os.MkdirAll(filepath.Dir(marker), 0o700) != nil || os.WriteFile(marker, nil, 0o600) != nil || os.Chtimes(marker, now, now) != nil {
		return // without the marker the hint would repeat at every login
	}
	body := tr("This desktop shows no tray icon for LiMDM. Open LiMDM from the app list; on GNOME the AppIndicator extension adds the icon.")
	out, err := exec.CommandContext(ctx, "notify-send", "--app-name=LiMDM", "--urgency=normal", desktopEntryHint,
		"--action=open="+tr("Open LiMDM…"), "LiMDM", body).Output()
	if err == nil && strings.TrimSpace(string(out)) == "open" {
		resp, _ := call(agent.DesktopRequest{Op: "info"})
		openApp("overview", resp, showDetails)
	}
}

// trayHostPresent reports whether a tray host owns its name on the session
// bus; true when the bus cannot be asked, so no false hint is shown.
func trayHostPresent() bool {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return true
	}
	defer func() { _ = conn.Close() }()
	var has bool
	if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, statusNotifierWatcher).Store(&has); err != nil {
		return true
	}
	return has
}

// trayHintFile marks that the hint was shown.
func trayHintFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "limdm", "tray-hint-shown")
}

// shownWithin reports whether the marker p was written less than d before now.
func shownWithin(p string, d time.Duration, now time.Time) bool {
	fi, err := os.Stat(p)
	return err == nil && now.Sub(fi.ModTime()) < d
}
