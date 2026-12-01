package agent

import (
	"fmt"
	"strings"
)

// notifyCommand is the program and arguments that show a notification:
// notify-send, or where it is missing (openSUSE without libnotify-tools,
// minimal installs) the same call over D-Bus with gdbus, which ships with
// GLib on every desktop.
func notifyCommand(haveNotifySend bool, company, urgency, icon, title, body string) (string, []string) {
	if haveNotifySend {
		cmd := []string{"--urgency=" + urgency, "--app-name=" + company, desktopEntryHint}
		if icon != "" {
			cmd = append(cmd, "--icon="+icon)
		}
		// "--": a text starting with "-" is no option of notify-send
		return "notify-send", append(cmd, "--", title, body)
	}
	level := 1
	switch urgency {
	case urgent:
		level = 2
	case "low":
		level = 0
	}
	// org.freedesktop.Notifications.Notify (susssasa{sv}i): app name,
	// replaces id, icon, summary, body, actions, hints, timeout
	return "gdbus", []string{"call", "--session", "--dest", "org.freedesktop.Notifications",
		"--object-path", "/org/freedesktop/Notifications", "--method", "org.freedesktop.Notifications.Notify",
		gvariantString(company), "0", gvariantString(icon), gvariantString(title), gvariantString(body), "[]",
		fmt.Sprintf(`{"urgency": <byte %d>, "desktop-entry": <"limdm">}`, level), "-1"}
}

// gvariantString quotes s in the GVariant text format gdbus parses.
func gvariantString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
