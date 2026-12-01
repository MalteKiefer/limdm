package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Without notify-send the notification goes over D-Bus with gdbus; texts are
// quoted GVariant strings, so quotes and newlines cannot break the call.
func TestNotifyCommand(t *testing.T) {
	prog, args := notifyCommand(true, "ACME", urgent, "", "T", "-b")
	if prog != "notify-send" || strings.Join(args, " ") != "--urgency=critical --app-name=ACME "+desktopEntryHint+" -- T -b" {
		t.Fatalf("%s %q", prog, args)
	}
	prog, args = notifyCommand(false, "ACME", urgent, "/i.png", `Sperre "jetzt"`, "a\\b\nc\x01")
	want := []string{`"ACME"`, "0", `"/i.png"`, `"Sperre \"jetzt\""`, `"a\\b\nc\u0001"`, "[]", `{"urgency": <byte 2>, "desktop-entry": <"limdm">}`, "-1"}
	if prog != "gdbus" || strings.Join(args[len(args)-len(want):], "|") != strings.Join(want, "|") {
		t.Fatalf("%s %q", prog, args)
	}
	if _, args = notifyCommand(false, "A", normal, "", "", ""); !strings.Contains(strings.Join(args, " "), "<byte 1>") {
		t.Fatalf("%q", args)
	}
}

// zypper's --xmlout errors reach check details as their message text.
func TestPlainZypperError(t *testing.T) {
	base := errors.New("exit status 2")
	err := fmt.Errorf("zypper --non-interactive --xmlout list-updates --dup: %w: <?xml version='1.0'?> | <stream> | <message type=\"error\">The flag --dup is &quot;not&quot; known.</message> | </stream>", base)
	got := plainZypperError(err)
	if got.Error() != `zypper --non-interactive --xmlout list-updates --dup: exit status 2: The flag --dup is "not" known.` || !errors.Is(got, base) {
		t.Fatalf("%q", got)
	}
	if plain := errors.New("zypper install: exit status 104: Package 'x' not found."); plainZypperError(plain).Error() != plain.Error() {
		t.Fatal("plain errors stay")
	}
}
