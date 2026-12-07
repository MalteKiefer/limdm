package agent

import (
	"encoding/json"
	"io"
	"log/slog"
	"os/user"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// A clock set back behind the last contact or the latest time seen counts
// as overdue; a confirmation in the future makes SSO due again.
func TestClockSetBack(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		last, seen time.Time
		want       bool
	}{
		{time.Time{}, time.Time{}, false},
		{now.Add(-time.Hour), now.Add(-time.Minute), false},
		{now.Add(5 * time.Minute), time.Time{}, false}, // NTP correction within the tolerance
		{now.Add(-time.Hour), now.Add(48 * time.Hour), true},
		{now.Add(24 * time.Hour), time.Time{}, true},
	} {
		if got := clockBehind(now, c.last, c.seen); got != c.want {
			t.Errorf("clockBehind(%v, %v) = %v", c.last, c.seen, got)
		}
	}
	p := pamPolicy{Login: api.Login{LocalPassword: true, ReverifyHours: 24}}
	if !ssoDueAt(p, now.Add(72*time.Hour), true, false, now) {
		t.Error("confirmation in the future accepted")
	}
	if !sessionLock(p, now.Add(72*time.Hour), true, true, now) {
		t.Error("session lock lifted by a confirmation in the future")
	}
}

// privileged() finds %#gid, %:group, rules for ALL users (unless sudo asks
// for the target's password), included files and numeric doas identities.
func TestSudoersPrivilegeSpecs(t *testing.T) {
	if !sudoersNames("%#1500 ALL=(ALL) NOPASSWD: ALL\n", []string{"anna"}, "ops", "#1500") {
		t.Error("group id spec")
	}
	if !sudoersNames("%:devs ALL=(ALL) ALL\n", []string{"anna"}, "devs") {
		t.Error("non-Unix group spec")
	}
	if !sudoersAllUsers("ALL ALL=(ALL) ALL\n") || sudoersAllUsers("root ALL=(ALL) ALL\nUser_Alias A = ALL\nDefaults env_reset\n") {
		t.Error("ALL user spec")
	}
	if !sudoersTargetPW("Defaults targetpw\n") || sudoersTargetPW("Defaults:%wheel !targetpw\n") {
		t.Error("targetpw")
	}
	// the last global Defaults wins: a later !targetpw makes ALL ALL rules admin rules
	if sudoersTargetPW("Defaults targetpw\nALL ALL=(ALL) ALL\n", "Defaults !targetpw\n") ||
		!sudoersTargetPW("Defaults targetpw\n", "Defaults:%wheel !targetpw\n") ||
		!sudoersTargetPW("Defaults targetpw, rootpw\n", "Defaults !targetpw\n") {
		t.Error("targetpw order")
	}
	files, dirs := sudoersIncludes("@include /etc/sudoers.local\n#include extra\n@includedir /etc/sudoers.d\n# include nothing\n", "/etc/sudoers")
	if !slices.Equal(files, []string{"/etc/sudoers.local", "/etc/extra"}) || !slices.Equal(dirs, []string{"/etc/sudoers.d"}) {
		t.Errorf("includes %v %v", files, dirs)
	}
	doas := "permit nopass 1500\npermit :1600 as 0\npermit bob as www\n"
	if !doasNames(doas, []string{"anna", "1500"}) || !doasNames(doas, []string{"eve"}, "1600") || doasNames(doas, []string{"bob"}) {
		t.Error("numeric doas identities")
	}
}

func TestParsePeopleUIDMax(t *testing.T) {
	got := parsePeople("support:x:60000:60000::/home/support:/bin/bash\nnobody:x:65534:65534::/:/bin/sh\n")
	if !slices.Equal(got, []string{"support"}) {
		t.Fatalf("%v", got)
	}
}

// The keys drop in keeps a declared AuthorizedKeysFile instead of turning
// the users' own files back on.
func TestKeysDropinKeepsDeclared(t *testing.T) {
	conf := "# AuthorizedKeysFile foo\nPasswordAuthentication no\nAuthorizedKeysFile /etc/ssh/authorized_keys/%u\nMatch User x\n"
	if v := keysFileIn(conf); v != "/etc/ssh/authorized_keys/%u" {
		t.Fatalf("keysFileIn = %q", v)
	}
	if v := keysFileIn("Match User x\nAuthorizedKeysFile none\n"); v != "" {
		t.Fatalf("Match block value used: %q", v)
	}
	got := keysDropinContent("/etc/ssh/authorized_keys/%u")
	if !strings.HasSuffix(got, "AuthorizedKeysFile /etc/ssh/authorized_keys/%u "+keysDir+"/%u\n") || strings.Contains(got, ".ssh/") {
		t.Fatalf("drop in %q", got)
	}
	if got := keysDropinContent("none"); !strings.HasSuffix(got, "AuthorizedKeysFile "+keysDir+"/%u\n") {
		t.Fatalf("none: %q", got)
	}
}

func TestPolkitPkla(t *testing.T) {
	got := polkitPkla(api.PolkitRule{Name: "usb", Actions: []string{"org.freedesktop.udisks2.*"}, Groups: []string{"staff"}, Result: "auth_admin", LocalActiveOnly: true})
	if !strings.Contains(got, "Identity=unix-group:staff\nAction=org.freedesktop.udisks2.*\nResultActive=auth_admin\n") || strings.Contains(got, "ResultAny") {
		t.Fatalf("%q", got)
	}
	got = polkitPkla(api.PolkitRule{Name: "x", Actions: []string{"org.a.b", "org.a.c"}, Result: "no"})
	if !strings.Contains(got, "Identity=unix-user:*\nAction=org.a.b;org.a.c\nResultAny=no\nResultInactive=no\nResultActive=no\n") {
		t.Fatalf("%q", got)
	}
}

// Without logind the account's processes are killed.
func TestEndUserSessionsWithoutLogind(t *testing.T) {
	_, calls := stubTools(t, "pkill")
	if err := endUserSessions("alice"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls(), "|"); got != "pkill -KILL -u alice" {
		t.Fatalf("calls %s", got)
	}
}

// A declared lock is applied although the shell change fails, and a
// declared unlock waits while IT holds the account.
func TestLocalUserLockFirst(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	if _, err := user.Lookup(me.Username); err != nil {
		t.Skip(err)
	}
	_, calls := stubTools(t, "usermod", "gpasswd", "loginctl")
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.LocalUsers = map[string]localUserState{}
	err = a.applyLocalUser(api.LocalUser{Name: me.Username, Shell: "/nonexistent/zsh", Locked: true})
	if err == nil || !strings.Contains(strings.Join(calls(), "|"), "usermod -L -e 1 "+me.Username) || !a.state.LocalUsers[me.Username].Locked {
		t.Fatalf("lock skipped: %v", err)
	}
	a.state.UserLocked = map[string]bool{me.Username: true}
	_ = a.applyLocalUser(api.LocalUser{Name: me.Username, Shell: "/nonexistent/zsh"})
	if got := strings.Join(calls(), "|"); strings.Contains(got, "usermod -U") || !a.state.LocalUsers[me.Username].Locked {
		t.Fatalf("unlocked over an IT lock: %s", got)
	}
}

// A helpdesk unlock or password reset never revives an account the
// directory removed.
func TestDirRemovedUnlockRefused(t *testing.T) {
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.DirRemoved = map[string]bool{"bob": true}
	for _, c := range []struct{ typ, payload string }{
		{"user_unlock", `{"username":"bob"}`},
		{"user_password", `{"username":"bob","password":"a-long-password-1"}`},
	} {
		if _, err := a.userCommand(c.typ, c.payload); err == nil || !strings.Contains(err.Error(), "removed from the directory") {
			t.Errorf("%s: %v", c.typ, err)
		}
	}
}

// A confirmation counts only for the email it was made for: after a remap
// (also one that lands while a flow runs or while the login item is off)
// the previous holder's confirmation is gone. Records from before the
// email was stored still count.
func TestSSOConfirmationBoundToEmail(t *testing.T) {
	at := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	var m map[string]ssoRecord
	if err := json.Unmarshal([]byte(`{"alice":{"at":"2026-05-01T12:00:00Z","email":"old@corp"},"bob":"2026-05-01T12:00:00Z"}`), &m); err != nil {
		t.Fatal(err)
	}
	got := ssoConfirmed(m, map[string]string{"alice": "new@corp", "bob": "bob@corp"})
	if _, ok := got["alice"]; ok || !got["bob"].Equal(at) {
		t.Fatalf("remapped alice kept or legacy bob dropped: %v", got)
	}
	if got := ssoConfirmed(m, map[string]string{"alice": "old@corp"}); !got["alice"].Equal(at) {
		t.Fatalf("same mapping: %v", got)
	}
}
