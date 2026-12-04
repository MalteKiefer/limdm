package agent

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// A session counts only by the sd-login rule: below user-<uid>.slice the
// first unit is session-<id>.scope, and logind's record of that scope
// belongs to the same uid. A scope a user names session-2.scope inside
// their own service manager borrows nobody's seat session (M56).
func TestSessionScopeSdLogin(t *testing.T) {
	for l, want := range map[string][2]string{
		"0::/user.slice/user-1000.slice/session-2.scope":                             {"2", "1000"},
		"1:name=systemd:/user.slice/user-1000.slice/session-c1.scope":                {"c1", "1000"},
		"0::/user.slice/user-1001.slice/user@1001.service/app.slice/session-2.scope": {},
		"0::/user.slice/user-1001.slice/user@1001.service/session-2.scope":           {},
		"0::/user.slice/user-1001.slice/user@1001.service/init.scope":                {},
		"0::/system.slice/ssh.service/session-2.scope":                               {},
		"0::/session-2.scope": {}, // no user slice
		"0::/user.slice/user-1000.slice/session-2.scope/../x": {"2", "1000"},
		"0::/user.slice/user-x.slice/session-2.scope":         {},
		"0::/user.slice/user-1000.slice/session-2.service":    {},
		"0::/user.slice/user-1000.slice/session-a/b.scope":    {},
		"session-2.scope": {},
		"0::/user.slice/user-1000.slice/session-" + string(make([]byte, 40)) + ".scope": {},
	} {
		id, uid := sessionScope(l)
		if [2]string{id, uid} != want {
			t.Errorf("%q: %q %q, want %q", l, id, uid, want)
		}
	}

	sessionsDir = t.TempDir()
	defer func() { sessionsDir = "/run/systemd/sessions" }()
	_ = os.WriteFile(sessionsDir+"/2", []byte("UID=1000\nUSER=admin\nSEAT=seat0\nREMOTE=0\nTYPE=wayland\nSCOPE=session-2.scope\n"), 0o644)
	_ = os.WriteFile(sessionsDir+"/5", []byte("UID=1001\nSEAT=seat0\nREMOTE=0\nSCOPE=session-6.scope\n"), 0o644)
	const (
		seat     = "0::/user.slice/user-1000.slice/session-2.scope\n"
		spoofed  = "0::/user.slice/user-1001.slice/user@1001.service/app.slice/session-2.scope\n"
		otherUID = "0::/user.slice/user-1001.slice/session-2.scope\n"
		badScope = "0::/user.slice/user-1001.slice/session-5.scope\n"
	)
	if s := logindSession(seat); s == nil || s["SEAT"] != "seat0" {
		t.Fatalf("real seat session: %v", s)
	}
	for _, cg := range []string{spoofed, otherUID, badScope} {
		if s := logindSession(cg); s != nil {
			t.Errorf("%q: session %v", cg, s)
		}
		// the root PAM hook: polkit runs the SSO flow only in a seat session
		if localService("polkit-1", "", "", cg) {
			t.Errorf("%q: polkit device flow allowed", cg)
		}
	}
	if !localService("polkit-1", "", "", seat) || remotePeer(seat, true) {
		t.Error("the real seat session must stay local")
	}
	// outside a session the user manager rules hold (desktop socket peers)
	if !remotePeer(spoofed, true) {
		t.Error("spoofed scope with an SSH session counts as local")
	}
}

// Directory accounts are people: the consent of the person at the screen
// is asked, and a name unfit for a command line fails closed instead of
// skipping the dialog (M57).
func TestPersonWithoutNameRule(t *testing.T) {
	for _, n := range []string{"alice@corp.example", "Bob", "anna"} {
		if !(loginSession{UID: "1001", User: n, Class: "user", State: "active"}).person() {
			t.Errorf("%s is no person", n)
		}
		if err := argvUser(n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	if (loginSession{UID: "1001", User: "x", Class: "greeter", State: "active"}).person() ||
		(loginSession{UID: "999", User: "x", Class: "user", State: "active"}).person() ||
		(loginSession{UID: "1001", User: "x", Class: "user", State: "closing"}).person() {
		t.Error("greeter, system uid or closing session counts as a person")
	}
	for _, n := range []string{"", "-rf", "a b", "a/b", "a:b", "a\nb", ".x", `CORP\alice`} {
		if argvUser(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
	odd := graphicalSession{id: "4", user: "CORP alice", uid: "1001", kind: "wayland"}
	if ask, refuse := consentTargets("always", supportUser, false, []graphicalSession{odd}); len(ask) != 1 || refuse != "" {
		t.Fatalf("always: ask %v, refuse %q", ask, refuse)
	}
	if runInManager(odd.user, "u", nil, 0, "/bin/true") == nil {
		t.Error("runInManager ran for an unfit name")
	}
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := a.askShellConsent(context.Background(), []graphicalSession{odd}, "it@example.com", supportUser, 10); err == nil {
		t.Fatal("shell opened although the dialog could not be shown")
	}
}

// Helpdesk user commands and shells refuse accounts polkit makes admins,
// not only those privileged() names (M58).
func TestRootRoutePolkit(t *testing.T) {
	u := &user.User{Username: "limdm-test-nobody-4242", Uid: "4242", Gid: "4242"}
	if why := rootRoute(u, func(string) bool { return false }); why != "" {
		t.Fatalf("plain account: %q", why)
	}
	if why := rootRoute(u, func(a string) bool { return a == "org.freedesktop.policykit.exec" }); why == "" {
		t.Fatal("polkit root grant ignored")
	}
}

// The desktop info op shows the details of the accounts checks (names
// from /etc/shadow and sudoers) only to root (M59).
func TestInfoHidesAccountDetails(t *testing.T) {
	d := &desktopServer{a: &Agent{}, queued: map[string]bool{}, inflight: map[string]bool{}, failures: map[string][]time.Time{}}
	list := []DesktopCheck{{ID: "accounts.uid0", Status: "fail", Detail: "toor has uid 0"}, {ID: "fs.tmp", Status: "fail", Detail: "/tmp"}}
	d.info.Store(&desktopInfo{Status: DesktopStatus{CheckList: list}})
	got := d.serve(1000, DesktopRequest{Op: "info"}).Status.CheckList
	if got[0].Detail != "" || got[1].Detail != "/tmp" || got[0].Status != "fail" {
		t.Fatalf("user: %+v", got)
	}
	if root := d.serve(0, DesktopRequest{Op: "info"}).Status.CheckList; root[0].Detail != "toor has uid 0" {
		t.Fatalf("root: %+v", root)
	}
	if list[0].Detail == "" {
		t.Fatal("published info changed")
	}
}

// Wrong escrow passphrases count per user over all volumes and survive a
// restart of the agent (M60); other users keep their own budget.
func TestEscrowBrakePersists(t *testing.T) {
	escrowTriesFile = filepath.Join(t.TempDir(), "escrow-attempts.json")
	defer func() { escrowTriesFile = stateDir + "/escrow-attempts.json" }()
	d := &desktopServer{a: &Agent{}}
	for range 5 {
		d.recordFailure("1001")
	}
	restarted := &desktopServer{a: &Agent{}}
	if restarted.allowAttempt("1001") {
		t.Fatal("a restart reset the brake")
	}
	restarted.info.Store(&desktopInfo{Need: []luksVolume{{"/dev/sdb1", "u2"}}})
	if r := restarted.serve(1001, DesktopRequest{Op: "escrow", UUID: "u2", Passphrase: "x"}); r.Error != "too many attempts, try again later" {
		t.Fatalf("another volume escapes the brake: %+v", r)
	}
	if !restarted.allowAttempt("1000") {
		t.Fatal("one user's wrong guesses lock out another user")
	}
	info, err := os.Stat(escrowTriesFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("attempts file: %v %v", info, err)
	}
}

// App request names lose control characters before other users' terminals
// print them (M61).
func TestAppRequestNamePrintable(t *testing.T) {
	a := &Agent{kick: make(chan struct{}, 1)}
	if r := a.requestNewApp(api.AppRequest{Flatpak: "org.example.App", Name: "\x1b]0;pwn\x07Evil\nApp\u009b"}); !r.OK {
		t.Fatalf("request: %+v", r)
	}
	if n := a.state.AppRequests[0].Name; n != "]0;pwnEvilApp" {
		t.Fatalf("name %q", n)
	}
}

// A new enrollment starts from the default declarations, not the old
// tenant's (M44).
func TestEnrollmentForgetsDeclarations(t *testing.T) {
	st := State{Declarations: []api.Declaration{{Identifier: "wifi", Type: "wifi"}}, DeclToken: "old"}
	st.resetEnrollment()
	if st.Declarations != nil || st.DeclToken != "" {
		t.Fatalf("kept: %+v %q", st.Declarations, st.DeclToken)
	}
	for _, k := range []string{"declarations", "declarations_token"} {
		if !slices.Contains(enrollmentKeys, k) {
			t.Errorf("%s missing in enrollmentKeys", k)
		}
	}
}
