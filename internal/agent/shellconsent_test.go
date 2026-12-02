package agent

import (
	"slices"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestShellConsentMode(t *testing.T) {
	for _, c := range []struct {
		mode     string
		optional bool
		want     string
	}{
		{"", false, "user"}, {"user", true, "user"}, {"always", false, "always"},
		{"never", false, "user"}, // the server settings keep consent mandatory
		{"never", true, "never"}, {"bogus", true, "user"},
	} {
		if got := api.ShellConsent(c.mode, c.optional); got != c.want {
			t.Errorf("ShellConsent(%q, %v) = %q, want %q", c.mode, c.optional, got, c.want)
		}
	}
}

func TestConsentTargets(t *testing.T) {
	alice := graphicalSession{id: "2", user: "alice", uid: "1000"}
	aliceLocked := graphicalSession{id: "3", user: "alice", uid: "1000", locked: true}
	bob := graphicalSession{id: "4", user: "bob", uid: "1001"}
	ids := func(s []graphicalSession) []string {
		var out []string
		for _, x := range s {
			out = append(out, x.id)
		}
		return out
	}
	for _, c := range []struct {
		name, mode, account string
		person              bool
		sessions            []graphicalSession
		ask                 []string
		refuse              string // substring
	}{
		{"own account asks only that user", "user", "alice", true, []graphicalSession{alice, bob}, []string{"2"}, ""},
		{"own account skips locked sessions", "user", "alice", true, []graphicalSession{alice, aliceLocked}, []string{"2"}, ""},
		{"own account all locked", "user", "alice", true, []graphicalSession{aliceLocked, bob}, nil, "locked"},
		{"own account not signed in", "user", "alice", true, []graphicalSession{bob}, nil, "not signed in"},
		{"headless server, user account", "user", "alice", true, nil, nil, "support account"},
		{"support account needs nothing by default", "user", "limdm-support", false, []graphicalSession{alice}, nil, ""},
		{"always asks everyone for root", "always", "root", false, []graphicalSession{alice, bob}, []string{"2", "4"}, ""},
		{"always without anybody signed in", "always", "root", false, nil, nil, ""},
		{"always but every screen locked", "always", "root", false, []graphicalSession{aliceLocked}, nil, "locked"},
		{"never", "never", "alice", true, nil, nil, ""},
	} {
		ask, refuse := consentTargets(c.mode, c.account, c.person, c.sessions)
		if !slices.Equal(ids(ask), c.ask) {
			t.Errorf("%s: ask %v, want %v", c.name, ids(ask), c.ask)
		}
		if (c.refuse == "") != (refuse == "") || !strings.Contains(refuse, c.refuse) {
			t.Errorf("%s: refuse %q, want %q", c.name, refuse, c.refuse)
		}
	}
}

func TestConsentHub(t *testing.T) {
	var h consentHub
	tok, req := h.add([]string{"1000"})
	if h.answer(tok, "1001", true) {
		t.Fatal("a user who was not asked answered")
	}
	if h.answer("other", "1000", true) {
		t.Fatal("an unknown token was accepted")
	}
	if !h.answer(tok, "1000", false) || !h.answer(tok, "1000", true) {
		t.Fatal("the asked user could not answer")
	}
	if <-req.answer {
		t.Fatal("the second answer replaced the first")
	}
	h.remove(tok)
	if h.answer(tok, "1000", true) {
		t.Fatal("a closed request was answered")
	}
	if !slices.Contains(desktopChangingOps, "shell-consent") {
		t.Fatal("shell-consent must be refused from remote sessions")
	}
	// the person at the screen answers while an SSH login of the same user exists
	if remoteRequest("0::/user.slice/user-1000.slice/user@1000.service/app.slice/limdm-shell-consent-1.service", "shell-consent", true, true) {
		t.Fatal("an SSH session of the user blocked the answer from the desktop")
	}
}
