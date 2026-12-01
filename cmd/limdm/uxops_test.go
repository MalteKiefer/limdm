package main

import (
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/agent"
)

// limdm recovery-key refuses a remote session before the passphrase prompt,
// info points to the device itself there, and hides the declaration token.
func TestRecoveryKeyRemoteAndInfo(t *testing.T) {
	reqs := fakeAgent(t, func(r agent.DesktopRequest) agent.DesktopResponse {
		return agent.DesktopResponse{Remote: true, Need: []agent.DesktopVolume{{Device: "/dev/sda3", UUID: "u1"}},
			Status: &agent.DesktopStatus{DeclToken: "secret-token", Privacy: agent.DesktopPrivacy{RemoteShell: true}}}
	})
	t.Cleanup(func() { lang = "en" })
	lang = "en"
	if err := run("recovery-key", nil); err == nil || !strings.Contains(err.Error(), "remote session") {
		t.Fatalf("recovery-key over SSH: %v", err)
	}
	for _, r := range *reqs {
		if r.Op == "escrow" {
			t.Fatal("escrow sent from a remote session")
		}
	}
	out := stdout(t, func() error { return run("info", nil) })
	if strings.Contains(out, "secret-token") || !strings.Contains(out, "at the device itself") || !strings.Contains(out, "limdm privacy") {
		t.Fatalf("info: %q", out)
	}
	if err := run("log", []string{"-n", "abc"}); err == nil || err.Error() != "usage: limdm log [-n 50]" {
		t.Fatalf("log -n abc: %v", err)
	}
}

func TestMessages(t *testing.T) {
	fakeAgent(t, func(r agent.DesktopRequest) agent.DesktopResponse {
		if !r.Messages {
			return agent.DesktopResponse{Status: &agent.DesktopStatus{}}
		}
		return agent.DesktopResponse{Status: &agent.DesktopStatus{}, Messages: []agent.DesktopMessage{{Text: "Reboot tonight\nplease", At: time.Now()}}}
	})
	t.Cleanup(func() { lang = "en" })
	lang = "en"
	if out := stdout(t, func() error { return run("messages", nil) }); !strings.Contains(out, "Message from IT\n  Reboot tonight\n  please") {
		t.Fatalf("messages: %q", out)
	}
	if out := stdout(t, func() error { return run("info", nil) }); !strings.Contains(out, "1 message (limdm messages)") {
		t.Fatalf("info: %q", out)
	}
}

func TestPrivacy(t *testing.T) {
	fakeAgent(t, func(agent.DesktopRequest) agent.DesktopResponse {
		return agent.DesktopResponse{Status: &agent.DesktopStatus{Privacy: agent.DesktopPrivacy{
			LoggedInUsers: true, Logs: true, LogJournal: true, LogFiles: []string{"/var/log/app.log"}, CustomChecks: 2, RemoteShell: true}}}
	})
	t.Cleanup(func() { lang = "en" })
	lang = "en"
	out := strings.Join(strings.Fields(stdout(t, func() error { return run("privacy", nil) })), " ")
	for _, want := range []string{"Signed in users reported", "IP addresses not reported", "system journal, log files: /var/log/app.log",
		"not shipped, only security lines", "Custom checks 2", "Remote support shell allowed", "always possible"} {
		if !strings.Contains(out, want) {
			t.Errorf("privacy lacks %q:\n%s", want, out)
		}
	}
	lang = "de"
	if out := stdout(t, func() error { return run("privacy", nil) }); !strings.Contains(out, "Was die IT sieht") {
		t.Fatalf("privacy de: %q", out)
	}
}
