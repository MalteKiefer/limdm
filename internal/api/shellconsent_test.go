package api

import "testing"

func TestRemoteShellConsentDeclaration(t *testing.T) {
	p, st := Compose([]Declaration{decl("a", TypeAgent, `{"checkin_seconds":300,"remote_shell":true,"remote_shell_consent":"always"}`)})
	if len(st) != 1 || !st[0].Valid || p.RemoteShellConsent != "always" {
		t.Fatalf("valid mode: %+v %+v", p.RemoteShellConsent, st)
	}
	_, st = Compose([]Declaration{decl("a", TypeAgent, `{"checkin_seconds":300,"remote_shell_consent":"sometimes"}`)})
	if len(st) != 1 || st[0].Valid {
		t.Fatalf("an unknown mode was accepted: %+v", st)
	}
}
