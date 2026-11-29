package agent

import (
	"errors"
	"os/user"
	"testing"
	"time"
)

// A screen locker running as the user hands the flow to the agent and
// unlocks only on a confirmation newer than its request.
func TestPAMAuthViaAgent(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	defer func(f func(DesktopRequest) (DesktopResponse, error), p time.Duration) { desktopCall, pamPoll = f, p }(desktopCall, pamPoll)
	pamPoll = time.Millisecond
	fresh, stale := time.Now(), time.Now().Add(-time.Hour)
	for _, c := range []struct {
		name  string
		start DesktopResponse
		poll  DesktopResponse
		err   error
		want  int
	}{
		{"confirmed", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true, URI: "u", Code: "c"}}, DesktopResponse{OK: true, SSO: &SSOStatus{Confirmed: &fresh}}, nil, 0},
		{"old confirmation", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true}}, DesktopResponse{OK: true, SSO: &SSOStatus{Confirmed: &stale}}, nil, 1},
		{"failed", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true}}, DesktopResponse{OK: true, SSO: &SSOStatus{Error: "not confirmed", Confirmed: &fresh}}, nil, 1},
		{"no flow needed", DesktopResponse{OK: true}, DesktopResponse{}, nil, 1},
		{"refused", DesktopResponse{Error: offlineText, SSO: &SSOStatus{}}, DesktopResponse{}, nil, 1},
		{"agent down", DesktopResponse{}, DesktopResponse{}, errors.New("no socket"), 1},
	} {
		desktopCall = func(req DesktopRequest) (DesktopResponse, error) {
			if req.Op == "pam-auth" {
				return c.start, c.err
			}
			return c.poll, nil
		}
		if got := pamAuthViaAgent("en", me.Username, "pw"); got != c.want {
			t.Errorf("%s: %d", c.name, got)
		}
	}
	if pamAuthViaAgent("en", me.Username+"x", "pw") != 1 {
		t.Error("another user unlocked")
	}
}
