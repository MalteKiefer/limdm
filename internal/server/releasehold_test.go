package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The release hold is saved with the agents section within its limits, and
// fetchReleases leaves a release alone until the hold has passed.
func TestAgentReleaseHold(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, LocalLogin: true, AgentReleaseHold: true, AgentReleaseHoldMinutes: 10}})
	ctx := context.Background()
	root := session{Email: "admin@firma.de", Role: "admin", Super: true}

	if d := envSettings(Config{}); !d.AgentReleaseHold || d.AgentReleaseHoldMinutes != 10 {
		t.Fatalf("default hold: %v %d", d.AgentReleaseHold, d.AgentReleaseHoldMinutes)
	}
	for _, c := range []struct {
		on      bool
		minutes int
		ok      bool
		want    int
	}{
		{true, 0, false, 10},
		{true, maxReleaseHold + 1, false, 10},
		{true, maxReleaseHold, true, maxReleaseHold},
		{true, 60, true, 60},
		{false, 0, true, 60}, // off keeps the last valid length
	} {
		in := s.settings()
		in.AgentReleaseHold, in.AgentReleaseHoldMinutes = c.on, c.minutes
		_, err := s.saveSettings(ctx, root, "127.0.0.1", "agents", in)
		if got := s.settings(); (err == nil) != c.ok || got.AgentReleaseHoldMinutes != c.want || c.ok && got.AgentReleaseHold != c.on {
			t.Fatalf("save %v %d: err=%v got %v %d", c.on, c.minutes, err, got.AgentReleaseHold, got.AgentReleaseHoldMinutes)
		}
	}

	// GitHub lists one release published 30 minutes ago without assets:
	// held, it is skipped; fetched, it fails for the missing checksums
	published := time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339)
	old := releaseClient
	t.Cleanup(func() { releaseClient = old })
	releaseClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/repos/o/r/releases" {
			t.Errorf("unexpected request %s", r.URL)
		}
		b, _ := json.Marshal([]map[string]any{{"tag_name": "v9.9.9", "published_at": published}})
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(b))), Header: http.Header{}}, nil
	})}
	s.cfg.ReleaseRepo, s.cfg.ReleaseDir = "o/r", t.TempDir()
	set := s.settings()
	for _, c := range []struct {
		on      bool
		minutes int
		fetched bool
	}{
		{true, 60, false},
		{true, 20, true},
		{false, 60, true},
	} {
		set.AgentReleaseHold, set.AgentReleaseHoldMinutes = c.on, c.minutes
		s.rt.Store(&runtimeState{set: set})
		n, err := s.fetchReleases(ctx)
		if n != 0 || (err != nil) != c.fetched || c.fetched && !strings.Contains(err.Error(), "9.9.9") {
			t.Fatalf("hold %v %d: n=%d err=%v", c.on, c.minutes, n, err)
		}
	}
}
