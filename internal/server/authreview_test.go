package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The idle window follows the person, not the console's background requests.
func TestLastActivity(t *testing.T) {
	now := time.Now()
	last := now.Add(-10 * time.Minute)
	req := func(path, idle string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if idle != "" {
			r.Header.Set(idleHeader, idle)
		}
		return r
	}
	if got := lastActivity(req("/api/v1/devices", ""), last, now); !got.Equal(now) {
		t.Errorf("a request without idle time is activity: %v", got)
	}
	if got := lastActivity(req("/api/v1/events/stream", ""), last, now); !got.Equal(last) {
		t.Errorf("the event stream slid the idle window: %v", got)
	}
	if got := lastActivity(req("/api/v1/devices", "300"), last, now); !got.Equal(now.Add(-5 * time.Minute)) {
		t.Errorf("idle 300 s: %v", got)
	}
	if got := lastActivity(req("/api/v1/devices", "3600"), last, now); !got.Equal(last) {
		t.Errorf("a long idle time moved the window back: %v", got)
	}
}

// HEAD is served by GET patterns and needs the same scope.
func TestRouteScopeHead(t *testing.T) {
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		r := httptest.NewRequest(m, "/api/v1/tokens", nil)
		r.Pattern = "GET /api/v1/tokens"
		if sc := routeScope(r, "audit"); sc != "admin" {
			t.Errorf("%s /api/v1/tokens needs %q", m, sc)
		}
	}
}
