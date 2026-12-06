package server

import (
	"net/http"
	"testing"
)

// A device over its limit gets 429 with Retry-After (the agent backs off
// for it); other devices are not affected.
func TestDeviceLimitRetryAfter(t *testing.T) {
	s := &Server{}
	h := s.deviceLimit(2, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	for range 2 {
		if w := agentCall(h, "d1", "/api/v1/poll", nil); w.Code != http.StatusOK {
			t.Fatalf("within the limit: %d", w.Code)
		}
	}
	w := agentCall(h, "d1", "/api/v1/poll", nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("over the limit: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := agentCall(h, "d2", "/api/v1/poll", nil); w.Code != http.StatusOK {
		t.Fatalf("other device: %d", w.Code)
	}
}

// A named limit counts every path of the route together: icons by ID (R-MIG-5).
func TestDeviceLimitNamed(t *testing.T) {
	s := &Server{}
	h := s.deviceLimitAs("icons", 2, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, p := range []string{"/api/v1/catalog/icons/a", "/api/v1/catalog/icons/b"} {
		if w := agentCall(h, "d1", p, nil); w.Code != http.StatusOK {
			t.Fatalf("within the limit: %d", w.Code)
		}
	}
	if w := agentCall(h, "d1", "/api/v1/catalog/icons/c", nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("a third icon: %d", w.Code)
	}
}
