package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// An expired pending list is returned at once while a refresh runs in the
// background; without a list the caller waits.
func TestPendingListRefreshesInBackground(t *testing.T) {
	calls := fwStubs(t, `"apk version -l <") echo 'vim-9.2-r0 < 9.3-r0';;`, "apk")
	h := &host{family: "alpine"}
	h.pending = pendingCache{at: time.Now().Add(-2 * time.Hour).Round(0), list: []api.PendingUpdate{{Name: "old"}}}
	list, _ := h.pendingList()
	if len(list) != 1 || list[0].Name != "old" {
		t.Fatalf("expired list not returned at once: %+v", list)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		h.pendMu.Lock()
		busy, at := h.pendBusy, h.pending.at
		h.pendMu.Unlock()
		if !busy && time.Since(at) < time.Minute {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background refresh never stored")
		}
	}
	if list, _ := h.pendingList(); len(list) != 1 || list[0].Name != "vim" {
		t.Fatalf("refreshed list: %+v", list)
	}
	n := strings.Count(calls(), "apk update")
	h.resetPending()
	_, _ = h.pendingList()
	if strings.Count(calls(), "apk update") != n+1 {
		t.Fatal("no list after a reset: the caller fetches")
	}
}
