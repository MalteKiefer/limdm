package agent

import (
	"errors"
	"testing"
)

// The check in must never wait for the mirrors: without a list the
// snapshot starts the collection in the background and returns at once.
func TestPendingSnapshotDoesNotWait(t *testing.T) {
	h := &host{}
	list, err := h.pendingSnapshot()
	if list != nil || !errors.Is(err, errPendingCollecting) {
		t.Fatalf("got %v, %v", list, err)
	}
	h.pendMu.Lock()
	busy := h.pendBusy
	h.pendMu.Unlock()
	if !busy {
		t.Fatal("no background collection started")
	}
}
