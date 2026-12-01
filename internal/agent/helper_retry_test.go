package agent

import "testing"

// A failed systemd-run start of the desktop helper is tried twice more
// before the direct start; without systemd-run it starts directly.
func TestHelperRetry(t *testing.T) {
	t.Cleanup(func() { delete(helperFails, "1000") })
	if helperRetry("1001", false) {
		t.Fatal("no systemd-run: direct start")
	}
	got := []bool{helperRetry("1000", true), helperRetry("1000", true), helperRetry("1000", true)}
	if !got[0] || !got[1] || got[2] {
		t.Fatalf("%v", got)
	}
}
