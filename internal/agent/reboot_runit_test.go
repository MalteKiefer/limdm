package agent

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// On runit the agent keeps the reboot time: elogind's empty schedule is no
// cancel, the reboot runs once due, and a time missed while the device
// slept is announced again instead of rebooting without notice.
func TestRunitRebootDue(t *testing.T) {
	var shut []string
	oldRunit, oldNow, oldSched, oldPower := isRunit, runitShutdownNow, shutdownScheduled, runitPowerFile
	t.Cleanup(func() {
		isRunit, runitShutdownNow, shutdownScheduled, runitPowerFile = oldRunit, oldNow, oldSched, oldPower
	})
	isRunit = func() bool { return true }
	runitShutdownNow = func(flag, _ string) error { shut = append(shut, flag); return nil }
	shutdownScheduled = func() (string, time.Time, bool) { return "", time.Time{}, true } // elogind on Void
	runitPowerFile = filepath.Join(t.TempDir(), "power-pending.json")

	if err := shutdownIn(5); err != nil {
		t.Fatal(err)
	}
	a := &Agent{log: slog.New(slog.DiscardHandler)}
	a.polView.Store(&api.Policy{Updates: api.Updates{Reboot: true, RebootDefer: api.RebootDefer{NoticeMinutes: 5}}})
	now := time.Now().Round(0)
	at := now.Add(5 * time.Minute)
	a.state.RebootPlanned, a.state.RebootAt = now, at
	for m := range 5 {
		a.guardScheduledReboot(now.Add(time.Duration(m) * time.Minute))
	}
	if len(shut) != 0 || !a.state.RebootAt.Equal(at) {
		t.Fatalf("before the time: %v %v", shut, a.state.RebootAt)
	}
	a.guardScheduledReboot(at.Add(40 * time.Second))
	if len(shut) != 1 || shut[0] != "-r" {
		t.Fatalf("due: %v", shut)
	}
	resumed := at.Add(time.Hour) // slept through it
	a.guardScheduledReboot(resumed)
	if len(shut) != 1 || !a.state.RebootAt.Equal(resumed.Add(5*time.Minute)) {
		t.Fatalf("missed: %v %v", shut, a.state.RebootAt)
	}

	// an administrator's delayed shutdown waits for its time, also across
	// an agent restart (the file)
	if err := scheduleRunitPower("-h", "now", now, now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	shut = nil
	a.runitPowerDue(now.Add(9 * time.Minute))
	if len(shut) != 0 {
		t.Fatalf("power early: %v", shut)
	}
	a.runitPowerDue(now.Add(3 * time.Hour))
	if len(shut) != 1 || shut[0] != "-h" {
		t.Fatalf("power due: %v", shut)
	}
	_ = os.WriteFile(runitPowerFile, []byte(`{"flag":"-x"}`), 0o600)
	a.runitPowerDue(now.Add(3 * time.Hour))
	if len(shut) != 1 || exists(runitPowerFile) {
		t.Fatalf("invalid entry: %v", shut)
	}
}
