package agent

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// The state directory does not exist on a test machine: markers count as
// saved. The apt lists of the test machine say nothing about the stubs.
func init() {
	saveMarker = func(*Agent) error { return nil }
	aptListsPartial = "/nonexistent/apt/lists/partial"
}

// After a restart a recent refresh by anyone counts: no apt-get update.
func TestAptUpdateSeedsFromLists(t *testing.T) {
	calls := fwStubs(t, "", "apt-get")
	old := aptListsPartial
	t.Cleanup(func() { aptListsPartial = old })
	aptListsPartial = t.TempDir()
	ago := time.Now().Add(-time.Minute)
	if err := os.Chtimes(aptListsPartial, ago, ago); err != nil {
		t.Fatal(err)
	}
	h := &host{family: "debian"}
	if err := h.aptUpdate(); err != nil || h.aptUpdated.IsZero() {
		t.Fatal(err, h.aptUpdated)
	}
	if got := calls(); len(got) != 0 {
		t.Errorf("refreshed lists after a restart: %v", got)
	}
}

// A command that must not run twice is refused when its marker cannot be saved.
func TestCommandRefusedWithoutSavedMarker(t *testing.T) {
	saveMarker = func(*Agent) error { return errors.New("read-only file system") }
	t.Cleanup(func() { saveMarker = func(*Agent) error { return nil } })
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.runCommands([]api.Command{{ID: 1, Type: "reboot", Payload: "0", CreatedAt: time.Now()}})
	if len(a.state.Results) != 1 || a.state.Results[0].OK || !strings.Contains(a.state.Results[0].Output, "not persisted") {
		t.Fatalf("results %+v", a.state.Results)
	}
	if !replayUnsafe("script") || replayUnsafe("lock") || replayUnsafe("wipe") {
		t.Error("replayUnsafe")
	}
}

// A clock behind the last contact right after boot, before time sync,
// is a reset RTC: no offline lock yet.
func TestOfflineLockBootGrace(t *testing.T) {
	old := bootGrace
	t.Cleanup(func() { bootGrace = old })
	bootGrace = func() bool { return true }
	later := time.Now().Add(48 * time.Hour)
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), pol: api.Policy{OfflineLockHours: 1},
		state: State{LastContact: later, ClockSeen: later}}
	a.enforceOffline(false)
	if a.state.OfflineLocked || !a.state.ClockSeen.Equal(later) {
		t.Errorf("locked during the boot grace: %+v", a.state)
	}
}

// Run times recorded with a clock ahead are reset, real ones stay.
func TestClampFutureTimes(t *testing.T) {
	now := time.Now()
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), state: State{
		LastUpdateRun: now.Add(400 * 24 * time.Hour), RebootSince: now.Add(-time.Hour),
		UpdateRuns: map[string]api.UpdateRun{"os": {At: now.Add(48 * time.Hour)}, "flatpak": {At: now.Add(-time.Hour)}}}}
	a.clampFutureTimes(now)
	if !a.state.LastUpdateRun.IsZero() || !a.state.UpdateRuns["os"].At.IsZero() || a.state.UpdateRuns["flatpak"].At.IsZero() || a.state.RebootSince.IsZero() {
		t.Fatalf("%+v", a.state)
	}
	if len(a.state.Events) != 2 {
		t.Errorf("events %v", a.state.Events)
	}
}

func TestStorageProblems(t *testing.T) {
	old := statfs
	t.Cleanup(func() { statfs = old })
	statfs = func(p string) (uint64, uint64, error) {
		switch p {
		case "/boot":
			return 100 << 20, 2 << 30, nil // under the 150 MiB floor
		case "/var":
			return 1 << 30, 100 << 30, nil // 1 percent
		}
		return 50 << 30, 100 << 30, nil
	}
	mounts := "/dev/sda2 / ext4 rw,relatime 0 0\n/dev/sda1 /boot ext4 rw 0 0\n/dev/sda1 /boot ext4 ro 0 0\n/dev/sda3 /var xfs rw 0 0\n/dev/sda4 /boot/efi vfat rw 0 0\n"
	got := strings.Join(storageProblems(mounts, false), "; ")
	if got != "/var has 1024 MiB free of 102400 MiB; /boot is mounted read only" {
		t.Errorf("%q", got)
	}
	if got := storageProblems("/dev/sda2 / ext4 ro 0 0\n", true); len(got) != 0 {
		t.Errorf("ostree: %v", got)
	}
	if got := storageProblems("/dev/sda2 / ext4 ro 0 0\n", false); len(got) != 1 {
		t.Errorf("read only root: %v", got)
	}
}

// A failed install of missing tools is tried again after an hour, not a day.
func TestDependenciesRetryAfterFailure(t *testing.T) {
	fwStubs(t, `"apt-get "*) exit 100;;`, "apt-get")
	old := depsChecked
	t.Cleanup(func() { depsChecked = old })
	depsChecked = time.Time{}
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian"}}
	a.ensureDependencies()
	if d := time.Since(depsChecked); d < 22*time.Hour || d > 24*time.Hour {
		t.Errorf("next try in %v", 24*time.Hour-d)
	}
}

// A panicking command is answered as failed instead of ending the agent.
func TestRunSafe(t *testing.T) {
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	r := a.runSafe(func(api.Command) api.CommandResult { panic("boom") }, api.Command{ID: 7, Type: "lock"})
	if r.ID != 7 || r.OK || !strings.Contains(r.Output, "internal error in command lock") || len(a.state.Events) != 1 {
		t.Fatalf("%+v %v", r, a.state.Events)
	}
}

// An entry larger than the read window must not stall the cursor.
func TestReadJournalHugeEntry(t *testing.T) {
	old := runLogCmd
	t.Cleanup(func() { runLogCmd = old })
	var calls [][]string
	runLogCmd = func(name string, args []string, max int) ([]byte, []byte, error) {
		calls = append(calls, args)
		if slices.Contains(args, "--all") {
			return []byte(`{"__CURSOR":"s=1;i=2","MESSAGE":"` + strings.Repeat("x", max)), nil, nil
		}
		return []byte(`{"__CURSOR":"s=1;i=2","PRIORITY":"6","_UID":"1000","_COMM":"logger"}` + "\n" + `{"__CURSOR":"s=1;i=3"}` + "\n"), nil, nil
	}
	lines, cur, err := readJournal("s=1;i=1", nil, 6)
	if err != nil || cur != "s=1;i=2" || len(lines) != 1 {
		t.Fatalf("%v %q %+v", err, cur, lines)
	}
	if !strings.Contains(lines[0].Message, "skipped (uid 1000, comm logger)") || lines[0].Priority != 4 {
		t.Errorf("stub %+v", lines[0])
	}
	if len(calls) != 2 || slices.Contains(calls[1], "--all") || strings.Contains(strings.Join(calls[1], " "), "MESSAGE") {
		t.Errorf("calls %v", calls)
	}
}
