package agent

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// After an agent restart a repeated slow command that never started runs,
// one that started is reported as interrupted (not as done), and a reboot
// keeps the "restarted" success.
func TestSlowRestart(t *testing.T) {
	slowStartedFile = t.TempDir() + "/slow-started.json"
	defer func() { slowStartedFile = stateDir + "/slow-started.json" }()
	now := time.Now()
	queued := api.Command{ID: 1, Type: "script", Payload: "echo hi", CreatedAt: now}
	killed := api.Command{ID: 2, Type: "script", Payload: "sleep 1", CreatedAt: now}
	reboot := api.Command{ID: 3, Type: "reboot", CreatedAt: now}
	// the agent before the restart recorded all three and started only 2
	(&slowRunner{}).markStarted(2)
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), kick: make(chan struct{}, 1)}
	a.state.DoneCommands = map[int64]time.Time{1: now, 2: now, 3: now}
	a.slow.loadStarted()
	a.runCommands([]api.Command{queued, killed, reboot})
	res := map[int64]api.CommandResult{}
	for _, r := range a.state.Results {
		res[r.ID] = r
	}
	if r := res[2]; r.OK || r.Script == nil || r.Script.ExitCode != -1 || !strings.HasPrefix(r.Output, "interrupted") {
		t.Errorf("interrupted script: %+v", r)
	}
	if !res[3].OK {
		t.Errorf("reboot: %+v", res[3])
	}
	if r, ok := res[1]; !ok || strings.HasPrefix(r.Output, "interrupted") {
		t.Errorf("the queued script must run now: %+v", r)
	}
	if !a.slow.started[1] {
		t.Error("the rerun is marked started")
	}
	// commands the server no longer repeats are forgotten
	delete(a.state.DoneCommands, 2)
	a.slow.pruneStarted(func(id int64) bool { _, ok := a.state.DoneCommands[id]; return ok })
	if a.slow.started[2] || readFile(slowStartedFile) != "[1]" {
		t.Errorf("prune: %v %q", a.slow.started, readFile(slowStartedFile))
	}
}

// Scripts and updates run on the worker: the cycle goes on, the repeated
// delivery is neither rerun nor answered as "restarted", and the result
// arrives with the next cycle.
func TestSlowCommands(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), kick: make(chan struct{}, 1)}
	a.startSlow(ctx)
	cmd := api.Command{ID: 9, Type: "script", Payload: "echo hi", CreatedAt: time.Now()}
	a.runCommands([]api.Command{cmd})
	if len(a.state.Results) != 0 || !a.slow.busy(9) {
		t.Fatalf("script must run on the worker: %+v", a.state.Results)
	}
	select {
	case <-a.kick:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not finish")
	}
	a.runCommands([]api.Command{cmd}) // the server repeats it until the result arrives
	if len(a.state.Results) != 0 {
		t.Fatalf("finished command answered twice: %+v", a.state.Results)
	}
	a.takeSlowResults()
	if len(a.state.Results) != 1 || a.state.Results[0].ID != 9 || a.state.Results[0].OK || a.slow.busy(9) {
		t.Fatalf("worker result: %+v", a.state.Results)
	}
	// other commands still run inline
	a.runCommands([]api.Command{{ID: 10, Type: "sync", CreatedAt: time.Now()}})
	if len(a.state.Results) != 2 || !a.state.Results[1].OK {
		t.Fatalf("sync: %+v", a.state.Results)
	}
}
