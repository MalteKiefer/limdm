package agent

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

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
