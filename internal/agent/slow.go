package agent

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Scripts (up to 240 minutes) and OS updates run for a long time. A worker
// runs them one at a time next to the check in, so check ins, compliance
// and a lock, lost or wipe sent meanwhile do not wait behind them.
type slowRunner struct {
	mu      sync.Mutex
	q       chan api.Command
	pending map[int64]bool // queued or running
	done    []slowResult
}

type slowResult struct {
	typ string
	r   api.CommandResult
	at  time.Time // when it finished
}

// slowCommand reports whether a command type runs on the worker.
func slowCommand(typ string) bool { return typ == "script" || typ == "update" }

// startSlow starts the worker; without it (tests) slow commands run inline.
func (a *Agent) startSlow(ctx context.Context) {
	a.slow.mu.Lock()
	a.slow.q = make(chan api.Command, 32)
	a.slow.pending = map[int64]bool{}
	q := a.slow.q
	a.slow.mu.Unlock()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case c := <-q:
				r := a.execute(c)
				a.slow.mu.Lock()
				delete(a.slow.pending, c.ID)
				a.slow.done = append(a.slow.done, slowResult{c.Type, r, time.Now().Round(0)})
				a.slow.mu.Unlock()
				a.kickCheckin()
			}
		}
	}()
}

// enqueue hands c to the worker; false without a worker or with a full
// queue, then the caller runs it itself.
func (s *slowRunner) enqueue(c api.Command) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.q == nil {
		return false
	}
	select {
	case s.q <- c:
		s.pending[c.ID] = true
		return true
	default:
		return false
	}
}

// busy reports whether the command is queued, running, or finished with
// its result not yet in the state.
func (s *slowRunner) busy(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending[id] || slices.ContainsFunc(s.done, func(d slowResult) bool { return d.r.ID == id })
}

// takeSlowResults moves the finished results into the state, on the cycle's
// goroutine, which owns the state.
func (a *Agent) takeSlowResults() {
	a.slow.mu.Lock()
	done := a.slow.done
	a.slow.done = nil
	a.slow.mu.Unlock()
	for _, d := range done {
		a.recordResult(d.typ, d.r, d.at)
	}
}

// recordResult queues a command result for the server.
func (a *Agent) recordResult(typ string, r api.CommandResult, at time.Time) {
	a.state.Results = append(a.state.Results, r)
	if typ == "update" && r.OK {
		a.evMu.Lock() // the maintenance goroutine writes it too
		a.state.LastUpdateRun = at
		a.evMu.Unlock()
	}
}
