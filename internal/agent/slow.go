package agent

import (
	"context"
	"encoding/json"
	"maps"
	"os"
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
	started map[int64]bool // ever started, kept in slowStartedFile
}

// slowStartedFile lists the slow commands that started. The queue lives in
// memory only: after an agent restart a repeated command that never started
// runs now, one that started was killed with the agent (or its result was
// lost) and is reported as failed, not as done.
var slowStartedFile = stateDir + "/slow-started.json"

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
	a.slow.loadStarted()
	q := a.slow.q
	a.slow.mu.Unlock()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case c := <-q:
				r := a.runSafe(a.runSlow, c)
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

// runSlow runs a slow command and marks it started first.
func (a *Agent) runSlow(c api.Command) api.CommandResult {
	a.slow.markStarted(c.ID)
	return a.execute(c)
}

// slowRepeat handles a slow command the server repeats although it is in
// DoneCommands: true when it never started (it was queued when the agent
// stopped) and must run now; otherwise it reports it as interrupted.
func (a *Agent) slowRepeat(c api.Command) (rerun bool) {
	a.slow.mu.Lock()
	started := a.slow.started[c.ID]
	a.slow.mu.Unlock()
	if !started {
		return true
	}
	if !slices.ContainsFunc(a.state.Results, func(r api.CommandResult) bool { return r.ID == c.ID }) {
		r := api.CommandResult{ID: c.ID, Output: "interrupted: the agent restarted before the result was sent; send the command again if needed"}
		if c.Type == "script" {
			r.Script = &api.ScriptResult{CommandID: c.ID, ExitCode: -1}
		}
		a.state.Results = append(a.state.Results, r)
	}
	return false
}

// pruneStarted forgets started commands no longer in DoneCommands.
func (s *slowRunner) pruneStarted(keep func(int64) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.started)
	maps.DeleteFunc(s.started, func(id int64, _ bool) bool { return !keep(id) })
	if len(s.started) != n {
		s.saveStartedLocked()
	}
}

func (s *slowRunner) markStarted(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started == nil {
		s.started = map[int64]bool{}
	}
	s.started[id] = true
	s.saveStartedLocked()
}

func (s *slowRunner) loadStarted() {
	s.started = map[int64]bool{}
	var ids []int64
	if json.Unmarshal([]byte(readFile(slowStartedFile)), &ids) == nil {
		for _, id := range ids {
			s.started[id] = true
		}
	}
}

func (s *slowRunner) saveStartedLocked() {
	ids := slices.Sorted(maps.Keys(s.started))
	b, _ := json.Marshal(ids)
	if len(ids) == 0 {
		_ = os.Remove(slowStartedFile)
		return
	}
	_, _ = writeIfChanged(slowStartedFile, string(b), 0o600)
}

// interruptedResult answers a command that started before an agent restart
// and has no result in the state. Its result is saved as soon as it ends, so
// it was killed while it ran (watchdog, OOM, a crash). Only a reboot or a
// shutdown ends that way on purpose, and a wipe that wrote its marker did
// its work; anything else is reported as failed with an unknown state,
// never as done.
func interruptedResult(c api.Command) api.CommandResult {
	if c.Type == "reboot" || c.Type == "shutdown" || c.Type == "wipe" && exists(wipedFile) {
		return api.CommandResult{ID: c.ID, OK: true, Output: "executed; the device restarted before the result was sent"}
	}
	return api.CommandResult{ID: c.ID, Output: "interrupted: the agent restarted while the command ran, its state is unknown; send the command again if needed"}
}
