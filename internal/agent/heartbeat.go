package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Heartbeat for the systemd watchdog. The agent turns it on itself with
// WATCHDOG_USEC (the unit only allows the notification with NotifyAccess=main),
// so a rolled back binary without the heartbeat is never killed. A frozen or
// stopped agent sends nothing and systemd restarts it after heartbeatTimeout;
// a cycle stuck longer than hungCycle stops the pings too.

const (
	heartbeatTimeout = 3 * time.Minute
	// ponytail: generous, a full cycle may wait for a long package install;
	// a cycle that legitimately runs longer gets killed and restarted
	hungCycle = 4 * time.Hour
)

// cycleStart is when the running cycle began, nil between cycles. time.Time
// keeps the monotonic clock, so a suspend in a cycle does not count.
var cycleStart atomic.Pointer[time.Time]

// trackCycle marks a cycle as running; call the result when it ends.
func trackCycle() func() {
	now := time.Now()
	cycleStart.Store(&now)
	return func() { cycleStart.Store(nil) }
}

// A cycle that runs longer than slowCycle is noted with the agent functions
// it waits in (slowCycleFile), and reported as an event when it ends or,
// after the watchdog restarted a hung agent, when the next cycle starts:
// otherwise the console only sees a device that stopped checking in.
const (
	slowCycle     = 30 * time.Minute
	slowCycleFile = stateDir + "/slow-cycle"
)

var slowMu sync.Mutex

// trackCycle is trackCycle with the slow cycle report.
func (a *Agent) trackCycle() func() {
	a.reportSlowCycle() // a cycle before a restart
	end := trackCycle()
	return func() {
		end()
		a.reportSlowCycle()
	}
}

func (a *Agent) reportSlowCycle() {
	slowMu.Lock()
	defer slowMu.Unlock()
	b, err := os.ReadFile(slowCycleFile)
	if err != nil {
		return
	}
	_ = os.Remove(slowCycleFile)
	if took, where, ok := strings.Cut(string(b), "\t"); ok {
		a.event("a check in cycle ran for %s, waiting in %s", took, where)
	}
}

// noteSlowCycle saves how long the running cycle has taken and where it
// waits, once it runs longer than slowCycle.
func noteSlowCycle(start *time.Time) {
	if start == nil || time.Since(*start) < slowCycle {
		return
	}
	buf := make([]byte, 1<<20)
	where := stackWhere(string(buf[:runtime.Stack(buf, true)]))
	slowMu.Lock()
	defer slowMu.Unlock()
	if cycleStart.Load() == start { // not ended meanwhile
		took := strconv.Itoa(int(time.Since(*start).Minutes())) + " min"
		_ = os.WriteFile(slowCycleFile, []byte(took+"\t"+where), 0o600)
	}
}

// stackWhere names the innermost agent functions of the cycle goroutine in
// a runtime.Stack dump of all goroutines.
func stackWhere(stack string) string {
	const pkg = "github.com/maltekiefer/limdm/internal/agent."
	for _, g := range strings.Split(stack, "\n\n") {
		if !strings.Contains(g, "\n"+pkg+"(*Agent).cycle(") {
			continue
		}
		var frames []string
		for _, l := range strings.Split(g, "\n") {
			fn, ok := strings.CutPrefix(l, pkg)
			if !ok {
				continue
			}
			if i := strings.LastIndexByte(fn, '('); i > 0 {
				fn = fn[:i]
			}
			if frames = append(frames, fn); len(frames) == 3 {
				break
			}
		}
		return strings.Join(frames, " < ")
	}
	return "unknown"
}

// cycleHealthy: no cycle runs, or it runs shorter than hungCycle.
func cycleHealthy(start *time.Time) bool {
	return start == nil || time.Since(*start) < hungCycle
}

// sdNotify sends a message to the service manager; a no-op outside systemd
// (OpenRC, a run by hand).
func sdNotify(msg string) error {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return nil
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_, err = c.Write([]byte(msg))
	return err
}

// heartbeatFile is the heartbeat on runit, which has no service watchdog:
// the agent touches it while it works, and the limdm-watchdog service kills
// an agent whose heartbeat went stale (runitHeartbeat), runsv restarts it.
var heartbeatFile = "/run/limdm/heartbeat"

func touchHeartbeat() {
	if os.MkdirAll(filepath.Dir(heartbeatFile), 0o755) != nil { //nolint:gosec // also the desktop socket directory, users reach it
		return
	}
	now := time.Now()
	if os.Chtimes(heartbeatFile, now, now) != nil {
		_ = os.WriteFile(heartbeatFile, nil, 0o600)
	}
}

// heartbeat turns the watchdog on and pings it while the agent works, and
// notes a slow cycle (also outside systemd, where sdNotify does nothing).
func heartbeat(ctx context.Context) {
	_ = sdNotify("WATCHDOG=1\nWATCHDOG_USEC=" + strconv.FormatInt(heartbeatTimeout.Microseconds(), 10))
	file := runit()
	if file {
		reportHeartbeatGap()
		touchHeartbeat()
	}
	t := time.NewTicker(heartbeatTimeout / 3)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		start := cycleStart.Load()
		noteSlowCycle(start)
		if cycleHealthy(start) {
			_ = sdNotify("WATCHDOG=1")
			if file {
				touchHeartbeat()
			}
		}
	}
}
