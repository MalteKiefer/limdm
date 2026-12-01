package agent

import (
	"context"
	"net"
	"os"
	"strconv"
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

// heartbeat turns the watchdog on and pings it while the agent works.
func heartbeat(ctx context.Context) {
	if os.Getenv("NOTIFY_SOCKET") == "" {
		return
	}
	_ = sdNotify("WATCHDOG=1\nWATCHDOG_USEC=" + strconv.FormatInt(heartbeatTimeout.Microseconds(), 10))
	t := time.NewTicker(heartbeatTimeout / 3)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if cycleHealthy(cycleStart.Load()) {
			_ = sdNotify("WATCHDOG=1")
		}
	}
}
