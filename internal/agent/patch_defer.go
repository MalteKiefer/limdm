package agent

import (
	"fmt"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// deferredPrefix starts the detail of a run that did not start or stopped
// at once for a passing reason (battery, metered connection, another
// package manager's lock): no problem, another try deferredRetry later in
// the window.
const deferredPrefix = "deferred: "

var deferredRetry = 15 * time.Minute

// uuDeferral tells why unattended-upgrade stopped before installing:
// on battery (Unattended-Upgrade::OnlyOnACPower), on a metered connection
// (Skip-Updates-On-Metered-Connections) or without apt's lock. Empty for
// any other end.
func uuDeferral(out string) string {
	switch {
	case strings.Contains(out, "System is on battery power"):
		return "on battery power"
	case strings.Contains(out, "System is on metered connection"):
		return "on a metered connection"
	case strings.Contains(out, "Lock could not be acquired"), strings.Contains(out, "Cache lock can not be acquired"):
		return "another package manager holds the lock"
	}
	return ""
}

// onBattery reports whether the device runs on battery: on_ac_power
// (powermgmt-base) exits 1 then, 0 on AC and 255 when it cannot tell
// (servers without power supply information).
func onBattery() bool {
	if !hasCmd("on_ac_power") {
		return false
	}
	_, err := run(10*time.Second, "on_ac_power")
	return exitCode(err) == 1
}

// securityLeft lists the security updates still pending (a fresh list:
// every upgrade drops the cached one).
func (h *host) securityLeft() []string {
	list, err := h.pendingList()
	if err != nil {
		return nil
	}
	var left []string
	for _, p := range list {
		if p.Security && !p.Patch && p.Source != api.SourceFlatpak {
			left = append(left, p.Name)
		}
	}
	return left
}

// securityLeftDetail is the run detail for security updates a run left.
func securityLeftDetail(left []string) string {
	names := left
	if len(names) > 10 {
		names = names[:10]
	}
	more := ""
	if len(left) > len(names) {
		more = fmt.Sprintf(" and %d more", len(left)-len(names))
	}
	return fmt.Sprintf("%d security updates still pending after the run (skipped by the local unattended-upgrades configuration, kept back or held): %s%s",
		len(left), strings.Join(names, " "), more)
}
