// Package packaging embeds the unit files and scripts of the agent package,
// so the agent can verify the copies installed on the device (tamper
// protection: a replaced ExecStart or watchdog script stops management).
package packaging

import _ "embed"

var (
	//go:embed limdm-agent.service
	AgentService string
	//go:embed limdm-watchdog.service
	WatchdogService string
	//go:embed limdm-watchdog.timer
	WatchdogTimer string
	//go:embed limdm-watchdog.sh
	WatchdogScript string
	//go:embed limdm-check-release.sh
	CheckReleaseScript string
	//go:embed limdm-agent-remove.hook
	RemoveHook string
	//go:embed agent-preremove.sh
	PreRemoveScript string
	// runit service directories (Void Linux): /etc/sv/limdm-agent and
	// /etc/sv/limdm-watchdog
	//go:embed runit/limdm-agent/run
	RunitAgentRun string
	//go:embed runit/limdm-agent/log/run
	RunitAgentLogRun string
	//go:embed runit/limdm-watchdog/run
	RunitWatchdogRun string
)
