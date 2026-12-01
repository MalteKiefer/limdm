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
	//go:embed agent-postinstall.sh
	PostInstallScript string
	// heads of the xbps INSTALL and REMOVE scripts (Void Linux), which
	// scripts/build-xbps.sh completes with the post install and pre remove
	// scripts
	//go:embed void/INSTALL
	VoidInstall string
	//go:embed void/REMOVE
	VoidRemove string
	// runit service directories (Void Linux): /etc/sv/limdm-agent and
	// /etc/sv/limdm-watchdog
	//go:embed runit/limdm-agent/run
	RunitAgentRun string
	// runsv's hook for "sv down" and "sv exit", installed as control/d
	// and control/x
	//go:embed runit/limdm-agent/control/d
	RunitAgentControl string
	//go:embed runit/limdm-agent/log/run
	RunitAgentLogRun string
	//go:embed runit/limdm-agent/finish
	RunitAgentFinish string
	//go:embed runit/limdm-watchdog/run
	RunitWatchdogRun string
	//go:embed runit/limdm-watchdog/log/run
	RunitWatchdogLogRun string
)
