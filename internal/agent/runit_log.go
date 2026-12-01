package agent

import (
	"slices"
	"strings"
	"time"
)

// On runit (Void Linux) there is no journal: the agent's log service keeps
// its output with svlogd in agentLogFile, one line per entry with a UTC
// timestamp ("2026-12-01_15:47:03.98232 {...}", svlogd -tt). The watchdog's
// log service keeps watchdogLogFile the same way; the watchdog prints only
// errors (rollback, tamper checks).

var (
	agentLogFile    = "/var/log/limdm-agent/current"
	watchdogLogFile = "/var/log/limdm-watchdog/current"
)

// svlogdLines reads the last n entries of an svlogd -tt text; lines
// without a timestamp (a cut first line) are skipped.
func svlogdLines(text string, n int) []DesktopLogLine {
	var lines []DesktopLogLine
	for _, l := range strings.Split(text, "\n") {
		ts, msg, ok := strings.Cut(l, " ")
		if !ok {
			continue
		}
		t, err := time.Parse("2006-01-02_15:04:05.999999999", ts)
		if err != nil {
			continue
		}
		lines = append(lines, agentLogLine(t, 6, msg))
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// runitLogLines is agentJournal on runit: the last n entries of the agent
// and its watchdog, in time order. Watchdog output is always a problem, so
// its plain lines count as warnings.
func runitLogLines(agentText, watchdogText string, n int) []DesktopLogLine {
	lines := svlogdLines(agentText, n)
	for _, l := range svlogdLines(watchdogText, n) {
		if l.Level == "info" {
			l.Level = "warning"
		}
		l.Text = "limdm-watchdog: " + l.Text
		lines = append(lines, l)
	}
	slices.SortStableFunc(lines, func(a, b DesktopLogLine) int { return a.Time.Compare(b.Time) })
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// runitLogs reads the agent's and the watchdog's log on runit.
func runitLogs(n int) []DesktopLogLine {
	return runitLogLines(readTail(agentLogFile, 1<<20), readTail(watchdogLogFile, 256<<10), n)
}

// svlogdWarnings is agentLog on runit: the latest 30 warnings and errors.
func svlogdWarnings(lines []DesktopLogLine) []string {
	var out []string
	for _, l := range lines {
		if l.Level == "info" {
			continue
		}
		s := l.Time.UTC().Format(time.RFC3339) + " " + l.Text
		if len(s) > 400 {
			s = s[:400]
		}
		out = append(out, s)
	}
	if len(out) > 30 {
		out = out[len(out)-30:]
	}
	return out
}
