package agent

import (
	"strings"
	"time"
)

// On runit (Void Linux) there is no journal: the agent's log service keeps
// its output with svlogd in agentLogFile, one line per entry with a UTC
// timestamp ("2026-12-01_15:47:03.98232 {...}", svlogd -tt).

var agentLogFile = "/var/log/limdm-agent/current"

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

// svlogdWarnings is agentLog on runit: the latest 30 warnings and errors.
func svlogdWarnings(text string) []string {
	var out []string
	for _, l := range svlogdLines(text, 1<<30) {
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
