package agent

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Rate limiting of log lines. Every source has its own token bucket
// (lines_per_second, a burst of one collection pass), so a noisy unit, file
// or container cannot starve the others: journal lines of a non root user
// share one bucket per _UID, journal lines of root one bucket per unit.
// Trusted security lines (root, the kernel or audit, priority warning or
// higher or written by sshd, sudo, su, login and the like) have a reserved
// bucket and ignore the daily volume quota, so a user flooding logger can
// neither suppress nor crowd out failed logins and sudo records.

// securityIdents are the programs whose journal lines are always security
// relevant (SYSLOG_IDENTIFIER or _COMM).
var securityIdents = []string{"sshd", "sshd-session", "sudo", "su", "login", "systemd-logind", "audit", "auditd",
	"pkexec", "passwd", "chpasswd", "useradd", "usermod", "userdel", "groupadd", "groupmod", "gpasswd", "unix_chkpwd"}

const reservedBucket = "security lines"

// logBucket is one token bucket.
type logBucket struct {
	tokens float64
	at     time.Time
}

// bucketKey names the bucket of a line (also the label of its drop count).
func bucketKey(l *api.LogLine) string {
	switch l.Source {
	case api.LogSourceJournald:
		uid, tr := l.Fields["_UID"], l.Fields["_TRANSPORT"]
		trusted := uid == "0" || (uid == "" && (tr == "kernel" || tr == "audit" || tr == "driver"))
		if trusted && (l.Priority <= 4 || slices.Contains(securityIdents, l.Fields["SYSLOG_IDENTIFIER"]) || slices.Contains(securityIdents, l.Fields["_COMM"])) {
			return reservedBucket
		}
		if !trusted && uid != "" {
			return "journald uid " + uid
		}
		return "journald " + l.Unit
	case api.LogSourceFile:
		return "file " + l.Unit
	}
	return l.Source + " " + l.Unit
}

// take spends one token of the line's bucket. A bucket holds at most one
// pass worth of lines (rate times the pass interval) and refills at rate.
func (c *logCollector) take(key string, rate int, now time.Time) bool {
	window := c.window
	if window <= 0 {
		window = logEvery
	}
	limit := float64(rate) * window.Seconds()
	if c.buckets == nil || len(c.buckets) > 1024 { // bounded: a reset only grants one more pass
		c.buckets = map[string]*logBucket{}
	}
	b := c.buckets[key]
	if b == nil {
		b = &logBucket{tokens: limit, at: now}
		c.buckets[key] = b
	}
	b.tokens, b.at = min(b.tokens+now.Sub(b.at).Seconds()*float64(rate), limit), now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// startPass sets the burst of this pass to the time since the last one
// (at least logEvery, at most ten minutes after a shipping backoff).
func (c *logCollector) startPass() {
	now := c.now()
	c.window = logEvery
	if !c.lastPass.IsZero() {
		c.window = min(max(now.Sub(c.lastPass), logEvery), 10*time.Minute)
	}
	c.lastPass = now
}

// dropReport returns the drop counts per bucket since the last report,
// largest first (at most five), and resets them.
func (c *logCollector) dropReport() string {
	if len(c.dropBy) == 0 {
		return ""
	}
	keys := slices.SortedFunc(maps.Keys(c.dropBy), func(a, b string) int {
		return cmp.Or(cmp.Compare(c.dropBy[b], c.dropBy[a]), strings.Compare(a, b))
	})
	var parts []string
	for _, k := range keys[:min(len(keys), 5)] {
		parts = append(parts, fmt.Sprintf("%s: %d", k, c.dropBy[k]))
	}
	if len(keys) > 5 {
		parts = append(parts, fmt.Sprintf("+%d more", len(keys)-5))
	}
	clear(c.dropBy)
	return strings.Join(parts, ", ")
}
