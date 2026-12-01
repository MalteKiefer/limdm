package agent

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// maxDiagnostics bounds a diagnostics bundle; each section keeps its newest
// lines. The section limits add up to less than the bundle limit, so no
// section is cut away by the final bound.
const (
	maxDiagnostics = 512 << 10
	maxSection     = 190 << 10
	maxFileSection = 16 << 10
)

var (
	pemPrivate   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	secretAssign = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|passw(?:or)?d|passphrase|token|api[_-]?key|private[_-]?key|preshared[_-]?key|credential|psk|otp|cookie|session[_-]?id)[a-z0-9_.-]*"?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`)
	authHeader   = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization"?\s*[:=]\s*)[^\r\n"']+`)
	authScheme   = regexp.MustCompile(`(?i)\b((?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]{12,}`)
	urlCreds     = regexp.MustCompile(`(://)[^/\s:@]+:[^/\s@]+@`)
	urlToken     = regexp.MustCompile(`(://)[^/\s:@]{16,}@`) // a token as URL user (https://TOKEN@host)
	queryToken   = regexp.MustCompile(`(?i)([?&](?:key|sig|signature|auth|code|state|access_token|id_token|x-amz-signature|x-amz-credential|x-goog-signature)=)[^&\s"'#]+`)
	knownToken   = regexp.MustCompile(`\b(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,})`)
	recoveryKey  = regexp.MustCompile(`\b[0-9A-Za-z]{4,8}(-[0-9A-Za-z]{4,8}){5,}\b`) // LiMDM and BitLocker style recovery keys
	// secrets passed as separate command line arguments, as sudo and
	// auditd log the command: --password X, mysql -pX, curl -u user:pass
	cliSecret = regexp.MustCompile(`(?i)(\s--?(?:password|passwd|passphrase|pass|token|secret|api-?key|client-secret)\s+)("[^"]*"|'[^']*'|[^\s"';]+)`)
	mysqlPass = regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mariadb[\w-]*)\b[^\n;]*?\s-p)([^\s;]+)`)
	userPass  = regexp.MustCompile(`(\s(?:-u|--user)(?:\s+|=)[^\s:;]+:)([^\s;]+)`)

	// authFailure marks lines of failed logins. Their user fields hold what
	// was typed as the user name, often a password typed one field early.
	authFailure = regexp.MustCompile(`(?i)authentication failure|failed password|failed (?:publickey|keyboard-interactive|none) for|invalid user|failed login|user unknown|not known to the underlying|incorrect password|could not identify password|unknown user|illegal user`)
	authUser    = regexp.MustCompile(`(?i)(\b(?:r?user|logname|account)=)\S*|((?:invalid|illegal|unknown) user\s+)\S+|(failed (?:password|publickey|keyboard-interactive/pam|none) for\s+)(?:invalid user\s+)?\S+|(\bFOR\s+'?)[^',\s]+|(password for \[)[^\]]*`)
)

// redact masks what may be a credential in log text: private keys,
// key=value pairs with secret names, secrets on command lines,
// authorization headers, tokens in URLs and well known token formats,
// recovery keys, and the user fields of failed logins (pam_unix, sshd,
// login, sudo).
func redact(s string) string { return redactAs(s, masked) }

// redactAs is redact with masked as the replacement text.
func redactAs(s, masked string) string {
	s = pemPrivate.ReplaceAllString(s, "[private key removed]")
	s = cliSecret.ReplaceAllString(s, "${1}"+masked)
	s = mysqlPass.ReplaceAllString(s, "${1}"+masked)
	s = userPass.ReplaceAllString(s, "${1}"+masked)
	s = secretAssign.ReplaceAllString(s, "${1}"+masked)
	s = authHeader.ReplaceAllString(s, "${1}"+masked)
	s = authScheme.ReplaceAllString(s, "${1}"+masked)
	s = urlCreds.ReplaceAllString(s, "${1}"+masked+"@")
	s = urlToken.ReplaceAllString(s, "${1}"+masked+"@")
	s = queryToken.ReplaceAllString(s, "${1}"+masked)
	s = knownToken.ReplaceAllString(s, masked)
	s = recoveryKey.ReplaceAllString(s, masked)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if authFailure.MatchString(l) {
			lines[i] = authUser.ReplaceAllString(l, "${1}${2}${3}${4}${5}"+masked)
		}
	}
	return strings.Join(lines, "\n")
}

// tail keeps the last n bytes of s, cut at a line start.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return "[earlier lines cut]\n" + s
}

// collectDiagnostics returns a bounded, redacted text bundle: the agent's
// journal and recent warnings of the system, for support.
func (a *Agent) collectDiagnostics() string {
	var b strings.Builder
	fmt.Fprintf(&b, "LiMDM diagnostics\nagent %s, %s, collected %s\n", Version, a.host.Name, time.Now().UTC().Format(time.RFC3339))
	journal := func(args ...string) []string {
		return append([]string{"journalctl"}, append(args, "-o", "short-iso", "--no-pager", "-q")...)
	}
	sys := systemJournalMatches(a.policy().Extra.Logging) // diagnostics_privacy.go
	for _, sec := range []struct {
		title string
		argv  []string
		max   int
	}{
		{"agent journal (limdm-agent, limdm-watchdog, last 2000 lines)", journal("-u", agentUnit, "-u", "limdm-watchdog.service", "-n", "2000"), maxSection},
		{"system warnings and errors (this boot, last 1000 lines)", journal(append([]string{"-b", "-p", "warning", "-n", "1000"}, sys...)...), 120 << 10},
		{"system errors (previous boot, last 300 lines)", journal(append([]string{"-b", "-1", "-p", "err", "-n", "300"}, sys...)...), 40 << 10},
		{"failed units", []string{"systemctl", "--failed", "--no-pager", "--plain"}, 8 << 10},
		{"disk space", []string{"df", "-h"}, 16 << 10},
		{"snap changes", []string{"snap", "changes"}, 8 << 10},
		// agent state: restarts, a frozen unit, the watchdog timer, the
		// clock (certificates and TLS fail on a wrong one) and the size of
		// the state directory and log spool
		{"agent units", []string{"systemctl", "show", "--no-pager", agentUnit, "limdm-watchdog.service", "limdm-watchdog.timer",
			"-p", "Id,ActiveState,SubState,Result,NRestarts,FreezerState,ExecMainStartTimestamp,MemoryCurrent,CPUUsageNSec,LastTriggerUSec,NextElapseUSecRealtime"}, 8 << 10},
		{"clock", []string{"timedatectl", "status"}, 4 << 10},
		{"agent state size", []string{"du", "-sh", stateDir, logDir}, 4 << 10},
		{"snapper snapshots (rollback and snapshot boots)", []string{"snapper", "list"}, 16 << 10},
	} {
		if !hasCmd(sec.argv[0]) {
			continue // no systemctl and journalctl on Alpine (OpenRC)
		}
		out, err := run(time.Minute, sec.argv[0], sec.argv[1:]...)
		if err != nil {
			out += "\n" + err.Error()
		}
		fmt.Fprintf(&b, "\n===== %s =====\n%s\n", sec.title, tail(redact(out), sec.max))
	}
	// runit (Void Linux): the agent's svlogd log and the state of every
	// enabled service instead of the journal and the units
	if runit() {
		fmt.Fprintf(&b, "\n===== agent log (%s, last lines) =====\n%s\n", agentLogFile, redact(readTail(agentLogFile, maxSection)))
		for _, f := range []string{watchdogLogFile, "/var/log/limdm-firewall/current"} {
			if exists(f) {
				fmt.Fprintf(&b, "\n===== %s (last lines) =====\n%s\n", f, redact(readTail(f, 16<<10)))
			}
		}
		if svs, _ := filepath.Glob(runitDir + "/*"); len(svs) > 0 {
			out, err := run(time.Minute, "sv", append([]string{"status"}, svs...)...)
			if err != nil {
				out += "\n" + err.Error()
			}
			fmt.Fprintf(&b, "\n===== runit services =====\n%s\n", tail(redact(out), 16<<10))
		}
	}
	// MemoryCurrent stays "[not set]" without memory accounting (SUSE's
	// default): the unit's cgroup has the numbers anyway
	if s := desktopLogs("/run/user", maxFileSection); s != "" { // desktop_log.go
		fmt.Fprintf(&b, "\n===== desktop helper logs =====\n%s\n", tail(redact(s), maxFileSection))
	}
	if s := cgroupMemory("/sys/fs/cgroup/system.slice/" + agentUnit); s != "" {
		fmt.Fprintf(&b, "\n===== agent memory (cgroup) =====\n%s\n", s)
	}
	if s := zypperLogErrors(readTail("/var/log/zypper.log", 4<<20)); s != "" {
		fmt.Fprintf(&b, "\n===== /var/log/zypper.log (errors, last 200) =====\n%s\n", redact(s))
	}
	fmt.Fprintf(&b, "\n===== agent state (last cycle) =====\n%s\n", tail(redact(a.cycleState()), 32<<10))
	// the package manager's own log; and the log shipping state (cursors,
	// daily volume, dropped lines)
	for _, f := range []string{"/var/log/pacman.log", "/var/log/dpkg.log", "/var/log/apt/history.log", "/var/log/apt/term.log",
		"/var/log/unattended-upgrades/unattended-upgrades.log", "/var/log/dnf5.log", "/var/log/dnf.log",
		"/var/log/zypp/history", "/var/log/apk.log", logDir + "/state.json"} {
		if s := readTail(f, maxFileSection); s != "" {
			fmt.Fprintf(&b, "\n===== %s =====\n%s\n", f, redact(s))
		}
	}
	return tail(b.String(), maxDiagnostics)
}

// cgroupMemory lists the memory files of a cgroup directory.
func cgroupMemory(dir string) string {
	var b strings.Builder
	for _, f := range []string{"memory.current", "memory.peak", "memory.high", "memory.max", "memory.events"} {
		if v := readTrim(dir + "/" + f); v != "" {
			fmt.Fprintf(&b, "%s: %s\n", f, strings.ReplaceAll(v, "\n", ", "))
		}
	}
	return b.String()
}

// zypperLogErrors keeps the last 200 lines of libzypp's log at level ERR,
// SEC or INT (<3> to <5>); WAR and below are routine.
func zypperLogErrors(log string) string {
	var keep []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, " <3> ") || strings.Contains(l, " <4> ") || strings.Contains(l, " <5> ") {
			keep = append(keep, l)
		}
	}
	if len(keep) > 200 {
		keep = keep[len(keep)-200:]
	}
	return strings.Join(keep, "\n")
}

// readTail is the end of a file (at most n bytes, cut at a line start).
func readTail(p string, n int64) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return ""
	} else if st.Size() > n {
		_, _ = f.Seek(st.Size()-n, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return tail(string(b), int(n)-1)
}

// cycleState lists the declarations not achieved and the failing checks of
// the last cycle, as the agent saw them.
func (a *Agent) cycleState() string {
	var b strings.Builder
	for _, d := range a.declarationStatus() {
		if !d.Valid || !d.Active {
			fmt.Fprintf(&b, "declaration %s (%s): valid %v, active %v: %s\n", d.Identifier, d.Type, d.Valid, d.Active, strings.Join(d.Reasons, "; "))
		}
	}
	for _, c := range a.lastChecks {
		if c.Status == "fail" {
			fmt.Fprintf(&b, "check %s failed: %s\n", c.ID, c.Detail)
		}
	}
	if b.Len() == 0 {
		return "all declarations active, no failing checks"
	}
	return b.String()
}
