package agent

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Account audit data for the inventory: the password state and its last
// change from /etc/shadow, and the last login from lastlog2 or lastlog,
// else from the journal (logind sessions and sshd logins). A
// usable root password and dormant admin accounts are CIS 5.4 and BSI
// SYS.2.3 evidence. The source host of a login is a network location and
// needs privacy.logged_in_users.

var shadowFile = "/etc/shadow"

func annotateAccountAudit(accts []api.Account, priv api.Privacy) {
	shadow := parseShadow(readFile(shadowFile), time.Now().Unix()/86400)
	var logins map[string]lastLogin
	for _, c := range []string{"lastlog2", "lastlog"} {
		if hasCmd(c) {
			if out, err := run(30*time.Second, c); err == nil {
				logins = parseLastlog(out)
				break
			}
		}
	}
	if logins == nil && hasCmd("journalctl") {
		// Ubuntu 26.04 and later have neither lastlog nor wtmp (Y2038)
		if out, err := run(30*time.Second, "journalctl", journalLoginArgs...); err == nil {
			logins = parseJournalLogins(out)
		}
	}
	for i := range accts {
		a := &accts[i]
		if s, ok := shadow[a.Name]; ok {
			a.PasswordState, a.PasswordChanged = s[0], s[1]
		}
		if l, ok := logins[a.Name]; ok {
			at := l.at
			if priv.LoggedInUsers {
				a.LastLoginFrom = l.from
			} else {
				// the month is enough for dormant account evidence (CIS 5.4);
				// exact times would log when each person works
				at = time.Date(at.UTC().Year(), at.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
			}
			a.LastLogin = &at
		}
	}
}

// parseShadow maps a user to its password state and the date of the last
// change. The states follow pam_unix: expired (the account expired, or the
// password expired longer than the inactive days ago), none, locked,
// password_expired (the next login must change it) and usable. today is in
// days since the epoch, as /etc/shadow counts.
func parseShadow(s string, today int64) map[string][2]string {
	out := map[string][2]string{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || f[0] == "" {
			continue
		}
		field := func(i int) int64 {
			if i >= len(f) {
				return -1
			}
			v, err := strconv.ParseInt(f[i], 10, 64)
			if err != nil {
				return -1
			}
			return v
		}
		lastChange, maxDays, inactive, expire := field(2), field(4), field(6), field(7)
		state := "usable"
		switch {
		case expire >= 0 && today >= expire,
			lastChange > 0 && maxDays >= 0 && inactive >= 0 && today-lastChange > maxDays+inactive:
			state = "expired"
		case f[1] == "":
			state = "none"
		case strings.HasPrefix(f[1], "!"), strings.HasPrefix(f[1], "*"):
			state = "locked"
		case lastChange == 0, lastChange > 0 && maxDays >= 0 && today-lastChange > maxDays:
			state = "password_expired"
		}
		changed := ""
		if lastChange > 0 {
			changed = time.Unix(lastChange*86400, 0).UTC().Format(time.DateOnly)
		}
		out[f[0]] = [2]string{state, changed}
	}
	return out
}

type lastLogin struct {
	at   time.Time
	from string
}

// parseLastlog reads the table of lastlog2 and lastlog: fixed columns
// "Username Port From Latest", the columns found from the header.
func parseLastlog(out string) map[string]lastLogin {
	lines := strings.Split(out, "\n")
	if len(lines) == 0 {
		return nil
	}
	from, latest := strings.Index(lines[0], "From"), strings.Index(lines[0], "Latest")
	if from < 0 || latest < from {
		return nil
	}
	res := map[string]lastLogin{}
	for _, l := range lines[1:] {
		if len(l) <= latest {
			continue // **Never logged in** is shorter than the column on lastlog2, else it fails to parse
		}
		t, err := time.Parse("Mon Jan _2 15:04:05 -0700 2006", strings.Join(strings.Fields(l[latest:]), " "))
		name := strings.Fields(l[:from])
		if err != nil || len(name) == 0 {
			continue
		}
		res[name[0]] = lastLogin{at: t.UTC(), from: strings.TrimSpace(l[from:latest])}
	}
	return res
}

// journalLoginArgs reads the newest login lines of root owned logind and
// sshd processes: _UID=0 keeps out lines a user forged with logger -t.
var journalLoginArgs = []string{"-o", "json", "--output-fields=MESSAGE", "--no-pager", "-n", "5000",
	"_UID=0", "SYSLOG_IDENTIFIER=systemd-logind", "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"}

var (
	logindSessionRe = regexp.MustCompile(`^New session '?[^ ']+'? of user (?:'([^']+)'|(\S+?)\.?$)`)
	sshdAcceptRe    = regexp.MustCompile(`^Accepted \S+ for (\S+) from (\S+) port `)
)

// parseJournalLogins reads journalctl -o json lines (oldest first) into the
// last login per user. A logind session right after an sshd login keeps
// the source host of that login.
func parseJournalLogins(out string) map[string]lastLogin {
	res := map[string]lastLogin{}
	for _, line := range strings.Split(out, "\n") {
		var e struct {
			Message string `json:"MESSAGE"`
			Time    string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		us, err := strconv.ParseInt(e.Time, 10, 64)
		if err != nil {
			continue
		}
		at := time.UnixMicro(us).UTC()
		if m := sshdAcceptRe.FindStringSubmatch(e.Message); m != nil {
			res[m[1]] = lastLogin{at: at, from: m[2]}
		} else if m := logindSessionRe.FindStringSubmatch(e.Message); m != nil {
			user, from := m[1]+m[2], ""
			if prev, ok := res[user]; ok && at.Sub(prev.at) < 10*time.Second {
				from = prev.from
			}
			res[user] = lastLogin{at: at, from: from}
		}
	}
	return res
}
