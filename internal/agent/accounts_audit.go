package agent

import (
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Account audit data for the inventory: the password state and its last
// change from /etc/shadow, and the last login from lastlog2 or lastlog. A
// usable root password and dormant admin accounts are CIS 5.4 and BSI
// SYS.2.3 evidence. The source host of a login is a network location and
// needs privacy.logged_in_users.

var shadowFile = "/etc/shadow"

func annotateAccountAudit(accts []api.Account, priv api.Privacy) {
	shadow := parseShadow(readFile(shadowFile))
	var logins map[string]lastLogin
	for _, c := range []string{"lastlog2", "lastlog"} {
		if hasCmd(c) {
			if out, err := run(30*time.Second, c); err == nil {
				logins = parseLastlog(out)
				break
			}
		}
	}
	for i := range accts {
		a := &accts[i]
		if s, ok := shadow[a.Name]; ok {
			a.PasswordState, a.PasswordChanged = s[0], s[1]
		}
		if l, ok := logins[a.Name]; ok {
			a.LastLogin = &l.at
			if priv.LoggedInUsers {
				a.LastLoginFrom = l.from
			}
		}
	}
}

// parseShadow maps a user to its password state (usable, locked or none)
// and the date of the last change.
func parseShadow(s string) map[string][2]string {
	out := map[string][2]string{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || f[0] == "" {
			continue
		}
		state := "usable"
		switch {
		case f[1] == "":
			state = "none"
		case strings.HasPrefix(f[1], "!"), strings.HasPrefix(f[1], "*"):
			state = "locked"
		}
		changed := ""
		if d, err := strconv.Atoi(f[2]); err == nil && d > 0 {
			changed = time.Unix(int64(d)*86400, 0).UTC().Format(time.DateOnly)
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
