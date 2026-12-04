package agent

import (
	"path"
	"slices"
	"strings"
)

// sessionsDir holds logind's session records (systemd and elogind).
var sessionsDir = "/run/systemd/sessions"

// logindSession returns the record logind keeps for the session scope a
// /proc/<pid>/cgroup text names (keys REMOTE, SEAT, TYPE, SERVICE, ...);
// nil when the process runs outside a session scope. Processes started by
// the user's systemd manager (user@.service) belong to no session. A text
// from procSessionText may carry the audit session ID after a NUL byte
// (elogind): its record counts when no scope names a session.
func logindSession(cgroup string) map[string]string {
	cgroup, auditID, _ := strings.Cut(cgroup, "\x00")
	for _, l := range strings.Split(cgroup, "\n") {
		// the record must be the one of this scope and user: a name the
		// path borrows from another user's session does not count
		if id, uid := sessionScope(l); id != "" {
			if rec := sessionRecord(id); rec["SCOPE"] == "session-"+id+".scope" && rec["UID"] == uid {
				return rec
			}
		}
	}
	if sessionIDRe.MatchString(auditID) {
		// elogind names a session by its audit session ID; a record with
		// another AUDIT value does not count
		if rec := sessionRecord(auditID); rec["AUDIT"] == auditID {
			return rec
		}
	}
	return nil
}

func sessionRecord(id string) map[string]string {
	rec := map[string]string{}
	for _, kv := range strings.Split(readFile(sessionsDir+"/"+id), "\n") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			rec[k] = v
		}
	}
	return rec
}

// noAuditSession is /proc/<pid>/sessionid outside any login session.
const noAuditSession = "4294967295"

// procSessionText is the /proc/<pid>/cgroup text of pid ("self" too) for
// the session checks. Without systemd (elogind on Void Linux) sessions get
// no session-<id>.scope cgroup and sshd no ssh.service: the audit session ID
// (/proc/<pid>/sessionid, set by pam_loginuid at login, which the user
// cannot change, inherited by every child) names the elogind session. It is
// appended after a NUL byte, which no cgroup name can contain.
func procSessionText(pid string) string {
	cg := readFile("/proc/" + pid + "/cgroup")
	if cg == "" || systemd() {
		return cg
	}
	if id := strings.TrimSpace(readFile("/proc/" + pid + "/sessionid")); id != "" && id != noAuditSession {
		cg += "\x00" + id
	}
	return cg
}

// sessionScope is the logind session ID of a /proc/<pid>/cgroup line and
// the uid of its user-<uid>.slice; "" for any other line. Like sd-login
// (cg_path_get_session): the leading *.slice components are skipped and the
// first other unit must be session-<id>.scope. So a scope a user creates
// below user@<uid>.service (systemd-run --user --scope, delegated to the
// user) is never a session, whatever its name.
func sessionScope(l string) (id, uid string) {
	_, rest, ok := strings.Cut(l, ":")
	if _, p, ok2 := strings.Cut(rest, ":"); ok && ok2 {
		for _, c := range strings.Split(p, "/") {
			switch {
			case c == "":
			case strings.HasSuffix(c, ".slice"):
				if n, ok := strings.CutPrefix(strings.TrimSuffix(c, ".slice"), "user-"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
					uid = n
				}
			default:
				id, ok := strings.CutPrefix(strings.TrimSuffix(c, ".scope"), "session-")
				if ok && strings.HasSuffix(c, ".scope") && uid != "" && sessionIDRe.MatchString(id) {
					return id, uid
				}
				return "", ""
			}
		}
	}
	return "", ""
}

// remoteCgroup reports whether a process cgroup is a remote logind session
// or lies below the SSH daemon (sshd without pam_systemd).
func remoteCgroup(cgroup string) bool {
	for _, svc := range []string{"/ssh.service", "/sshd.service", "/sshd@", "/ssh@"} {
		if strings.Contains(cgroup, svc) {
			return true
		}
	}
	s := logindSession(cgroup)
	return s != nil && s["REMOTE"] == "1"
}

// remotePeer decides whether a socket peer (its cgroup text) counts as remote: below sshd
// or in a remote session, in a session without a seat (cron, the user
// manager), unreadable (exited: fail closed), or outside any session (under
// user@.service, systemd-run --user) while the user has a remote or
// seatless session that could have started it.
func remotePeer(cgroup string, otherSession bool) bool {
	if strings.TrimSpace(cgroup) == "" || remoteCgroup(cgroup) {
		return true
	}
	if s := logindSession(cgroup); s != nil {
		return s["SEAT"] == ""
	}
	return otherSession || userJob(cgroup)
}

// userJob: the peer runs in a transient service of the user's systemd
// manager under systemd-run's own names (run-u*, run-r*, run-p*), which
// someone with the user's SSH key may have scheduled long before
// (systemd-run --user --on-calendar) and which fires once no SSH session is
// left. Desktop apps run in scopes or named services and stay local.
// ponytail: raises the bar only; same uid code can always reach the seat
// session (autostart, shell rc files, a named transient unit). Units in the
// user's home are not refused: lockers that authenticate run there too.
func userJob(cgroup string) bool {
	for _, l := range strings.Split(cgroup, "\n") {
		i := strings.Index(l, "/user@")
		if i < 0 {
			continue
		}
		if _, rest, ok := strings.Cut(l[i:], ".service/"); ok {
			unit := path.Base(rest)
			return strings.HasPrefix(unit, "run-") && strings.HasSuffix(unit, ".service")
		}
	}
	return false
}

// busActivated reports whether a D-Bus daemon is among the ancestors of
// pid (procRoot is /proc). Without systemd (elogind, Void Linux) the
// session bus is a dbus-daemon inside the seat session: a service it
// activates, also on request of the user's SSH session, inherits the seat
// session's audit ID (or session scope, with dbus-launch on systemd) and
// would count as local. No LiMDM program is started by bus activation.
// ponytail: same uid code still reaches the seat session through autostart
// files and shell rc files at the next login.
func busActivated(procRoot, pid string) bool {
	for range 64 {
		stat := readFile(procRoot + "/" + pid + "/stat")
		open, end := strings.IndexByte(stat, '('), strings.LastIndexByte(stat, ')')
		if open < 0 || end < open {
			return false
		}
		if comm := stat[open+1 : end]; strings.HasPrefix(comm, "dbus-daemon") || strings.HasPrefix(comm, "dbus-broker") {
			return true
		}
		f := strings.Fields(stat[end+1:]) // state, ppid, ...
		if len(f) < 2 || f[1] == "0" || f[1] == "1" {
			return false
		}
		pid = f[1]
	}
	return false
}

// remoteRequest is remotePeer for one request. GNOME and other desktops
// start apps (the tray, the desktop app, a terminal, the agent's reboot
// dialog) under user@.service, outside the seat session's scope. Such a
// peer counts as local while the person sits at an unlocked seat session
// (present), even when the user also has an SSH session; the sign in
// confirmations keep the strict rule.
func remoteRequest(cgroup, op string, other, present bool) bool {
	if present && !slices.Contains(desktopSignInOps, op) {
		other = false
	}
	return remotePeer(cgroup, other)
}
