package agent

import (
	"fmt"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// userPath is the only variable of the agent's own a user's program gets:
// the agent's environment (NOTIFY_SOCKET, INVOCATION_ID, the proxy) is none
// of its business.
const userPath = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// runInSession runs a short query or notification as a session's user
// with the uid and gid set directly, like flatpakCmd: runuser opens a PAM
// session and logs two root lines into the agent's unit each call, which
// ship as the admin trail. Users only the name service knows (LDAP, SSSD:
// os/user without cgo reads /etc/passwd) fall back to runuser.
func runInSession(timeout time.Duration, name, uid string, env []string, prog string, args ...string) (string, error) {
	if cred, home := sessionCred(uid); cred != nil {
		env = append([]string{"HOME=" + home, "USER=" + name, "LOGNAME=" + name}, env...)
		return runAs(cred, env, timeout, prog, args...)
	}
	return runuserFallback(timeout, name, uid, env, prog, args...)
}

// runuserFallback runs prog through runuser for a user os/user cannot
// resolve: with a cleared environment (env -i) and, with systemd, in a
// scope in the user's slice, like startWithInput.
func runuserFallback(timeout time.Duration, name, uid string, env []string, prog string, args ...string) (string, error) {
	if err := argvUser(name); err != nil {
		return "", err
	}
	argv, _ := sessionArgv(name, uid, txUnits(), time.Now(), append([]string{"-i", userPath}, env...), userLabel(uid), prog, args...)
	return run(timeout, argv[0], argv[1:]...)
}

// userScopeArgs are the systemd-run arguments of runAs for a user's
// program: a scope in the user's slice, so what it starts (a session bus
// autolaunched through the user's service files) neither stays in the
// agent's cgroup nor uses up its task and memory budget. systemd-run
// creates the scope as root and then drops to uid and gid.
//
// A unit named *.service runs as a transient service instead: PID 1
// starts it, so it gets none of the agent's sandbox. flatpak needs that:
// in the agent's mount namespace (ProtectKernelLogs) bubblewrap cannot
// mount /proc, and apps with extra data (Spotify, Zoom) fail to install.
// A service gets PID 1's environment, so env is passed explicitly.
func userScopeArgs(unit string, cred *syscall.Credential, label string, env []string, prog string, args []string) []string {
	argv := []string{"--scope", "--quiet", "--collect"}
	if strings.HasSuffix(unit, ".service") {
		argv = []string{"--wait", "--pipe", "--quiet", "--collect"}
		for _, e := range env {
			argv = append(argv, "--setenv="+e)
		}
	}
	argv = append(argv, "--unit="+unit, fmt.Sprintf("--slice=user-%d.slice", cred.Uid),
		fmt.Sprintf("--uid=%d", cred.Uid), fmt.Sprintf("--gid=%d", cred.Gid), "--")
	if label != "" {
		argv = append(argv, "runcon", label)
	}
	return append(append(argv, prog), args...)
}

// sessionBus is the session bus address a user's program may get: only
// unix sockets. autolaunch: or unixexec: in a user's environment would
// make the agent start a program of the user's choosing.
func sessionBus(bus, uid string) string {
	for _, a := range strings.Split(bus, ";") {
		if !strings.HasPrefix(a, "unix:path=") && !strings.HasPrefix(a, "unix:abstract=") || strings.ContainsAny(a, "\x00\n") {
			return "unix:path=/run/user/" + uid + "/bus"
		}
	}
	return bus
}

// userLabel is the SELinux context a confined user's programs must run in:
// the one pam_selinux gave the user's service manager at login. Programs
// the agent starts would otherwise keep the agent's system_u context. It is
// empty without SELinux, for unconfined users (nothing to keep) and where
// the manager is not found (cgroup v1).
// ponytail: unconfined users keep the agent's context; a confined user's
// dialogs fail if the policy denies the agent that transition.
func userLabel(uid string) string {
	if !exists("/sys/fs/selinux/enforce") || !hasCmd("runcon") {
		return ""
	}
	procs := readTrim("/sys/fs/cgroup/user.slice/user-" + uid + ".slice/user@" + uid + ".service/init.scope/cgroup.procs")
	pid, _, _ := strings.Cut(procs, "\n")
	if pid == "" {
		return ""
	}
	return confinedLabel(readFile("/proc/" + pid + "/attr/current"))
}

// confinedLabel is label when its SELinux user is a confined one.
func confinedLabel(label string) string {
	label = strings.TrimSpace(strings.TrimRight(label, "\x00"))
	u, _, ok := strings.Cut(label, ":")
	if !ok || u == "unconfined_u" || u == "system_u" || u == "root" || strings.ContainsAny(label, " \t\n") {
		return ""
	}
	return label
}

// sessionCred is the identity of a non root uid from /etc/passwd.
func sessionCred(uid string) (*syscall.Credential, string) {
	// a uid beyond 32 bits would be truncated by getpwuid (4294967299 is 3)
	if _, err := strconv.ParseUint(uid, 10, 32); err != nil {
		return nil, ""
	}
	u, err := user.LookupId(uid)
	if err != nil || u.Uid != uid {
		return nil, ""
	}
	id, e1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, e2 := strconv.ParseUint(u.Gid, 10, 32)
	if e1 != nil || e2 != nil || id == 0 {
		return nil, ""
	}
	return &syscall.Credential{Uid: uint32(id), Gid: uint32(gid)}, u.HomeDir
}
