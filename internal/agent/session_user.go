package agent

import (
	"os/user"
	"strconv"
	"syscall"
	"time"
)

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
	argv := append(append([]string{"-u", name, "--", "env"}, env...), prog)
	return run(timeout, "runuser", append(argv, args...)...)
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
