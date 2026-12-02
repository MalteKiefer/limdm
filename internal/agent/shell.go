package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Remote support shell: the signed "shell" command makes the agent open an
// outbound mTLS request to the server and run a login shell on a PTY behind
// it. No port is opened on the device. Only when the device's policy allows
// it (com.limdm.agent remote_shell) or, from older enrollments, the local
// allow_remote_shell; one session at a time.

const supportUser = "limdm-support"

// supportHome is the home of the support account; it is emptied after
// every session.
const supportHome = "/var/lib/" + supportUser

type runningShell struct {
	cancel context.CancelCauseFunc
	info   string // shown in the desktop status
}

// startShell checks the command and starts the session in the background.
func (a *Agent) startShell(c api.Command) (string, error) {
	if !a.pol.RemoteShell && !a.cfg.AllowRemoteShell {
		return "", errors.New("remote shells are not allowed by the device's policy (Agent: remote shell)")
	}
	if a.state.CommandKey == "" { // unsigned commands run before a key is pinned; a shell never does
		return "", errors.New("remote shells need a pinned command signing key")
	}
	if a.serverNow().Sub(c.CreatedAt) > 10*time.Minute {
		return "", errors.New("the session request is older than 10 minutes")
	}
	var sc api.ShellCommand
	dec := json.NewDecoder(bytes.NewReader([]byte(c.Payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sc); err != nil {
		return "", fmt.Errorf("invalid shell command: %w", err)
	}
	if err := sc.Validate(); err != nil {
		return "", err
	}
	account, err := shellAccount(sc.User, sc.AllowRoot)
	if err != nil {
		return "", err
	}
	// a refusal here ends the session in the console with its reason
	ask, refuse := consentTargets(api.ShellConsent(a.pol.RemoteShellConsent, sc.ConsentOptional), account, personAccount(account), graphicalSessions())
	if refuse != "" {
		return "", errors.New(refuse)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	rs := &runningShell{cancel: cancel, info: fmt.Sprintf("%s, user %s, since %s", sc.By, account, time.Now().Format("15:04"))}
	if !a.shell.CompareAndSwap(nil, rs) {
		cancel(nil)
		return "", errors.New("a remote shell session is already running")
	}
	company := a.company()
	go a.runShell(ctx, rs, sc, account, company, ask)
	if len(ask) > 0 {
		return "remote shell session as " + account + " waits for the user's consent", nil
	}
	return "remote shell session started as " + account, nil
}

// shellAccount resolves the local account; empty means the support account,
// created on first use (system account, locked password, no login shell)
// and opened for the session (prepareSupportAccount).
func shellAccount(name string, allowRoot bool) (string, error) {
	if name == "" {
		name = supportUser
		if _, err := user.Lookup(name); err != nil {
			if _, err := sh("useradd", "--system", "--create-home", "--home-dir", supportHome,
				"--shell", nologinShell(), "--comment", "LiMDM remote support", supportUser); err != nil {
				return "", fmt.Errorf("create the support account: %w", err)
			}
		}
		if err := prepareSupportAccount(); err != nil {
			return "", err
		}
	}
	u, err := user.Lookup(name)
	if err != nil {
		return "", fmt.Errorf("no local account %q", name)
	}
	// without AllowRoot no account that reaches root: uid 0 under any name,
	// admin groups and sudo rules (NOPASSWD included), polkit rules that
	// grant root equivalent actions without a password
	if allowRoot {
		return name, nil
	}
	why := privileged(u.Username)
	if why == "" {
		why = polkitAdmin(u.Username, polkitProbe(u))
	}
	if why != "" {
		return "", errors.New("root shells are not allowed: " + why)
	}
	return name, nil
}

func (a *Agent) runShell(ctx context.Context, rs *runningShell, sc api.ShellCommand, account, company string, ask []graphicalSession) {
	defer a.shell.CompareAndSwap(rs, nil)
	ctx, cancel := context.WithTimeoutCause(ctx, time.Duration(sc.MaxMinutes)*time.Minute, errors.New("maximum duration reached"))
	defer cancel()
	opened := false
	err := a.relayShell(ctx, rs.cancel, sc, account, ask, func() {
		opened = true
		a.event("remote shell as %s opened by %s", account, sc.By)
		notifyAs(company, urgent, "Remote support session started",
			"%s (%s) opened a terminal on this device as %s. It ends after at most %d minutes. To end it now, run: limdm support end",
			company, sc.By, account, sc.MaxMinutes)
	})
	if err == nil {
		err = context.Cause(ctx)
	}
	if account == supportUser {
		resetSupportAccount()
	}
	if !opened {
		a.event("remote shell as %s requested by %s not opened: %v", account, sc.By, err)
		return
	}
	a.event("remote shell as %s opened by %s ended: %v", account, sc.By, err)
	notifyAs(company, normal, "Remote support session ended", "The terminal opened by %s has ended.", sc.By)
}

// relayShell connects to the server, waits for the consent of ask (nil: no
// dialog), then runs the login shell and copies between the PTY and the
// server until ctx ends or one side closes. opened runs once the shell
// starts. While the dialog waits, the console sees a status line; the
// transcript keeps it.
func (a *Agent) relayShell(ctx context.Context, stop context.CancelCauseFunc, sc api.ShellCommand, account string, ask []graphicalSession, opened func()) error {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Server+"/api/v1/shell/"+sc.Session, pr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	// no client timeout: the session lasts up to MaxMinutes, ctx bounds it
	resp, err := (&http.Client{Transport: a.client.Transport}).Do(req) //nolint:bodyclose // closed by the defer below
	if err != nil {
		return fmt.Errorf("connect to the server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return apiError("/api/v1/shell", resp)
	}
	// server → PTY; input before the shell runs (while the dialog waits)
	// is dropped
	var (
		ptyMu sync.Mutex
		pty   *os.File
		idleT *time.Timer
	)
	go func() {
		for {
			typ, p, err := api.ReadShellFrame(resp.Body)
			if err != nil {
				stop(errors.New("the session was ended by the server or in the console"))
				return
			}
			ptyMu.Lock()
			master, idle := pty, idleT
			ptyMu.Unlock()
			if master == nil {
				continue
			}
			switch typ {
			case api.ShellInput:
				idle.Reset(time.Duration(sc.IdleMinutes) * time.Minute)
				if _, err := master.Write(p); err != nil {
					stop(err)
					return
				}
			case api.ShellResize:
				_ = setWinsize(master, uint16(p[0])<<8|uint16(p[1]), uint16(p[2])<<8|uint16(p[3]))
			}
		}
	}()
	if len(ask) > 0 {
		_, _ = fmt.Fprintf(pw, "limdm: waiting up to %d seconds for the user at the device to agree to a session as %s ...\r\n", int(shellConsentWait.Seconds()), account)
		if err := a.askShellConsent(ctx, ask, sc.By, account, sc.MaxMinutes); err != nil {
			_, _ = fmt.Fprintf(pw, "limdm: no session: %v\r\n", err)
			return err
		}
		_, _ = fmt.Fprintf(pw, "limdm: the user agreed, starting the shell\r\n")
	}

	master, slave, err := openPTY()
	if err != nil {
		return err
	}
	defer master.Close()
	// runuser does not hand the terminal to the account like login and
	// sshd do; screen, pinentry and write reopen it by path
	if err := ownTTY(slave, account); err != nil {
		a.log.Warn("handing the terminal to the shell account failed", "account", account, "err", err)
	}
	shell := ""
	if account == supportUser { // its login shell is nologin
		shell = "/bin/sh"
		if exists("/bin/bash") {
			shell = "/bin/bash"
		}
	}
	argv, unit := shellArgv(account, shell, hasCmd("systemd-run"), time.Now())
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP) } // the whole session, see below
	cmd.Env = []string{"TERM=xterm-256color", "LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true} // Ctty 0: stdin
	if err := cmd.Start(); err != nil {
		slave.Close()
		return fmt.Errorf("start the shell: %w", err)
	}
	opened()
	// the priority of a root login, not the service's Nice=10 (like
	// runScript). The service's capability bounding set stays.
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, cmd.Process.Pid, 0)
	slave.Close()
	exited := make(chan struct{})
	go func() {
		err := cmd.Wait()
		stop(fmt.Errorf("the shell exited: %w", err))
		close(exited)
	}()
	session := ""
	defer func() {
		if session == "" {
			session = processSession(cmd.Process.Pid)
		}
		// the whole session: the shell and what it started (setsid made its pid the group)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
		select {
		case <-exited:
		case <-time.After(3 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-exited
		}
		// jobs that left the process group (setsid, nohup, disown): the
		// logind session pam_systemd may have opened, and the scope
		if session != "" {
			_, _ = sh("loginctl", "terminate-session", session)
		}
		if unit != "" {
			_, _ = sh("systemctl", "kill", "--signal=SIGKILL", unit)
		}
	}()

	// idle means neither input nor output: a long upgrade or journalctl -f
	// that keeps printing is not idle
	idle := time.Duration(sc.IdleMinutes) * time.Minute
	idleTimer := time.AfterFunc(idle, func() { stop(errors.New("idle timeout")) })
	defer idleTimer.Stop()
	ptyMu.Lock()
	pty, idleT = master, idleTimer
	ptyMu.Unlock()
	go func() { // PTY output → server
		buf := make([]byte, 32<<10)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				idleTimer.Reset(idle)
				if _, werr := pw.Write(buf[:n]); werr != nil {
					err = werr
				}
			}
			if err != nil {
				pw.CloseWithError(err)
				return
			}
		}
	}()
	// the logind session pam_systemd opens for runuser, read while runuser
	// lives (it may exit before the end); PAM needs a moment after the start
	// ponytail: a session opened later than 2 s is found only if runuser still runs at the end
	for i := 0; i < 10 && session == "" && ctx.Err() == nil; i++ {
		time.Sleep(200 * time.Millisecond)
		session = processSession(cmd.Process.Pid)
	}
	<-ctx.Done()
	return nil
}

// shellArgv is the command of a support shell: runuser, inside a scope of
// its own when systemd-run exists, so the end of the session reaches every
// process it started. unit is that scope ("" without systemd). shell
// replaces the account's login shell ("" keeps it).
func shellArgv(account, shell string, systemd bool, now time.Time) (argv []string, unit string) {
	argv = []string{"runuser", "-l", account}
	if shell != "" {
		argv = []string{"runuser", "-s", shell, "-l", account}
	}
	// the umask a root login has, not the service's 0077 (runScript does
	// the same; PAM's pam_umask may set it again)
	wrap := []string{"/bin/sh", "-c", `umask 022; exec "$@"`, "sh"}
	if !systemd {
		return append(wrap, argv...), ""
	}
	unit = fmt.Sprintf("limdm-shell-%d.scope", now.UnixNano())
	return append(append(wrap, "systemd-run", "--scope", "--quiet", "--collect", "--unit="+unit, "--"), argv...), unit
}

// nologinShell is the shell of the support account: no SSH login, no
// command over SSH.
func nologinShell() string {
	for _, p := range []string{"/usr/sbin/nologin", "/sbin/nologin"} {
		if exists(p) {
			return p
		}
	}
	return "/bin/false"
}

// prepareSupportAccount opens the support account for a session. Accounts
// of older agents had /bin/bash as their shell; they get nologin now.
func prepareSupportAccount() error {
	if _, err := sh("usermod", "--shell", nologinShell(), "--expiredate", "", supportUser); err != nil {
		return fmt.Errorf("prepare the support account: %w", err)
	}
	return nil
}

// resetSupportAccount closes the support account after a session, so
// nothing a session left behind keeps access: no processes, an empty home
// (SSH keys, user units), no crontab, no lingering user manager, and an
// expired account until the next session. Best effort: each step on its own.
func resetSupportAccount() {
	_, _ = sh("pkill", "-KILL", "-u", supportUser)
	_, _ = sh("crontab", "-r", "-u", supportUser)
	// what it left in world writable directories, and its at jobs (the
	// spool of Debian and of Fedora, SUSE and Arch)
	_, _ = sh("find", "/tmp", "/var/tmp", "/dev/shm", "-xdev", "-mindepth", "1", "-user", supportUser, "-prune", "-exec", "rm", "-rf", "--", "{}", "+")
	for _, spool := range []string{"/var/spool/cron/atjobs", "/var/spool/at"} {
		if exists(spool) {
			_, _ = sh("find", spool, "-maxdepth", "1", "-type", "f", "-user", supportUser, "-delete")
		}
	}
	if hasCmd("loginctl") {
		_, _ = sh("loginctl", "disable-linger", supportUser)
	}
	// only the home this agent created: an account an administrator made
	// by hand may point anywhere
	if u, err := user.Lookup(supportUser); err == nil && u.HomeDir == supportHome {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.RemoveAll(supportHome)
		if os.Mkdir(supportHome, 0o700) == nil {
			_ = os.Chown(supportHome, uid, gid)
		}
	}
	_, _ = sh("usermod", "--expiredate", "1", supportUser)
}

// resetShellLeftovers runs at agent start, when no session can run yet:
// a session whose agent process ended (update, crash, kill) never reached
// its end, so its scopes still run and the support account is still open
// with what the session left in its home.
func resetShellLeftovers() {
	if systemd() {
		_, _ = sh("systemctl", "kill", "--signal=SIGKILL", "limdm-shell-*.scope")
	}
	if _, err := user.Lookup(supportUser); err == nil {
		resetSupportAccount()
	}
	removeScriptLeftovers(scriptDir)
}

// removeScriptLeftovers removes script bodies (they may carry tokens) that
// a run left behind when its agent process ended before the run did.
func removeScriptLeftovers(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, "script-*"))
	for _, f := range left {
		_ = os.Remove(f)
	}
}

// processSession is the logind session a process runs in, "" for none.
func processSession(pid int) string {
	for _, l := range strings.Split(readFile("/proc/"+strconv.Itoa(pid)+"/cgroup"), "\n") {
		if id := sessionScopeID(l); id != "" {
			return id
		}
	}
	return ""
}

// endShell ends the running session, if any (desktop user, limdm support end).
func (a *Agent) endShell(reason string) bool {
	rs := a.shell.Load()
	if rs == nil {
		return false
	}
	rs.cancel(errors.New(reason))
	return true
}

// shellInfo describes the running session for the desktop status.
func (a *Agent) shellInfo() string {
	if rs := a.shell.Load(); rs != nil {
		return rs.info
	}
	return ""
}
