package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
	"github.com/maltekiefer/limdm/internal/locale"
)

// sessionVars are the variables a GUI program needs to reach the user's
// display and session bus.
var sessionVars = []string{"WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "LANG", "LANGUAGE", "LC_ALL", "LC_MESSAGES"}

// graphicalEnv returns the display environment of a running graphical
// program of uid, read from /proc. Works for every desktop and compositor,
// including those without XDG autostart such as sway or Hyprland. With an
// audit session ID only processes of that login session count, so a
// second or stale session of the same user, or an SSH shell with DISPLAY,
// is never taken for this one.
func graphicalEnv(uid, audit string) []string {
	n, err := strconv.Atoi(uid)
	if err != nil {
		return nil
	}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		var st syscall.Stat_t
		if syscall.Stat(d, &st) != nil || int(st.Uid) != n {
			continue
		}
		if audit != "" && strings.TrimSpace(readFile(d+"/sessionid")) != audit {
			continue
		}
		raw, err := os.ReadFile(d + "/environ")
		if err != nil {
			continue
		}
		vars := map[string]string{}
		for _, kv := range bytes.Split(raw, []byte{0}) {
			k, v, ok := strings.Cut(string(kv), "=")
			if ok {
				vars[k] = v
			}
		}
		if vars["WAYLAND_DISPLAY"] == "" && vars["DISPLAY"] == "" {
			continue
		}
		// a session's own bus (dbus-launch) wins over the user bus
		env := []string{"XDG_RUNTIME_DIR=/run/user/" + uid, "DBUS_SESSION_BUS_ADDRESS=" + sessionBus(vars["DBUS_SESSION_BUS_ADDRESS"], uid)}
		for _, k := range sessionVars {
			if v := vars[k]; v != "" && !strings.ContainsAny(v, "\x00\n") {
				env = append(env, k+"="+v)
			}
		}
		return env
	}
	return nil
}

// startInSession starts a program as user in their graphical session and
// does not wait for it; life > 0 ends it after that long, 0 runs it until it exits.
// It returns the process, which ends when the program ends.
func startInSession(life time.Duration, user string, env []string, prog string, args ...string) (*os.Process, error) {
	return startWithInput(life, nil, user, env, prog, args...)
}

// startWithInput is startInSession with stdin: texts that must not show in
// the process list (ps, /proc/PID/cmdline) go there instead of into argv.
// With systemd the program runs in a scope below the user's slice, not in
// the agent's cgroup: what it starts cannot use up the agent's task or
// memory budget. It gets none of the agent's environment (NOTIFY_SOCKET,
// INVOCATION_ID), only PATH and env. When life ends, the whole scope and
// process group is killed, not only runuser.
func startWithInput(life time.Duration, stdin io.Reader, name string, env []string, prog string, args ...string) (*os.Process, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	if err := argvUser(u.Username); err != nil {
		return nil, err
	}
	argv, unit := sessionArgv(u.Username, u.Uid, systemd() && hasCmd("systemd-run"), time.Now(), env, userLabel(u.Uid), prog, args...)
	ctx, cancel := context.Background(), context.CancelFunc(func() {})
	if life > 0 {
		ctx, cancel = context.WithTimeout(ctx, life)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{userPath}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		if unit != "" {
			killUnit(unit, "SIGKILL")
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.Stdin = stdin
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	resetPriority(cmd.Process.Pid) // not the agent's background nice and IO class (runit: chpst -n 10, ionice)
	go func() { _ = cmd.Wait(); cancel() }()
	return cmd.Process, nil
}

// sessionUmask runs the rest of the command with the usual umask 022, not
// the agent's 077: files the program or what it opens (the browser, the
// app's downloads) creates would be private otherwise.
var sessionUmask = []string{"sh", "-c", `umask 022 && exec "$@"`, "sh"}

// sessionArgv is the command startWithInput runs: runuser with env, inside
// a scope in user-<uid>.slice when scope is true. unit is that scope. A
// label (userLabel) runs prog in the user's SELinux context: runuser -u
// opens no pam_selinux session.
func sessionArgv(name, uid string, scope bool, now time.Time, env []string, label, prog string, args ...string) (argv []string, unit string) {
	argv = append(append(append([]string{"runuser", "-u", name, "--"}, sessionUmask...), "env"), env...)
	if label != "" {
		argv = append(argv, "runcon", label)
	}
	argv = append(append(argv, prog), args...)
	if !scope {
		return argv, ""
	}
	unit = fmt.Sprintf("limdm-user-%s-%d.scope", uid, now.UnixNano())
	return append([]string{"systemd-run", "--scope", "--quiet", "--collect", "--unit=" + unit, "--slice=user-" + uid + ".slice", "--"}, argv...), unit
}

// company is the branding name for texts on the device.
func (a *Agent) company() string {
	if a.state.Company != "" {
		return a.state.Company
	}
	return "IT"
}

type graphicalSession struct {
	id, user, uid, kind string // kind: x11 or wayland
	env                 []string
	locked              bool // logind's LockedHint: the desktop's locker shows
}

// loginSession is a logind session with what the agent needs from it.
type loginSession struct {
	ID, User, UID, Type, Class, State, Audit, Desktop string // Desktop: set at login, the user cannot change it
	Remote, Locked                                    bool
}

// loginSessions lists logind sessions in one loginctl call.
func loginSessions() []loginSession {
	out, err := sh("loginctl", "list-sessions", "--no-legend")
	if err != nil {
		return nil
	}
	var ids []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			ids = append(ids, f[0])
		}
	}
	if len(ids) == 0 {
		return nil
	}
	props, err := sh("loginctl", append(append([]string{"show-session"}, ids...),
		"-p", "Id", "-p", "Name", "-p", "User", "-p", "Type", "-p", "Class", "-p", "State", "-p", "Remote", "-p", "LockedHint", "-p", "Audit", "-p", "Desktop")...)
	if err != nil {
		return nil
	}
	return parseSessions(props)
}

// parseSessions reads loginctl show-session output: blocks of key=value
// lines separated by blank lines.
func parseSessions(props string) []loginSession {
	var res []loginSession
	for _, block := range strings.Split(strings.TrimSpace(props), "\n\n") {
		kv := map[string]string{}
		for _, l := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
				kv[k] = v
			}
		}
		if kv["Id"] == "" {
			continue
		}
		res = append(res, loginSession{ID: kv["Id"], User: kv["Name"], UID: kv["User"], Type: kv["Type"], Class: kv["Class"],
			State: kv["State"], Audit: kv["Audit"], Desktop: kv["Desktop"], Remote: kv["Remote"] == "yes", Locked: kv["LockedHint"] == "yes"})
	}
	return res
}

// person: a session of a person's account (not root, a greeter or a user
// manager). The name decides nothing here: directory accounts
// (alice@corp.example, upper case) are people too; argvUser guards the
// places where a name reaches a command line.
func (l loginSession) person() bool {
	uid, err := strconv.Atoi(l.UID)
	return err == nil && uid >= 1000 && l.Class == "user" && l.State != "closing"
}

// argvUserRe: account names safe as an argument of runuser and in
// systemd-run --machine=<name>@.host: no option look alike, no separators,
// spaces or control characters.
var argvUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,255}$`)

// argvUser fails closed for names argvUserRe refuses: the program is not
// started for that user (a consent dialog then counts as not shown).
func argvUser(name string) error {
	if !argvUserRe.MatchString(name) {
		return fmt.Errorf("unsupported account name %q", name)
	}
	return nil
}

// graphicalSessions lists running graphical login sessions of people, one
// entry per session.
func graphicalSessions() []graphicalSession {
	if !hasCmd("loginctl") {
		return procSessions() // systems without systemd-logind
	}
	var res []graphicalSession
	for _, l := range loginSessions() {
		if !l.person() || l.Remote {
			continue
		}
		env, kind := sessionDisplay(l)
		if env != nil {
			res = append(res, graphicalSession{id: l.ID, user: l.User, uid: l.UID, kind: kind, env: env, locked: l.Locked})
		}
	}
	return res
}

// sessionDisplay returns the display environment of a login session and
// whether it is x11 or wayland. Compositors started from a text console
// (sway, Hyprland or startx from .bash_profile) leave logind's Type at
// "tty"; their processes carry WAYLAND_DISPLAY or DISPLAY, which decides.
func sessionDisplay(l loginSession) ([]string, string) {
	audit := l.Audit
	if audit == "0" || audit == "4294967295" {
		audit = "" // no audit session ID: only the user's processes can tell
	}
	if audit == "" && l.Type != "x11" && l.Type != "wayland" {
		return nil, "" // a text session without audit ID cannot be told apart from the user's graphical one
	}
	env := graphicalEnv(l.UID, audit)
	if env == nil && audit != "" && (l.Type == "x11" || l.Type == "wayland") {
		env = graphicalEnv(l.UID, "")
	}
	if env == nil {
		return nil, ""
	}
	kind := l.Type
	if kind != "x11" && kind != "wayland" {
		kind = "x11"
		for _, kv := range env {
			if strings.HasPrefix(kv, "WAYLAND_DISPLAY=") {
				kind = "wayland"
			}
		}
	}
	return env, kind
}

// procSessions finds graphical sessions without logind: one per person
// with a process that has a display, its environment from that process.
func procSessions() []graphicalSession {
	var res []graphicalSession
	seen := map[string]bool{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		var st syscall.Stat_t
		if syscall.Stat(d, &st) != nil || st.Uid < 1000 || st.Uid > 60000 {
			continue
		}
		uid := strconv.FormatUint(uint64(st.Uid), 10)
		if seen[uid] {
			continue
		}
		env := graphicalEnv(uid, "")
		if env == nil {
			continue
		}
		seen[uid] = true
		name := uid
		for _, l := range strings.Split(readFile("/etc/passwd"), "\n") {
			if f := strings.Split(l, ":"); len(f) > 2 && f[2] == uid {
				name = f[0]
			}
		}
		kind := "x11"
		for _, kv := range env {
			if strings.HasPrefix(kv, "WAYLAND_DISPLAY=") {
				kind = "wayland"
			}
		}
		res = append(res, graphicalSession{id: "proc-" + uid, user: name, uid: uid, kind: kind, env: env})
	}
	return res
}

// desktopEntryHint ties a notification to limdm.desktop, so the desktop
// lists LiMDM in its notification settings.
const desktopEntryHint = "--hint=string:desktop-entry:limdm"

// Notification urgencies of notify-send.
const (
	urgent = "critical"
	normal = "normal"
)

// notifyUsers shows a desktop notification in every graphical session.
func (a *Agent) notifyUsers(urgency, title, body string, args ...any) bool {
	return notifyAs(a.company(), urgency, title, body, args...)
}

// notifyAs is notifyUsers for goroutines that must not read the agent state.
// title and body are English catalog keys (internal/locale), translated to
// the language of each session; body is formatted with args.
func notifyAs(company, urgency, title, body string, args ...any) bool {
	return notifyOnly(company, "", urgency, title, body, args...)
}

// notifyOnly is notifyAs for the sessions of one user ("" for everyone).
func notifyOnly(company, username, urgency, title, body string, args ...any) bool {
	sent := false
	icon := ""
	if _, err := os.Stat(brandingLogo); err == nil {
		icon = brandingLogo
	}
	haveNotifySend := hasCmd("notify-send")
	for _, s := range graphicalSessions() {
		if username != "" && s.user != username {
			continue
		}
		lang := locale.FromEnv(s.env)
		// run sets LC_ALL=C, which garbles non ASCII text; the texts are
		// translated already, notify-send only needs a UTF-8 locale
		env := append([]string{"LC_ALL=C.UTF-8"}, s.env...)
		// desktop-entry: GNOME files the notification under the LiMDM app
		prog, cmd := notifyCommand(haveNotifySend, company, urgency, icon, locale.T(lang, title), locale.T(lang, body, args...))
		if _, err := runInSession(15*time.Second, s.user, s.uid, env, prog, cmd...); err == nil {
			sent = true
		}
	}
	return sent
}

// showMessage is the "message" command: a notification and a dialog in every
// graphical session. Without one the message waits for the next login.
func (a *Agent) showMessage(payload string) (string, error) {
	var m api.Message
	if err := json.Unmarshal([]byte(payload), &m); err != nil || strings.TrimSpace(m.Text) == "" {
		return "", errors.New("message needs a text")
	}
	sessions := graphicalSessions()
	if len(sessions) == 0 {
		if err := queueMessage(m, time.Now()); err != nil {
			return "", fmt.Errorf("nobody is signed in to a graphical session, and queueing the message failed: %w", err)
		}
		return "nobody is signed in to a graphical session: the message is shown at the next login within 7 days", nil
	}
	shown := a.deliverMessage(DesktopMessage{Title: m.Title, Text: m.Text, At: time.Now()}, sessions)
	if len(shown) == 0 {
		return "", errors.New("the message dialog could not be started in any session (limdm-desktop missing?); a notification was sent")
	}
	return "shown to " + strings.Join(shown, ", "), nil
}

// deliverMessage opens the message dialog in the sessions and keeps the
// message in the history once a session showed it.
func (a *Agent) deliverMessage(m DesktopMessage, sessions []graphicalSession) []string {
	// the notification only announces the dialog: notify-send takes its
	// texts in argv, which every local account can read
	a.notifyUsers(normal, "Message from IT", "IT sent you a message. It opens in a window.")
	// title and text on stdin: argv is readable by every local account
	msg, _ := json.Marshal(api.Message{Title: m.Title, Text: m.Text})
	var shown []string
	for _, s := range sessions {
		if _, err := startWithInput(time.Hour, bytes.NewReader(msg), s.user, s.env, "/usr/bin/limdm-desktop", "--message-stdin"); err == nil {
			shown = append(shown, s.user)
		}
	}
	if len(shown) > 0 {
		recordMessage(m)
	}
	return shown
}

// deliverPending shows the messages that waited for a graphical session.
func (a *Agent) deliverPending(sessions []graphicalSession) {
	for _, m := range takePending(time.Now()) {
		if shown := a.deliverMessage(m, sessions); len(shown) > 0 {
			a.log.Info("showed a queued message from IT", "users", strings.Join(shown, ", "))
		} else if err := withMessages(func(s *messageStore) bool { s.Pending = append(s.Pending, m); return true }); err != nil {
			a.log.Warn("queued message from IT lost", "err", err)
		}
	}
}

// desktopHelperBinary is the packaged desktop helper.
const desktopHelperBinary = "/usr/bin/limdm-desktop"

// trayHelper reports whether the process in procDir (/proc/PID) is the
// desktop helper's tray, not one of its message or restart dialogs, and
// whether it runs a binary a package upgrade has replaced since.
func trayHelper(procDir string) (tray, stale bool) {
	comm, err := os.ReadFile(procDir + "/comm")
	if err != nil || strings.TrimSpace(string(comm)) != "limdm-desktop" {
		return false, false
	}
	cmdline, _ := os.ReadFile(procDir + "/cmdline")
	args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
	for _, arg := range args[min(1, len(args)):] {
		if arg != "--no-tray" && arg != "-no-tray" {
			return false, false // a dialog the agent started: it ends by itself
		}
	}
	// the packaged binary only: a copy of any program named limdm-desktop
	// would otherwise keep the agent from starting the helper
	exe, _ := os.Readlink(procDir + "/exe")
	stale = strings.HasSuffix(exe, " (deleted)")
	if strings.TrimSuffix(exe, " (deleted)") != desktopHelperBinary {
		return false, false
	}
	return true, stale
}

// helperGrace is how long a new login session is left to XDG autostart:
// a helper the agent starts runs outside the session (Void Linux, without
// a user service manager) and should be the last resort.
const helperGrace = 2 * time.Minute

// sessionYoung reports whether logind's session id started less than
// helperGrace before now (REALTIME of its record, in microseconds).
func sessionYoung(id string, now time.Time) bool {
	us, err := strconv.ParseInt(sessionRecord(id)["REALTIME"], 10, 64)
	return err == nil && now.Sub(time.UnixMicro(us)) < helperGrace
}

// ensureHelpers starts the desktop helper (tray) in graphical sessions
// where it does not run: compositors without XDG autostart and without
// graphical-session.target. The helper's lock prevents duplicates. A helper
// still running the binary of an older package gets SIGHUP and runs the new
// binary in its own process, so it stays in the session; one of a version
// before that ends on SIGHUP and is started again a minute later.
func (a *Agent) ensureHelpers() {
	running := map[string]bool{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		tray, stale := trayHelper(d)
		if !tray {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat(d, &st) != nil {
			continue
		}
		running[strconv.FormatUint(uint64(st.Uid), 10)] = true
		if pid, err := strconv.Atoi(filepath.Base(d)); err == nil && stale {
			if syscall.Kill(pid, syscall.SIGHUP) == nil {
				a.log.Info("restarted the desktop helper of an older version", "pid", pid, "uid", st.Uid)
			}
		}
	}
	sessions := graphicalSessions()
	if len(sessions) > 0 {
		defer a.deliverPending(sessions) // after the helpers started
	}
	manager := systemd() && hasCmd("systemd-run")
	for _, s := range sessions {
		if running[s.uid] || sessionYoung(s.id, time.Now()) {
			continue
		}
		if manager {
			// in the user's own service manager: outside the agent's cgroup (an
			// agent restart must not end it) and with its log in the user journal
			err := runInManager(s.user, "limdm-desktop-session", s.env, 0, "/usr/bin/limdm-desktop")
			if err == nil {
				delete(helperFails, s.uid)
				a.log.Info("started the desktop helper", "user", s.user)
				continue
			}
			if helperRetry(s.uid, true) {
				a.log.Warn("starting the desktop helper with systemd-run failed, trying again in a minute", "user", s.user, "err", err)
				continue
			}
			a.log.Warn("starting the desktop helper with systemd-run failed, starting it directly", "user", s.user, "err", err)
		}
		if _, err := startInSession(0, s.user, s.env, "/usr/bin/limdm-desktop"); err != nil {
			a.log.Warn("starting the desktop helper failed", "user", s.user, "err", err)
			continue
		}
		delete(helperFails, s.uid)
		a.log.Info("started the desktop helper in the session (no user service manager)", "user", s.user)
	}
}

// managerArgv is the systemd-run command that starts prog in the user's
// own service manager (user@.service), like an app the desktop starts:
// outside the agent's cgroup and outside the runuser session, which has no
// seat and would make the program a remote peer of the desktop socket.
// life > 0 ends it after that long.
func managerArgv(user, unit string, env []string, life time.Duration, prog string, args ...string) []string {
	argv := []string{"systemd-run", "--user", "--machine=" + user + "@.host", "--collect", "--quiet", "--unit=" + unit}
	if life > 0 {
		argv = append(argv, "--property=RuntimeMaxSec="+strconv.Itoa(int(life.Seconds())))
	}
	for _, kv := range env {
		argv = append(argv, "--setenv="+kv)
	}
	return append(append(argv, prog), args...)
}

// runInManager starts prog in the user's service manager. systemd-run
// --machine=user@.host fails from the agent on some hosts (seen on
// openSUSE Tumbleweed: "Transport endpoint is not connected"); the same
// request through the user's own session bus, as that user, then still
// reaches the user manager.
func runInManager(user, unit string, env []string, life time.Duration, prog string, args ...string) error {
	if err := argvUser(user); err != nil {
		return err
	}
	argv := managerArgv(user, unit, env, life, prog, args...)
	out, err := run(30*time.Second, argv[0], argv[1:]...)
	if err == nil {
		return nil
	}
	own := []string{"runuser", "-u", user, "--", "env"}
	own = append(own, env...)
	own = append(own, "systemd-run", "--user")
	own = append(own, argv[3:]...) // without --user --machine
	if _, err2 := run(30*time.Second, own[0], own[1:]...); err2 == nil {
		return nil
	}
	// run's error names the command: here it carries the session's
	// environment, which must not end up in the log
	return fmt.Errorf("systemd-run --user for %s: %w: %s", user, errors.Unwrap(err), lastLines(out, 3))
}

// launchInManager starts a dialog in the user's service manager and does
// not wait for it; without systemd it falls back to startInSession.
func launchInManager(user, unit string, env []string, prog string, args ...string) error {
	return launchInManagerFor(user, unit, env, time.Hour, prog, args...)
}

// launchInManagerFor is launchInManager with the dialog's lifetime.
func launchInManagerFor(user, unit string, env []string, life time.Duration, prog string, args ...string) error {
	if hasCmd("systemd-run") {
		if err := runInManager(user, unit, env, life, prog, args...); err == nil {
			return nil
		}
	}
	_, err := startInSession(life, user, env, prog, args...)
	return err
}
