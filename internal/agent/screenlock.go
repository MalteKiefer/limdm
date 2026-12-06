package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Screen lock and login screen privacy on every desktop.
//
// Desktop environments get locked system defaults users cannot change:
// dconf for GNOME, Budgie, Cinnamon and MATE, kscreenlockerrc with kiosk
// immutability for KDE Plasma, xfconf with locked properties for Xfce.
// Compositors without such settings (sway, Hyprland, river, labwc, niri,
// Wayfire) get swayidle with swaylock, i3 and other X11 window managers
// xss-lock with i3lock; the agent starts these in every such session and
// restarts them within a minute when they are ended. Login managers (GDM,
// SDDM, LightDM) lose automatic login and, if declared, the user list.

const (
	dconfSettings = "/etc/dconf/db/local.d/60-limdm"
	dconfLocks    = "/etc/dconf/db/local.d/locks/60-limdm"
	gdmProfile    = "/etc/dconf/profile/gdm"
	gdmSettings   = "/etc/dconf/db/gdm.d/60-limdm"
	kdeLock       = "/etc/xdg/kscreenlockerrc"
	xfceLock      = "/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml"
	swayLock      = "/etc/sway/config.d/60-limdm-lock.conf"
	sddmConf      = "/etc/sddm.conf.d/99-limdm.conf"
	lightdmConf   = "/etc/lightdm/lightdm.conf.d/99-limdm.conf"
)

func lockMinutes(seconds int) int { return max(1, (seconds+59)/60) }

// dconfLockFiles covers GNOME (also Budgie), Cinnamon and MATE in one
// database; keys of absent desktops are ignored. Removable media are
// neither mounted, opened nor run automatically and notifications stay off
// the lock screen (CIS 1.7.6 to 1.7.9).
func dconfLockFiles(seconds int) (settings, locks string) {
	settings = managedHeader + fmt.Sprintf(`[org/gnome/desktop/session]
idle-delay=uint32 %[1]d

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
ubuntu-lock-on-suspend=true

[org/cinnamon/desktop/session]
idle-delay=uint32 %[1]d

[org/cinnamon/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/mate/screensaver]
idle-activation-enabled=true
lock-enabled=true
lock-delay=0

[org/mate/desktop/session]
idle-delay=%[2]d

[org/gnome/desktop/lockdown]
disable-lock-screen=false

[org/cinnamon/desktop/lockdown]
disable-lock-screen=false

[org/mate/lockdown]
disable-lock-screen=false

[org/gnome/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/gnome/desktop/notifications]
show-in-lock-screen=false
`, seconds, lockMinutes(seconds))
	locks = managedHeader + `/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/cinnamon/desktop/session/idle-delay
/org/cinnamon/desktop/screensaver/lock-enabled
/org/cinnamon/desktop/screensaver/lock-delay
/org/mate/screensaver/idle-activation-enabled
/org/mate/screensaver/lock-enabled
/org/mate/screensaver/lock-delay
/org/mate/desktop/session/idle-delay
/org/gnome/desktop/lockdown/disable-lock-screen
/org/cinnamon/desktop/lockdown/disable-lock-screen
/org/mate/lockdown/disable-lock-screen
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
/org/gnome/desktop/media-handling/autorun-never
/org/gnome/desktop/notifications/show-in-lock-screen
`
	return
}

// kdeLockFile: [$i] makes the group immutable (KDE kiosk).
func kdeLockFile(seconds int) string {
	return managedHeader + fmt.Sprintf("[Daemon][$i]\nAutolock=true\nLockOnResume=true\nLockGrace=0\nTimeout=%d\n", lockMinutes(seconds))
}

// xfceLockFile: locked="*" keeps users from changing the properties.
func xfceLockFile(seconds int) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!-- Managed by LiMDM. Local changes are overwritten. -->
<channel name="xfce4-screensaver" version="1.0">
  <property name="saver" type="empty">
    <property name="enabled" type="bool" value="true" locked="*"/>
    <property name="idle-activation" type="empty">
      <property name="enabled" type="bool" value="true" locked="*"/>
      <property name="delay" type="int" value="%d" locked="*"/>
    </property>
  </property>
  <property name="lock" type="empty">
    <property name="enabled" type="bool" value="true" locked="*"/>
    <property name="saver-activation" type="empty">
      <property name="enabled" type="bool" value="true" locked="*"/>
      <property name="delay" type="int" value="0" locked="*"/>
    </property>
    <property name="sleep-activation" type="bool" value="true" locked="*"/>
  </property>
</channel>
`, lockMinutes(seconds))
}

// swayIdleArgs locks after the idle time and before suspend.
func swayIdleArgs(seconds int) []string {
	return []string{"-w", "timeout", strconv.Itoa(seconds), "swaylock -f -c 000000",
		"before-sleep", "swaylock -f -c 000000", "lock", "swaylock -f -c 000000"}
}

func swayLockFile(seconds int) string {
	return managedHeader + "exec swayidle " + strings.Join([]string{"-w", "timeout", strconv.Itoa(seconds),
		"'swaylock -f -c 000000'", "before-sleep", "'swaylock -f -c 000000'", "lock", "'swaylock -f -c 000000'"}, " ") + "\n"
}

func gdmFiles() (profile, settings string) {
	profile = gdmProfileMinimal
	settings = managedHeader + "[org/gnome/login-screen]\ndisable-user-list=true\n"
	return
}

func sddmFile(sl screenLockPolicy) string {
	s := managedHeader
	if !sl.allowAutologin {
		s += "[Autologin]\nUser=\nSession=\nRelogin=false\n\n"
	}
	if sl.hideUsers {
		s += "[Users]\nRememberLastUser=false\nRememberLastSession=false\n"
	}
	return s
}

func lightdmFile(sl screenLockPolicy) string {
	s := managedHeader + "[Seat:*]\nallow-guest=false\n"
	if !sl.allowAutologin {
		s += "autologin-user=\nautologin-guest=false\n"
	}
	if sl.hideUsers {
		s += "greeter-hide-users=true\ngreeter-show-manual-login=true\n"
	}
	return s
}

// screenLockPolicy: the login screen is only touched when the declaration
// has one of its keys (manageLogin); existing declarations keep greeters as
// they are.
type screenLockPolicy struct {
	seconds                                int
	manageLogin, hideUsers, allowAutologin bool
}

func (a *Agent) screenLockPolicy() screenLockPolicy {
	l := a.pol.ScreenLock
	return screenLockPolicy{seconds: a.pol.ScreenLockSeconds, manageLogin: l.ManageLogin, hideUsers: l.HideUsers, allowAutologin: l.AllowAutologin || !l.ManageLogin}
}

// lockTargets is every managed file this device needs, by what is installed.
func lockTargets(sl screenLockPolicy) map[string]string {
	t := map[string]string{}
	if hasCmd("dconf") {
		t[dconfSettings], t[dconfLocks] = dconfLockFiles(sl.seconds)
	}
	if hasCmd("plasmashell") || exists("/usr/bin/kscreenlocker_greet") || exists("/usr/libexec/kscreenlocker_greet") {
		t[kdeLock] = kdeLockFile(sl.seconds)
	}
	if hasCmd("xfce4-session") {
		t[xfceLock] = xfceLockFile(sl.seconds)
	}
	if hasCmd("sway") {
		t[swayLock] = swayLockFile(sl.seconds)
	}
	if !sl.manageLogin {
		return t
	}
	if gdmHidesUsers(sl) { // the profile is ensureGDMProfile's
		_, t[gdmSettings] = gdmFiles()
	}
	if hasCmd("sddm") && (sl.hideUsers || !sl.allowAutologin) {
		t[sddmConf] = sddmFile(sl)
	}
	if hasCmd("lightdm") {
		t[lightdmConf] = lightdmFile(sl)
	}
	return t
}

func gdmHidesUsers(sl screenLockPolicy) bool {
	return sl.manageLogin && sl.hideUsers && gdmInstalled()
}

// gdmAutologinFile is GDM's daemon configuration (Fedora, Debian/Ubuntu).
func gdmAutologinFile() string {
	for _, f := range []string{"/etc/gdm/custom.conf", "/etc/gdm3/custom.conf", "/etc/gdm3/daemon.conf"} {
		if exists(f) {
			return f
		}
	}
	return ""
}

// autologinSetting is a key in a login manager's main file that turns on
// automatic login. Main files are read after the conf.d drop-ins and win,
// so they are checked and fixed directly.
type autologinSetting struct {
	file, section, key string
	off                string // the value that switches it off
	on                 func(string) bool
}

func truthy(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "true" || v == "1" || v == "yes"
}

func notEmpty(v string) bool { return strings.TrimSpace(v) != "" }

func autologinSettings() []autologinSetting {
	var s []autologinSetting
	if f := gdmAutologinFile(); f != "" {
		s = append(s, autologinSetting{f, "daemon", "AutomaticLoginEnable", "false", truthy},
			autologinSetting{f, "daemon", "TimedLoginEnable", "false", truthy})
	}
	// drop-ins are read in name order and the last one wins, so every file
	// counts, not only the main one (KDE writes sddm.conf.d/kde_settings.conf)
	for _, f := range confWithDropins("/etc/sddm.conf", "/etc/sddm.conf.d") {
		s = append(s, autologinSetting{f, "Autologin", "User", "", notEmpty})
	}
	for _, f := range confWithDropins("/etc/lightdm/lightdm.conf", "/etc/lightdm/lightdm.conf.d") {
		s = append(s, autologinSetting{f, "Seat:*", "autologin-user", "", notEmpty},
			autologinSetting{f, "SeatDefaults", "autologin-user", "", notEmpty})
	}
	return s
}

// autologinOn lists the automatic login settings that are switched on.
func autologinOn() []string {
	var on []string
	for _, s := range autologinSettings() {
		if s.on(iniValue(readFile(s.file), s.section, s.key)) {
			on = append(on, s.file+" ("+s.key+")")
		}
	}
	return on
}

// disableAutologin switches automatic login off in every login manager file.
func disableAutologin() error {
	var errs []error
	for _, s := range autologinSettings() {
		content := readFile(s.file)
		if s.on(iniValue(content, s.section, s.key)) {
			if _, err := writeIfChanged(s.file, setINIValue(content, s.section, s.key, s.off), 0o644); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// confWithDropins lists main and its drop-in files (*.conf) that exist.
func confWithDropins(main, dir string) []string {
	var out []string
	if exists(main) {
		out = append(out, main)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
	slices.Sort(files)
	return append(out, files...)
}

// unenforced names desktops installed here that no mechanism above covers.
func unenforced(env string) []string {
	var out []string
	switch {
	case strings.HasPrefix(env, "COSMIC"), strings.HasPrefix(env, "LXQt"):
		out = append(out, "no screen lock enforcement for "+env)
	}
	if hasCmd("xfce4-session") && !hasCmd("xfce4-screensaver") {
		out = append(out, "xfce4-screensaver not installed")
	}
	return out
}

func runScreenLock(a *Agent) (string, string) {
	env, dm := desktop()
	if env == "" && dm == "" {
		return na, "no desktop"
	}
	sl := a.screenLockPolicy()
	if sl.seconds == 0 {
		return fail, "screen lock not declared"
	}
	missing := unenforced(env)
	// databases compiled 0600 (dconf update under the agent's UMask=0077)
	// are unreadable for sessions: the settings would not apply
	for _, f := range []string{"/etc/dconf/db/local", "/etc/dconf/db/gdm"} {
		if st, err := os.Stat(f); err == nil && st.Mode().Perm()&0o004 == 0 {
			missing = append(missing, f+" (not readable for sessions)")
		}
	}
	for f, want := range lockTargets(sl) {
		if readFile(f) != want {
			missing = append(missing, f)
		}
	}
	if gdmHidesUsers(sl) && !gdmProfileOK() {
		missing = append(missing, gdmProfile)
	}
	if !sl.allowAutologin {
		missing = append(missing, autologinOn()...)
	}
	if exists(dconfSettings) && !strings.Contains(readFile("/etc/dconf/profile/user"), "system-db:local") {
		missing = append(missing, "/etc/dconf/profile/user")
	}
	if exists(dconfSettings) {
		missing = append(missing, dconfProfileOverrides(graphicalSessions())...)
	}
	for _, s := range idleSessions(sl.seconds) {
		switch {
		case !s.locked:
			missing = append(missing, s.user+": no idle lock running in the "+s.kind+" session")
		case s.kind == "x11" && xTimeout(s) != sl.seconds:
			missing = append(missing, s.user+": X screensaver timeout is not "+strconv.Itoa(sl.seconds)+" s")
		}
	}
	if len(missing) > 0 {
		return fail, "not enforced: " + strings.Join(missing, ", ")
	}
	return pass, fmt.Sprintf("locks after %d s on every desktop, users cannot change it", sl.seconds)
}

func fixScreenLock(a *Agent) error {
	sl := a.screenLockPolicy()
	if sl.seconds == 0 {
		return errors.New("screen lock not declared")
	}
	var errs []error
	dconfChanged := false
	for f, want := range lockTargets(sl) {
		changed, err := writeIfChanged(f, want, 0o644)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if changed && strings.HasPrefix(f, "/etc/dconf/") {
			dconfChanged = true
		}
	}
	if gdmHidesUsers(sl) {
		changed, err := ensureGDMProfile()
		errs = append(errs, err)
		dconfChanged = dconfChanged || changed
	}
	removed, err := removeStaleLockFiles(lockTargets(sl))
	errs = append(errs, err, dconfUpdate(dconfChanged || removed, exists(dconfSettings)))
	if !sl.allowAutologin {
		errs = append(errs, disableAutologin())
	}
	if hasCmd("xfce4-session") && !hasCmd("xfce4-screensaver") {
		if err := a.host.install("xfce4-screensaver"); err != nil {
			errs = append(errs, err)
		}
	}
	a.ensureIdleLocks()
	return errors.Join(errs...)
}

// staleLockFiles are the files lockTargets may write that the agent removes
// again once they drop out of the targets. The GDM profile stays: GDM ships
// the same file itself.
var staleLockFiles = []string{dconfSettings, dconfLocks, gdmSettings, kdeLock, xfceLock, swayLock, sddmConf, lightdmConf}

// removeStaleLockFiles deletes the files LiMDM wrote that targets no longer
// has (a login screen key turned off, the declaration removed); it reports
// whether a dconf file went, which needs dconf update.
func removeStaleLockFiles(targets map[string]string) (bool, error) {
	dconf := false
	var errs []error
	for _, f := range staleLockFiles {
		if _, ok := targets[f]; ok || !strings.Contains(readFile(f), "Managed by LiMDM") {
			continue
		}
		if err := os.Remove(f); err != nil {
			errs = append(errs, err)
			continue
		}
		dconf = dconf || strings.HasPrefix(f, "/etc/dconf/")
	}
	return dconf, errors.Join(errs...)
}

// revertScreenLock removes the screen lock and login screen files once the
// declaration is gone; fixScreenLock does it for the keys of a declaration.
func (a *Agent) revertScreenLock() error {
	if a.pol.ScreenLockSeconds > 0 {
		return nil
	}
	removed, err := removeStaleLockFiles(nil)
	if !removed {
		return err
	}
	return errors.Join(err, dconfUpdate(true, false))
}

// ---- idle lock for compositors and window managers ----

type idleSession struct {
	user, uid, kind string // kind: wayland (wlroots style) or x11
	env             []string
	locked          bool // the agent's own idle locker runs in this session
	screenLocked    bool // a screen locker shows right now
}

// compositors that need an external idle locker
var (
	waylandCompositors = []string{"sway", "Hyprland", "river", "labwc", "niri", "wayfire"}
	x11WindowManagers  = []string{"i3", "bspwm", "openbox", "awesome", "herbstluftwm"}
)

// idleFallback holds lockers started directly where systemd-run --user
// could not reach the user's service manager (uid -> process).
var (
	idleMu       sync.Mutex
	idleFallback = map[string]*os.Process{}
)

// idleLocker is the agent's idle locker for a session kind, nil when its
// tools are missing.
func idleLocker(kind string, seconds int) []string {
	switch {
	case kind == "wayland" && hasCmd("swayidle") && hasCmd("swaylock"):
		return append([]string{"swayidle"}, swayIdleArgs(seconds)...)
	case kind == "x11" && hasCmd("xss-lock") && hasCmd("i3lock"):
		return []string{"xss-lock", "--transfer-sleep-lock", "--", "i3lock", "-n", "-c", "000000"}
	}
	return nil
}

// ownLockerRuns: only the agent's own locker counts, never a process that
// merely has a locker's name. The limdm-idle-lock unit lives in the user's
// own service manager, where the user can start anything under that name:
// its main process must run the trusted locker binary with the agent's
// arguments (argv).
func ownLockerRuns(s graphicalSession, argv []string) bool {
	if argvUser(s.user) != nil {
		return false
	}
	out, err := run(10*time.Second, "systemctl", "--user", "--machine="+s.user+"@.host", "show", "-p", "MainPID", "--value", "limdm-idle-lock")
	if pid := strings.TrimSpace(out); err == nil && len(argv) > 0 && pid != "" && pid != "0" &&
		trustedExe(pid, map[string]bool{argv[0]: true}) && sameArgs(readFile("/proc/"+pid+"/cmdline"), argv) {
		return true
	}
	idleMu.Lock()
	defer idleMu.Unlock()
	p := idleFallback[s.uid]
	if p == nil {
		return false
	}
	if p.Signal(syscall.Signal(0)) != nil {
		delete(idleFallback, s.uid)
		return false
	}
	return true
}

// sameArgs: a /proc cmdline runs argv (the program by any path).
func sameArgs(cmdline string, argv []string) bool {
	got := strings.Split(strings.TrimSuffix(cmdline, "\x00"), "\x00")
	return len(got) == len(argv) && filepath.Base(got[0]) == argv[0] && slices.Equal(got[1:], argv[1:])
}

// userProcs maps uid to the names of its running processes: the command
// name and the binary (a symbolic link renames the command, not the binary).
func userProcs() map[string]map[string]bool {
	procs := map[string]map[string]bool{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		comm, err := os.ReadFile(d + "/comm")
		if err != nil {
			continue
		}
		var st syscall.Stat_t
		if syscall.Stat(d, &st) != nil {
			continue
		}
		uid := strconv.FormatUint(uint64(st.Uid), 10)
		if procs[uid] == nil {
			procs[uid] = map[string]bool{}
		}
		procs[uid][strings.TrimSpace(string(comm))] = true
		if exe, err := os.Readlink(d + "/exe"); err == nil {
			procs[uid][filepath.Base(exe)] = true
		}
	}
	return procs
}

// idleSessions lists graphical sessions of compositors and window managers
// without a screen locker of their own, and whether the agent's locker runs
// (for an idle time of seconds).
func idleSessions(seconds int) []idleSession {
	procs := userProcs()
	var res []idleSession
	for _, s := range graphicalSessions() {
		p := procs[s.uid]
		kind := ""
		for _, c := range waylandCompositors {
			if p[c] {
				kind = "wayland"
			}
		}
		for _, c := range x11WindowManagers {
			if p[c] {
				kind = "x11"
			}
		}
		if kind == "" {
			continue // a desktop environment with its own locker, configured above
		}
		res = append(res, idleSession{user: s.user, uid: s.uid, kind: kind, env: s.env, locked: ownLockerRuns(s, idleLocker(kind, seconds)), screenLocked: lockerRunning(p)})
	}
	return res
}

// xTimeout reads the X screensaver timeout of a session (seconds, 0 = off).
func xTimeout(s idleSession) int {
	out, err := runInSession(10*time.Second, s.user, s.uid, s.env, "xset", "q")
	if err != nil {
		return -1
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "timeout:" {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return -1
}

// remediatesScreenLock: the idle locker is a change on the device, so it
// follows the same rules as every other remediation.
func (a *Agent) remediatesScreenLock() bool {
	pol := a.policy()
	p := pol.Compliance
	return pol.ScreenLockSeconds > 0 && p.Remediate && p.Level >= 1 && !slices.Contains(p.Exclude, "desktop.screenlock")
}

// ensureIdleLocks starts the agent's locker in sessions that lack it and
// sets the X screensaver timeout; run every minute so ending it does not help.
func (a *Agent) ensureIdleLocks() {
	if !a.remediatesScreenLock() {
		return
	}
	seconds := a.policy().ScreenLockSeconds
	for _, s := range idleSessions(seconds) {
		if s.kind == "x11" && hasCmd("xset") && xTimeout(s) != seconds {
			// xss-lock follows the X screensaver timeout; a user's "xset s off" is undone here
			_, _ = runInSession(10*time.Second, s.user, s.uid, s.env, "xset", "s", strconv.Itoa(seconds), strconv.Itoa(seconds))
		}
		if s.locked {
			continue
		}
		argv := idleLocker(s.kind, seconds)
		if argv == nil {
			continue // tools missing: ensureDependencies installs them
		}
		if err := argvUser(s.user); err != nil {
			a.log.Warn("starting the idle lock failed", "err", err)
			continue
		}
		// a unit of that name the user started is not the agent's: replaced
		_, _ = run(10*time.Second, "systemctl", "--user", "--machine="+s.user+"@.host", "stop", "limdm-idle-lock")
		args := []string{"--user", "--machine=" + s.user + "@.host", "--collect", "--quiet", "--unit=limdm-idle-lock"}
		for _, kv := range s.env {
			args = append(args, "--setenv="+kv)
		}
		if _, err := run(30*time.Second, "systemd-run", append(args, argv...)...); err != nil {
			// like the desktop helper: start it directly when the user manager is out of reach
			proc, err2 := startInSession(0, s.user, s.env, argv[0], argv[1:]...)
			if err2 != nil {
				a.log.Warn("starting the idle lock failed", "user", s.user, "err", errors.Join(err, err2))
				continue
			}
			idleMu.Lock()
			idleFallback[s.uid] = proc
			idleMu.Unlock()
		}
		a.event("started the idle screen lock for %s (%s session)", s.user, s.kind)
	}
}

// ---- small INI helpers (GDM's custom.conf) ----

func iniValue(s, section, key string) string {
	cur := ""
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			cur = t[1 : len(t)-1]
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok && cur == section && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// setINIValue sets key in section, adding the section or key if needed.
func setINIValue(s, section, key, value string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	cur, inserted := "", false
	sectionEnd := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			if cur == section && sectionEnd < 0 {
				sectionEnd = i
			}
			cur = t[1 : len(t)-1]
			continue
		}
		if k, _, ok := strings.Cut(t, "="); ok && cur == section && strings.TrimSpace(k) == key {
			lines[i] = key + "=" + value
			inserted = true
		}
	}
	if !inserted {
		switch {
		case cur == section && sectionEnd < 0:
			lines = append(lines, key+"="+value)
		case sectionEnd >= 0:
			lines = append(lines[:sectionEnd], append([]string{key + "=" + value}, lines[sectionEnd:]...)...)
		default:
			lines = append(lines, "", "["+section+"]", key+"="+value)
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// dconfUpdate makes sure the user profile reads the local system database
// (when local has settings), compiles the databases when something changed and repairs the modes (dconfReadable).
func dconfUpdate(changed, local bool) error {
	var errs []error
	profile := readFile("/etc/dconf/profile/user")
	if local && !strings.Contains(profile, "system-db:local") {
		if profile == "" {
			profile = "user-db:user\n"
		}
		if _, err := writeIfChanged("/etc/dconf/profile/user", strings.TrimRight(profile, "\n")+"\nsystem-db:local\n", 0o644); err != nil {
			errs = append(errs, err)
		}
		changed = true
	}
	if changed {
		if _, err := sh("dconf", "update"); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(append(errs, dconfReadable())...)
}

// dconfReadable repairs the modes of the compiled dconf databases. dconf
// update inherits the agent's UMask=0077 and writes them 0600, so sessions
// and the greeter could not read the locked settings at all.
func dconfReadable() error {
	var errs []error
	for _, dir := range []string{"/etc/dconf", "/etc/dconf/db", "/etc/dconf/profile"} {
		if st, err := os.Stat(dir); err == nil && st.IsDir() && st.Mode().Perm() != 0o755 {
			errs = append(errs, os.Chmod(dir, 0o755)) //nolint:gosec // read by every session
		}
	}
	for _, dir := range []string{"/etc/dconf/db", "/etc/dconf/profile"} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() && info.Mode().Perm() != 0o644 {
				errs = append(errs, os.Chmod(p, 0o644)) //nolint:gosec // compiled settings, read by every session
			}
		}
	}
	return errors.Join(errs...)
}
