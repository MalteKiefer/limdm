package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/packaging"
)

// Integrity of the packaged tamper protection: the units of the agent and
// its watchdog, and the scripts they run, must be the ones this agent was
// packaged with. A drop in with ExecStart=/bin/true, an edited unit or a
// watchdog script replaced with "exit 0" disable management without
// stopping anything systemd would report.

const (
	watchdogHealthFile = stateDir + "/watchdog-health" // the watchdog problem last reported
	// releaseDropIn is what the package removal writes to lift the stop
	// protection (packaging/agent-preremove.sh); any other content counts.
	releaseDropIn = "[Unit]\nRefuseManualStop=no\n"
	// a hook of the same name in pacman's HookDir overrides the packaged one
	removeHookPath   = "/usr/share/libalpm/hooks/limdm-agent-remove.hook"
	hookOverridePath = "/etc/pacman.d/hooks/limdm-agent-remove.hook"
)

// guardedUnits are the packaged units and their content.
var guardedUnits = []struct{ name, content string }{
	{agentUnit, packaging.AgentService},
	{watchdogService, packaging.WatchdogService},
	{watchdogTimer, packaging.WatchdogTimer},
}

// guardedFiles are the packaged scripts; the pacman hook and its script
// exist only in the Arch package and are checked where the hook is.
func guardedFiles() map[string]string {
	files := map[string]string{"/usr/lib/limdm/limdm-watchdog.sh": packaging.WatchdogScript}
	if exists(removeHookPath) {
		files[removeHookPath] = packaging.RemoveHook
		files["/usr/lib/limdm/limdm-check-release.sh"] = packaging.CheckReleaseScript
	}
	// deb: the removal gate and its report live in the maintainer script
	if exists(debPreRemove) {
		files[debPreRemove] = packaging.PreRemoveScript
	}
	// runit: the run scripts are what the services start; a missing one
	// reads as differing
	if runit() {
		for f, c := range runitFiles() {
			files[f] = c
		}
	}
	return files
}

const debPreRemove = "/var/lib/dpkg/info/limdm-agent.prerm"

// runitFiles are the packaged runit service files at their installed paths.
func runitFiles() map[string]string {
	return map[string]string{
		filepath.Join(svDir, runitAgent, "run"):           packaging.RunitAgentRun,
		filepath.Join(svDir, runitAgent, "log", "run"):    packaging.RunitAgentLogRun,
		filepath.Join(svDir, runitAgent, "finish"):        packaging.RunitAgentFinish,
		filepath.Join(svDir, runitAgent, "control", "d"):  packaging.RunitAgentControl,
		filepath.Join(svDir, runitAgent, "control", "x"):  packaging.RunitAgentControl,
		filepath.Join(svDir, runitWatchdog, "run"):        packaging.RunitWatchdogRun,
		filepath.Join(svDir, runitWatchdog, "log", "run"): packaging.RunitWatchdogLogRun,
	}
}

// packageVerify reports packaged files of the agent whose content changed or
// that are missing (a binary replaced by a wrapper), as dpkg or rpm verify
// them against the package's checksums.
// ponytail: a check during a package upgrade may see the new binary before
// the new checksums and report it once; reportOnce clears it on the next run.
func packageVerify() []string {
	var out string
	switch {
	case exists("/var/lib/dpkg/info/limdm-agent.md5sums") && hasCmd("dpkg"):
		out, _ = run(2*time.Minute, "dpkg", "--verify", "limdm-agent")
	case hasCmd("xbps-pkgdb"):
		if _, err := run(30*time.Second, "xbps-query", "limdm-agent"); err != nil {
			return nil
		}
		out, _ = run(2*time.Minute, "xbps-pkgdb", "limdm-agent")
		return append(xbpsVerifyIssues(out), xbpsScriptIssues(xbpsQueryProp)...)
	case hasCmd("rpm"):
		if _, err := run(30*time.Second, "rpm", "-q", "--quiet", "limdm-agent"); err != nil {
			return nil
		}
		out, _ = run(2*time.Minute, "rpm", "-V", "--nomtime", "limdm-agent")
	default:
		return nil
	}
	return verifyIssues(out)
}

// verifyIssues reads "dpkg --verify" or "rpm -V" output: a changed digest
// (third flag 5) or a missing file, and with rpm a changed mode (M), owner
// (U), group (G) or file capabilities (P): a world writable watchdog script,
// a setuid binary or one with cap_setuid is a way to root. Configuration
// files are left out.
func verifyIssues(out string) []string {
	var issues []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || len(f) == 3 && f[1] == "c" {
			continue
		}
		switch {
		case f[0] == "missing" || len(f[0]) >= 3 && f[0][2] == '5':
			issues = append(issues, f[len(f)-1]+" differs from the packaged file")
		case len(f[0]) >= 7 && (f[0][1] == 'M' || f[0][5] == 'U' || f[0][6] == 'G'):
			issues = append(issues, f[len(f)-1]+" has another mode or owner than packaged")
		case len(f[0]) >= 9 && f[0][8] == 'P':
			issues = append(issues, f[len(f)-1]+" has other capabilities than packaged")
		}
	}
	return issues
}

// xbpsVerifyIssues reads "xbps-pkgdb <pkg>" output: a file whose SHA256
// differs ("ERROR: limdm-agent: hash mismatch for /usr/bin/limdm-agent."),
// a missing one ("unexistent file") and a changed symlink. xbps records no
// modes or owners.
func xbpsVerifyIssues(out string) []string {
	var issues []string
	for _, l := range strings.Split(out, "\n") {
		for _, m := range []string{"hash mismatch for ", "unexistent file ", "modified symlink "} {
			_, f, ok := strings.Cut(l, m)
			if !ok {
				continue
			}
			if m == "modified symlink " {
				f, _, _ = strings.Cut(f, " points to ")
			}
			if f = strings.TrimSuffix(strings.TrimSpace(f), "."); f != "" {
				issues = append(issues, f+" differs from the packaged file")
			}
		}
	}
	return issues
}

// integrityChanges reports overrides and changes of the packaged units and
// scripts, each state once (the agent and the watchdog both check).
// ponytail: compares with the files this binary embeds, so an agent binary
// rolled back without its package reports the newer package's files once.
func integrityChanges() []string {
	// a package update replaced this binary: its files are the new ones,
	// the restarted agent checks them
	if exe, _ := os.Readlink("/proc/self/exe"); strings.HasSuffix(exe, " (deleted)") {
		return nil
	}
	var issues []string
	// the removal's release drop in counts only while the removal may run
	// (removal-check, as the package script asks it); otherwise it lifts
	// the stop protection and goes
	released := RemovalCheck() != 1
	units := guardedUnits
	if runit() {
		units = nil // no units; the run scripts are guarded files
	}
	for _, u := range units {
		out, _ := run(30*time.Second, "systemctl", "show", "--property=FragmentPath,DropInPaths", u.name)
		frag, dropins := unitFiles(out)
		issues = append(issues, overridesOf(u.name, u.content, frag, dropins, released, readFile)...)
	}
	if !released {
		removeReleaseDropIns()
	}
	issues = append(issues, dirModeIssues(guardedDirs, os.Lstat)...)
	files := guardedFiles()
	for _, f := range sortedKeys(files) {
		if readFile(f) != files[f] {
			issues = append(issues, f+" differs from the packaged file")
		}
	}
	var removed []string
	if runit() {
		issues = append(issues, runitModeIssues(sortedKeys(files))...)
		var left []string
		removed, left = runitExtras(svDir, !released)
		issues = append(issues, left...)
	}
	issues = append(issues, packageVerify()...)
	return append(removed, reportOnce(unitOverrides, strings.Join(issues, "; "))...)
}

// unitFiles reads FragmentPath and DropInPaths of a systemctl show output.
func unitFiles(out string) (frag string, dropins []string) {
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "FragmentPath":
			frag = v
		case "DropInPaths":
			dropins = strings.Fields(v)
		}
	}
	return frag, dropins
}

// overridesOf lists what replaces, changes or extends a packaged unit:
// a unit file outside the package directories, a packaged file with other
// content, and drop ins other than the package removal's release (while
// released), the agent's own proxy environment and harmless vendor drop
// ins for all services.
func overridesOf(unit, want, frag string, dropins []string, released bool, read func(string) string) []string {
	var out []string
	switch {
	case frag == "": // not loaded: ensureUnit reports what it cannot start
	case !strings.HasPrefix(frag, "/usr/lib/systemd/") && !strings.HasPrefix(frag, "/lib/systemd/"):
		out = append(out, unit+" is overridden by "+frag)
	case read(frag) != want:
		out = append(out, frag+" differs from the packaged file")
	}
	for _, d := range dropins {
		switch {
		case d == releaseDropInPath(unit) && read(d) == releaseDropIn && released:
		case d == releaseDropInPath(unit) && read(d) == releaseDropIn:
			out = append(out, unit+" is overridden by "+d+" without a release from the console, removed")
		case unit == agentUnit && d == proxyUnit && ownProxyDropIn(read(d)):
		case vendorDropIn(d, read(d)):
		default:
			out = append(out, unit+" is overridden by "+d)
		}
	}
	return out
}

// harmlessDropInKeys leave the guard alone: how systemd ends a service that
// does not stop in time.
var harmlessDropInKeys = map[string]bool{"TimeoutStopFailureMode": true, "TimeoutAbortSec": true}

// vendorDropIn: a drop in for all services or timers in the package
// directories (/usr/lib/systemd/system/service.d/10-timeout-abort.conf of
// Fedora's systemd) that sets only harmless keys. Drop ins in /etc and /run,
// and ones for the agent's units by name, always count.
func vendorDropIn(path, content string) bool {
	dir := filepath.Dir(path)
	if dir != "/usr/lib/systemd/system/service.d" && dir != "/lib/systemd/system/service.d" &&
		dir != "/usr/lib/systemd/system/timer.d" && dir != "/lib/systemd/system/timer.d" {
		return false
	}
	keys := 0
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "" || l[0] == '#' || l[0] == ';' || l == "[Service]" || l == "[Timer]":
		default:
			k, _, ok := strings.Cut(l, "=")
			// a trailing backslash continues the value on the next line
			if !ok || !harmlessDropInKeys[strings.TrimSpace(k)] || strings.HasSuffix(l, "\\") {
				return false
			}
			keys++
		}
	}
	return keys > 0
}

func releaseDropInPath(unit string) string { return "/run/systemd/system/" + unit + ".d/release.conf" }

// removeReleaseDropIns deletes the release drop ins of the guarded units
// left without a release (written by hand, or by an aborted removal), so
// the stop protection holds again.
func removeReleaseDropIns() {
	removed := false
	for _, u := range guardedUnits {
		removed = os.Remove(releaseDropInPath(u.name)) == nil || removed
	}
	if removed {
		_, _ = sh("systemctl", "daemon-reload")
	}
}

// guardedDir is an agent directory, owned by root, and its widest mode.
type guardedDir struct {
	path string
	max  os.FileMode
}

// guardedDirs: /run/limdm holds the socket users reach.
var guardedDirs = []guardedDir{{configDir, 0o700}, {stateDir, 0o700}, {"/run/limdm", 0o755}}

// dirModeIssues reports guarded directories not owned by root, replaced by
// something else (a symlink), or with permissions beyond their maximum:
// dpkg verifies no modes, and a writable state directory lets anyone
// change what root reads.
func dirModeIssues(dirs []guardedDir, lstat func(string) (os.FileInfo, error)) []string {
	var out []string
	for _, d := range dirs {
		fi, err := lstat(d.path)
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !fi.IsDir():
			out = append(out, d.path+" is not a directory")
		case ok && (st.Uid != 0 || st.Gid != 0):
			out = append(out, d.path+" is not owned by root")
		case fi.Mode().Perm()&^d.max != 0:
			out = append(out, fmt.Sprintf("%s has mode %04o, at most %04o expected", d.path, fi.Mode().Perm(), d.max))
		}
	}
	return out
}

// ownProxyDropIn: the proxy drop in as applyProxy writes it, only proxy
// variables.
func ownProxyDropIn(content string) bool {
	rest, ok := strings.CutPrefix(content, managedHeader+"[Service]\n")
	if !ok {
		return false
	}
	for _, l := range strings.Split(strings.TrimSuffix(rest, "\n"), "\n") {
		k, _, _ := strings.Cut(strings.TrimPrefix(l, "Environment="), "=")
		if !strings.HasPrefix(l, "Environment=") || !strings.EqualFold(k, "http_proxy") && !strings.EqualFold(k, "https_proxy") && !strings.EqualFold(k, "no_proxy") {
			return false
		}
	}
	return true
}

// removeHookOverride deletes a hook in pacman's HookDir that overrides or
// disables (a link to /dev/null) the packaged removal hook.
func removeHookOverride() []string {
	if _, err := os.Lstat(hookOverridePath); err != nil || !exists(removeHookPath) {
		return nil
	}
	if err := os.Remove(hookOverridePath); err != nil {
		return []string{hookOverridePath + " overrides the removal hook, removing it failed"}
	}
	return []string{hookOverridePath + " overrode the removal hook, removed"}
}

// watchdogHealth reports a watchdog service whose last run failed (a drop in
// or a broken script would show here before anything else).
func watchdogHealth() []string {
	out, _ := run(30*time.Second, "systemctl", "show", "--property=Result", "--value", watchdogService)
	msg := ""
	if r := strings.TrimSpace(out); r != "" && r != "success" {
		msg = watchdogService + " failed its last run (" + r + ")"
	}
	return reportOnce(watchdogHealthFile, msg)
}

// reportOnce returns msg when it differs from the one saved in file and
// saves it; an empty msg clears the file.
func reportOnce(file, msg string) []string {
	if old, _ := os.ReadFile(file); string(old) == msg {
		return nil
	}
	if msg == "" {
		_ = os.Remove(file)
		return nil
	}
	_ = os.WriteFile(file, []byte(msg), 0o600)
	return []string{msg}
}
