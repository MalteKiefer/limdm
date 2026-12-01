package agent

import (
	"os"
	"strings"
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
	return files
}

const debPreRemove = "/var/lib/dpkg/info/limdm-agent.prerm"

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
	case hasCmd("rpm"):
		if _, err := run(30*time.Second, "rpm", "-q", "--quiet", "limdm-agent"); err != nil {
			return nil
		}
		out, _ = run(2*time.Minute, "rpm", "-V", "--nomtime", "--nouser", "--nogroup", "--nomode", "limdm-agent")
	default:
		return nil
	}
	return verifyIssues(out)
}

// verifyIssues reads "dpkg --verify" or "rpm -V" output: a changed digest
// (third flag 5) or a missing file, configuration files excepted.
func verifyIssues(out string) []string {
	var issues []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || len(f) == 3 && f[1] == "c" {
			continue
		}
		if f[0] == "missing" || len(f[0]) >= 3 && f[0][2] == '5' {
			issues = append(issues, f[len(f)-1]+" differs from the packaged file")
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
	for _, u := range guardedUnits {
		out, _ := run(30*time.Second, "systemctl", "show", "--property=FragmentPath,DropInPaths", u.name)
		frag, dropins := unitFiles(out)
		issues = append(issues, overridesOf(u.name, u.content, frag, dropins, readFile)...)
	}
	files := guardedFiles()
	for _, f := range sortedKeys(files) {
		if readFile(f) != files[f] {
			issues = append(issues, f+" differs from the packaged file")
		}
	}
	issues = append(issues, packageVerify()...)
	return reportOnce(unitOverrides, strings.Join(issues, "; "))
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
// content, and drop ins other than the package removal's release and the
// agent's own proxy environment.
func overridesOf(unit, want, frag string, dropins []string, read func(string) string) []string {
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
		case d == "/run/systemd/system/"+unit+".d/release.conf" && read(d) == releaseDropIn:
		case unit == agentUnit && d == proxyUnit && ownProxyDropIn(read(d)):
		default:
			out = append(out, unit+" is overridden by "+d)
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
