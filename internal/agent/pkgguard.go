package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Package manager guards of the store lock. polkit stops users, but not
// root: sudo dnf, sudo apt and sudo pacman install around the lock. While
// the lock is on, a dnf (dnf4 plugin, dnf5 actions), apt (DPkg::Pre-Invoke)
// and pacman (PreTransaction hook) guard refuses every transaction the
// agent did not start. The agent marks its own runs with pkgRunEnv set to
// a random token it holds in pkgRunFile while they last; transient units
// read it from pkgRunEnvPath (0600), not from systemd-run's argv, which
// every local user can read. The distribution's automatic updates
// (unattended-upgrades, dnf-automatic) pass and leave a time stamp in
// pkgAutoPath for the history scan. zypper's commit hooks cannot abort and
// xbps and apk have no hooks: there the lock only detects (package
// history). root can still remove a guard: the next cycle restores it and
// reports store_guard_removed.

const (
	pkgRunEnv   = "LIMDM_PKG_RUN"
	pkgGuardMsg = "Software is installed through LiMDM on this device (store lock). Ask IT."
	// absolute paths as the guards see them; pkgRoot prefixes them for the agent
	storeLockMarker = "/etc/limdm/store-lock"
	pkgRunPath      = "/run/limdm/pkg-run"
	pkgRunEnvPath   = "/run/limdm/pkg-run.env" // EnvironmentFile of the transient units
	pkgRunDir       = pkgRunPath + ".d"        // a file per own run token (beginOwnRun)
	pkgAutoPath     = "/run/limdm/pkg-auto"    // a line per pass of an automatic update unit (Unix time)
	pkgGuardPath    = "/usr/libexec/limdm/pkg-guard"
	aptGuardPath    = "/etc/apt/apt.conf.d/50limdm-lock"
	pacmanGuardPath = "/etc/pacman.d/hooks/00-limdm-lock.hook"
	dnf5GuardPath   = "/etc/dnf/libdnf5-plugins/actions.d/limdm-lock.actions"
	dnf4ConfPath    = "/etc/dnf/plugins/limdm_lock.conf"
	dnf4PluginGlob  = "/usr/lib/python3*/site-packages/dnf-plugins"
	// autoUnits are the distribution's automatic update units (a line of
	// /proc/self/cgroup): without an OS update rule they keep installing
	// security updates. root could run a transaction in such a unit, but
	// root can remove the guards as well.
	autoUnits = `/(apt-daily-upgrade|unattended-upgrades|dnf-automatic[a-z-]*|dnf5-automatic)\.service$`
)

var (
	// pkgRoot is "/" on a device; tests point it at a temporary directory.
	pkgRoot = "/"
	// pkgGuardState keeps the sha256 of each guard file as the agent last
	// wrote it: a file that differs from it was changed by someone else.
	pkgGuardState = stateDir + "/pkg-guard.json"
	pkgAdoptPoll  = time.Minute
	// pkgUnitsActive reports a transaction unit or self update unit of an
	// earlier agent process still running (tests replace it).
	pkgUnitsActive = func() bool {
		if !systemd() {
			return false // ponytail: OpenRC and runit detach the self update; its token goes at the restart
		}
		out, err := run(30*time.Second, "systemctl", "list-units", "--state=active", "--plain", "--no-legend", "limdm-pkg-*", "limdm-agent-update-*", "limdm-hook-*")
		return err == nil && strings.TrimSpace(out) != ""
	}
)

func rp(p string) string { return filepath.Join(pkgRoot, p) }

// pkgRunTok is the token of the agent's package manager runs: one for all
// runs that overlap, so a second run never invalidates the first one's.
var pkgRunTok struct {
	sync.Mutex
	n     int
	token string
}

// beginPkgRun returns the token for a package manager run and the function
// that ends the run; the token file goes when the last run ends. A failed
// write leaves the guards closed: the run fails with the guard's message.
func beginPkgRun() (string, func()) {
	pkgRunTok.Lock()
	defer pkgRunTok.Unlock()
	if pkgRunTok.n == 0 {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		pkgRunTok.token = hex.EncodeToString(b)
		f := rp(pkgRunPath)
		_ = mkdirReadable(filepath.Dir(f))
		for p, c := range map[string]string{f: pkgRunTok.token, rp(pkgRunEnvPath): pkgRunEnv + "=" + pkgRunTok.token + "\n"} {
			_ = os.Remove(p) // a stale one keeps its mode otherwise
			_ = os.WriteFile(p, []byte(c), 0o600)
		}
	}
	pkgRunTok.n++
	return pkgRunTok.token, endPkgRun()
}

// endPkgRun returns the function that ends one run, once; the last run
// removes the token files.
func endPkgRun() func() {
	return sync.OnceFunc(func() {
		pkgRunTok.Lock()
		defer pkgRunTok.Unlock()
		if pkgRunTok.n--; pkgRunTok.n == 0 {
			_ = os.Remove(rp(pkgRunPath))
			_ = os.Remove(rp(pkgRunEnvPath))
			pkgRunTok.token = ""
		}
	})
}

// beginOwnRun gives one run its own token, valid while its file in
// pkgRunDir exists: a package manager hook or the install script of a
// custom install. Unlike the shared token, which lives while any run
// overlaps, a child such a run leaves behind cannot use it once the run
// ended. end removes it.
func beginOwnRun() (tok string, end func()) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok = hex.EncodeToString(b)
	f := filepath.Join(rp(pkgRunDir), tok)
	_ = mkdirReadable(filepath.Dir(rp(pkgRunDir)))
	_ = os.Mkdir(rp(pkgRunDir), 0o700)
	_ = os.WriteFile(f, nil, 0o600) // a failed write leaves the guards closed
	noted := notePkgRun()
	return tok, sync.OnceFunc(func() { _ = os.Remove(f); noted() })
}

// dropOwnRuns removes the own run tokens created before t: those of an
// earlier agent process.
func dropOwnRuns(t time.Time) {
	files, _ := filepath.Glob(filepath.Join(rp(pkgRunDir), "*"))
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().Before(t) {
			_ = os.Remove(f)
		}
	}
}

// adoptPkgRun runs at the agent's start. A transaction unit or self update
// of the previous agent process carries its token: the token stays until
// those units end (a new one would break their next dpkg or pacman call),
// then it goes with the run windows they left open. Without such a unit a
// stale token goes at once: it would let anyone who reads it pass.
func adoptPkgRun(ctx context.Context) {
	started := time.Now()
	active := pkgUnitsActive()
	b, err := os.ReadFile(rp(pkgRunPath))
	shared := err == nil && len(b) > 0 && active
	if !shared {
		_ = os.Remove(rp(pkgRunPath))
		_ = os.Remove(rp(pkgRunEnvPath))
	}
	if !active {
		dropOwnRuns(started)
		closeOpenRuns(started)
		return
	}
	end := func() {}
	if shared {
		pkgRunTok.Lock()
		if pkgRunTok.n == 0 {
			pkgRunTok.token = strings.TrimSpace(string(b))
		}
		pkgRunTok.n++
		pkgRunTok.Unlock()
		end = endPkgRun()
	}
	// a hook unit of the previous process keeps its own token until it ends
	go func() {
		t := time.NewTicker(pkgAdoptPoll)
		defer t.Stop()
		for pkgUnitsActive() {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		end()
		dropOwnRuns(started)
		closeOpenRuns(started)
	}()
}

// withPkgRun adds the token to env for a package transaction run as root
// (pkgTransaction; flatpak is not guarded); done ends the run. Other
// commands get env unchanged.
func withPkgRun(asRoot bool, name string, args, env []string) ([]string, func()) {
	if !asRoot || name == "flatpak" || !pkgTransaction(name, args) {
		return env, func() {}
	}
	tok, done := beginPkgRun()
	noted := notePkgRun() // the history scan skips it (pkghistory.go)
	return append(env[:len(env):len(env)], pkgRunEnv+"="+tok), func() { done(); noted() }
}

// runPkgRun runs a command that calls package managers itself (sh -c dnf
// for a local rpm, xbps, an artifact script) with the run token as root.
func runPkgRun(timeout time.Duration, name string, args ...string) (string, error) {
	tok, done := beginPkgRun()
	defer done()
	defer notePkgRun()()
	return runAs(nil, []string{pkgRunEnv + "=" + tok}, timeout, name, args...)
}

// pkgGuardSh is the guard the apt, pacman and dnf5 hooks call. dnf5's
// actions and some hook runners may not hand the environment on, so a
// parent process's (the package manager's) counts too, but only one of
// root: a user's shell above sudo may carry the token, sudo drops it.
func pkgGuardSh(marker, tokenFile, autoFile, cgroup string) string {
	return `#!/bin/sh
# Managed by LiMDM: store lock guard of the package managers.
[ -e '` + marker + `' ] || exit 0
if grep -qE '` + autoUnits + `' '` + cgroup + `' 2>/dev/null; then
	mkdir -p '` + filepath.Dir(autoFile) + `' 2>/dev/null
	date +%s >>'` + autoFile + `' 2>/dev/null
	exit 0
fi
tok=$(cat '` + tokenFile + `' 2>/dev/null)
# the shared token, or a run's own token while its file exists
ok() {
	case $1 in '' | *[!0-9a-f]*) return 1 ;; esac
	[ "$1" = "$tok" ] || [ -e '` + tokenFile + `.d/'"$1" ]
}
ok "$` + pkgRunEnv + `" && exit 0
p=$PPID
i=0
while [ "$i" -lt 8 ] && [ -n "$p" ] && [ "$p" -gt 1 ]; do
	if [ "$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "/proc/$p/status" 2>/dev/null)" = 0 ]; then
		ok "$(tr '\000' '\n' <"/proc/$p/environ" 2>/dev/null | sed -n 's/^` + pkgRunEnv + `=//p' | head -n 1)" && exit 0
	fi
	p=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$p/status" 2>/dev/null)
	i=$((i + 1))
done
echo '` + pkgGuardMsg + `' >&2
exit 1
`
}

// dnf4Plugin refuses the transaction in pre_transaction: resolved also
// runs for the agent's dry runs (remove --assumeno). It makes pkg-guard's
// check itself and reads the token from dnf's own environment only.
func dnf4Plugin() string {
	return `# Managed by LiMDM: store lock guard of dnf.
import os
import re
import time

import dnf
import dnf.exceptions

AUTO = re.compile(r"` + autoUnits + `", re.M)


class LimdmLock(dnf.Plugin):
    name = "limdm_lock"

    def pre_transaction(self):
        if not os.path.exists("` + storeLockMarker + `"):
            return
        try:
            with open("/proc/self/cgroup") as f:
                auto = AUTO.search(f.read())
        except OSError:
            auto = None
        if auto:
            try:
                os.makedirs("` + filepath.Dir(pkgAutoPath) + `", exist_ok=True)
                with open("` + pkgAutoPath + `", "a") as f:
                    f.write("%d\n" % time.time())
            except OSError:
                pass
            return
        try:
            with open("` + pkgRunPath + `") as f:
                tok = f.read().strip()
        except OSError:
            tok = ""
        run = os.environ.get("` + pkgRunEnv + `", "")
        if re.fullmatch("[0-9a-f]+", run) and (run == tok or os.path.exists("` + pkgRunDir + `/" + run)):
            return
        raise dnf.exceptions.Error("` + pkgGuardMsg + `")
`
}

type guardFile struct {
	path    string // with pkgRoot
	content string
	mode    os.FileMode
}

// pkgGuardFiles are the guard files for the package managers present.
func pkgGuardFiles() []guardFile {
	files := []guardFile{
		{rp(storeLockMarker), managedHeader + "store lock on: package managers refuse transactions outside LiMDM\n", 0o600},
		{rp(pkgGuardPath), pkgGuardSh(storeLockMarker, pkgRunPath, pkgAutoPath, "/proc/self/cgroup"), 0o755},
	}
	if exists(rp("/etc/apt/apt.conf.d")) {
		files = append(files, guardFile{rp(aptGuardPath), "// Managed by LiMDM: store lock guard.\nDPkg::Pre-Invoke { \"" + pkgGuardPath + "\"; };\n", 0o644})
	}
	if exists(rp("/etc/pacman.conf")) {
		files = append(files, guardFile{rp(pacmanGuardPath), "# Managed by LiMDM: store lock guard.\n[Trigger]\nOperation = Install\nOperation = Upgrade\nOperation = Remove\nType = Package\nTarget = *\n\n" +
			"[Action]\nDescription = LiMDM store lock\nWhen = PreTransaction\nExec = " + pkgGuardPath + "\nAbortOnFail\n", 0o644})
	}
	// ponytail: needs libdnf5-plugin-actions with raise_error (dnf5 5.2);
	// without it dnf5 only detects through the history
	if exists(rp("/usr/bin/dnf5")) {
		files = append(files, guardFile{rp(dnf5GuardPath), "# Managed by LiMDM: store lock guard.\npre_transaction:::raise_error=1:" + pkgGuardPath + "\n", 0o644})
	}
	if dirs, _ := filepath.Glob(rp(dnf4PluginGlob)); len(dirs) > 0 {
		for _, d := range dirs {
			files = append(files, guardFile{filepath.Join(d, "limdm_lock.py"), dnf4Plugin(), 0o644})
		}
		files = append(files, guardFile{rp(dnf4ConfPath), "# Managed by LiMDM: store lock guard.\n[main]\nenabled=1\n", 0o644})
	}
	return files
}

// pkgGuardAll is every path a guard may have, for the removal.
func pkgGuardAll() []string {
	paths := []string{rp(storeLockMarker), rp(pkgGuardPath), rp(aptGuardPath), rp(pacmanGuardPath), rp(dnf5GuardPath), rp(dnf4ConfPath)}
	dirs, _ := filepath.Glob(rp(dnf4PluginGlob))
	for _, d := range dirs {
		pyc, _ := filepath.Glob(filepath.Join(d, "__pycache__", "limdm_lock.*.pyc"))
		paths = append(append(paths, filepath.Join(d, "limdm_lock.py")), pyc...)
	}
	return paths
}

// applyPkgGuard writes the guards while the store lock is on and restores
// one that was removed or changed by someone else with store_guard_removed.
// New content from an agent update and a new python3.x directory are
// written silently. Off (also when LiMDM lets go of the device or IT
// released the uninstall) it removes them. Image based systems have no
// writable /usr and no dnf or apt installs: polkit stops users there, a
// sudo rpm-ostree install is only detected (pkghistory.go).
func (a *Agent) applyPkgGuard(on bool) {
	a.applyDnfProtected(!uninstallAllowed(time.Now())) // not tied to the store lock
	if !on || ostreeBooted() {
		var errs []error
		for _, p := range append(pkgGuardAll(), pkgGuardState) {
			_, err := writeOrRemove(p, "", 0)
			errs = append(errs, err)
		}
		_ = os.Remove(filepath.Dir(rp(pkgGuardPath))) // only when empty
		if err := errors.Join(errs...); err != nil {
			a.event("store lock: %v", err)
		}
		return
	}
	var known map[string]string
	if b, err := os.ReadFile(pkgGuardState); err == nil {
		_ = json.Unmarshal(b, &known)
	}
	sums := map[string]string{}
	var errs []error
	for _, f := range pkgGuardFiles() {
		key := "/" + strings.TrimLeft(strings.TrimPrefix(f.path, strings.TrimSuffix(pkgRoot, "/")), "/")
		disk, rerr := os.ReadFile(f.path)
		changed, err := writeIfChanged(f.path, f.content, f.mode)
		if err != nil {
			errs = append(errs, err)
			if last, ok := known[key]; ok {
				sums[key] = last
			}
			continue
		}
		want := sha256Hex(f.content)
		sums[key] = want
		last, ok := known[key]
		// removed, edited, or the same content needed a fix (its mode)
		if changed && ok && (rerr != nil || sha256Hex(string(disk)) != last || want == last) {
			a.event("store lock guard %s removed or changed, restored", key)
		}
	}
	if b, err := json.Marshal(sums); err == nil {
		if _, err := writeIfChanged(pkgGuardState, string(b), 0o600); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		a.event("store lock: %v", err)
	}
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
