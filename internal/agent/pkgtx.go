package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Package transactions run in their own transient systemd unit: the
// agent's unit stops its whole control group on every restart (crash,
// watchdog rollback, package postinstall, tamper recovery), which would
// kill pacman, dpkg or zypper in the middle of a kernel or glibc upgrade.

// txUnits reports whether transactions run in their own unit; replaced in
// tests. systemd-run needs root and a running systemd.
var txUnits = func() bool { return os.Geteuid() == 0 && systemd() && hasCmd("systemd-run") }

// pkgTransaction reports whether a command changes installed packages.
// Queries and simulations stay plain children of the agent.
func pkgTransaction(name string, args []string) bool {
	has := func(xs ...string) bool {
		return slices.ContainsFunc(args, func(a string) bool { return slices.Contains(xs, a) })
	}
	switch name {
	case "pacman":
		if len(args) == 0 || has("--print", "-p", "--dbpath") {
			return false
		}
		op := args[0]
		if len(op) < 2 || op[0] != '-' || op[1] == '-' {
			return false
		}
		if op[1] == 'S' && strings.ContainsAny(op[2:], "silgpc") { // -Ss -Si -Sl -Sg -Sp -Sc
			return false
		}
		return strings.ContainsRune("SUR", rune(op[1]))
	case "apt-get":
		return has("install", "upgrade", "dist-upgrade", "full-upgrade", "remove", "purge", "autoremove") &&
			!has("-s", "--simulate", "--dry-run", "--just-print", "--no-act")
	case "dnf":
		return has("install", "upgrade", "update", "remove", "erase", "downgrade", "reinstall", "distro-sync", "autoremove") && !has("--assumeno")
	case "zypper":
		return has("install", "in", "update", "up", "patch", "remove", "rm", "dist-upgrade", "dup") && !has("--dry-run", "-D")
	case "apk":
		return has("add", "del", "upgrade", "fix") && !has("--simulate", "-s")
	case "xbps-install", "xbps-remove": // -n (also in -Mun, -nR) is a dry run
		return !slices.ContainsFunc(args, func(a string) bool {
			return a == "--dry-run" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsRune(a, 'n')
		})
	case "dpkg": // the repair of an interrupted run: an agent restart must not cut it off again
		return has("--configure", "--install", "-i", "--unpack", "--remove", "-r", "--purge", "-P")
	case "unattended-upgrade":
		return !has("--dry-run")
	case "flatpak": // system installation only: a user's runs with its credentials
		return has("install", "update", "uninstall") && !has("--user")
	}
	return false
}

// txUnitArgs are the systemd-run arguments that run name in unit. The
// output goes to a file the agent reads afterwards: a pipe would break
// with the agent and kill the transaction by SIGPIPE.
func txUnitArgs(unit, logFile string, env []string, name string, args []string) []string {
	a := []string{"--unit=" + unit, "--wait", "--collect", "--quiet", "--property=KillMode=mixed",
		"--property=StandardOutput=file:" + logFile, "--property=StandardError=inherit",
		"--setenv=DEBIAN_FRONTEND=noninteractive", "--setenv=LC_ALL=C", "--setenv=ZYPP_LOCK_TIMEOUT=300"}
	// a transient unit gets PID 1's environment, not the agent's: the
	// declared proxy (applyProxy) has to be passed on for flatpak, pacman,
	// apk and zypper
	for _, k := range []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if v := os.Getenv(k); v != "" {
			a = append(a, "--setenv="+k+"="+v)
		}
	}
	for _, e := range env {
		if strings.HasPrefix(e, pkgRunEnv+"=") {
			// argv and the unit's Environment are readable by every user
			a = append(a, "--property=EnvironmentFile="+pkgRunEnvPath)
			continue
		}
		a = append(a, "--setenv="+e)
	}
	return append(append(a, "--", name), args...)
}

// killUnit signals every process of a transaction's unit.
func killUnit(unit, signal string) {
	_, _ = sh("systemctl", "kill", "--signal="+signal, unit)
}

// cleanTxLogs removes output files of transactions whose agent was
// stopped before it could read them.
func cleanTxLogs() {
	logs, _ := filepath.Glob(filepath.Join(stateDir, "limdm-pkg-*.log"))
	for _, f := range logs {
		if fi, err := os.Stat(f); err == nil && time.Since(fi.ModTime()) > 24*time.Hour {
			_ = os.Remove(f)
		}
	}
}

// errPacmanInterrupted: pacman's lock is left from a transaction that never
// ended. Removing it and going on would run over a half applied upgrade.
var errPacmanInterrupted = errors.New("pacman's database lock " + pacmanLock + " is left from an interrupted transaction " +
	"(pacman.log records no end of the last one): check the packages (pacman -Dk, pacman -Qkk) and remove the lock by hand")

// pacmanInterrupted reports whether the last transaction in pacman.log
// started and never completed or failed.
func pacmanInterrupted(log string) bool {
	i := strings.LastIndex(log, "[ALPM] transaction started")
	if i < 0 {
		return false
	}
	rest := log[i:]
	return !strings.Contains(rest, "[ALPM] transaction completed") && !strings.Contains(rest, "[ALPM] transaction failed")
}

// pacmanHoldGuard refuses a pacman transaction that would install or
// upgrade a held package (IgnorePkg): --noconfirm answers pacman's
// "Install anyway?" with its default yes. It simulates the same
// transaction with --print, only when packages are held.
// ponytail: IgnoreGroup is not expanded; add pacman -Sg when holds use groups.
func pacmanHoldGuard(args []string) error {
	out, err := run(30*time.Second, "pacman-conf", "IgnorePkg")
	held := strings.Fields(out)
	if err != nil || len(held) == 0 {
		return nil
	}
	plan, err := run(30*time.Minute, "pacman", pacmanPrintArgs(args)...)
	if err != nil {
		return err
	}
	if hit := heldInPlan(held, plan); len(hit) > 0 {
		return fmt.Errorf("held package %s would be installed or upgraded (IgnorePkg): release the hold first", strings.Join(hit, ", "))
	}
	return nil
}

// pacmanPrintArgs turns a transaction into its simulation: --print with
// one name per line, before the "--" that ends the options.
func pacmanPrintArgs(args []string) []string {
	opts := []string{"--print", "--print-format", "%n"}
	i := slices.Index(args, "--")
	if i < 0 {
		return append(slices.Clone(args), opts...)
	}
	return slices.Concat(args[:i], opts, args[i:])
}

// heldInPlan lists the held names among the package names of a --print plan.
func heldInPlan(held []string, plan string) []string {
	var hit []string
	for _, l := range strings.Split(plan, "\n") {
		if n := strings.TrimSpace(l); slices.Contains(held, n) && !slices.Contains(hit, n) {
			hit = append(hit, n)
		}
	}
	return hit
}

// errArchSyncedAhead: the sync databases are newer than the installed
// packages, an install now would be a partial upgrade.
var errArchSyncedAhead = errors.New("not installed now: the package databases were refreshed after the last system update, " +
	"installing from them would be a partial upgrade; the installation works again after the next system update (update window)")

// pacmanLogTime reads the time of a pacman.log line: "[2026-12-01T06:49:00+0100] …",
// or the older "[2026-12-01 06:49] …" in local time.
func pacmanLogTime(l string) (time.Time, bool) {
	if !strings.HasPrefix(l, "[") {
		return time.Time{}, false
	}
	ts, _, _ := strings.Cut(l[1:], "]")
	if t, err := time.Parse("2006-01-02T15:04:05-0700", ts); err == nil {
		return t, true
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04", ts, time.Local); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// rebootPkgRe matches the packages whose update only takes effect after a
// reboot: kernels, microcode, firmware, glibc and systemd.
var rebootPkgRe = regexp.MustCompile(`^(linux[0-9]*(-lts|-zen|-hardened|-rt|-rt-lts)?|[a-z]+-ucode|linux-firmware(-[a-z0-9]+)?|glibc|systemd|systemd-libs)$`)

// archRebootPkgs lists the packages pacman.log shows upgraded, downgraded
// or reinstalled since boot that need a reboot.
func archRebootPkgs(log string, boot time.Time) []string {
	var pkgs []string
	if boot.IsZero() {
		return nil
	}
	for _, l := range strings.Split(log, "\n") {
		_, rest, ok := strings.Cut(l, "] [ALPM] ")
		if !ok {
			continue
		}
		verb, rest, _ := strings.Cut(rest, " ")
		name, _, _ := strings.Cut(rest, " ")
		if verb != "upgraded" && verb != "downgraded" && verb != "reinstalled" || !rebootPkgRe.MatchString(name) {
			continue
		}
		if t, ok := pacmanLogTime(l); ok && t.After(boot) && !slices.Contains(pkgs, name) {
			pkgs = append(pkgs, name)
		}
	}
	return pkgs
}

// bootTime is the boot time of /proc/stat (btime).
func bootTime() time.Time {
	for _, l := range strings.Split(readFile("/proc/stat"), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			var s int64
			if _, err := fmt.Sscan(v, &s); err == nil {
				return time.Unix(s, 0)
			}
		}
	}
	return time.Time{}
}

// binVersions caches "--version" outputs by binary path and modification
// time: the desktop's version is asked every cycle, gnome-shell starts a
// JavaScript engine to answer.
var binVersions sync.Map

func binVersion(name string) (string, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	key := fmt.Sprintf("%s:%d", p, fi.ModTime().UnixNano())
	if v, ok := binVersions.Load(key); ok {
		return v.(string), nil
	}
	out, err := sh(name, "--version")
	if err == nil {
		binVersions.Store(key, out)
	}
	return out, err
}
