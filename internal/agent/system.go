package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// host describes the local system. family is debian, fedora, suse, arch, alpine or void (see familyOf).
type host struct {
	ID, Version, Name, family string
	// Like (ID_LIKE) and BaseCodename (UBUNTU_CODENAME, else
	// DEBIAN_CODENAME) let the server match derivatives against the CVE
	// data of their base distribution.
	Like, BaseCodename string
	supportEnd         string // SUPPORT_END of os-release (YYYY-MM-DD), see osEOL

	// pkgMu runs package manager calls one at a time: catalog installs run
	// in the background next to the check in's own installs and upgrades
	pkgMu    sync.Mutex
	cacheMu  sync.Mutex   // guards pkgs
	aptStale atomic.Bool  // new sources: the next install refreshes the lists (set without pkgMu)
	aptWarn  atomic.Value // string: apt-get update failed for one repository only (aptEnterpriseOnly)
	trusted  sync.Map     // key file path -> SHA-256 of the content rpm imported (trustKeys)

	flatpakWarn atomic.Value // string: Flatpak remotes whose pending updates could not be read
	xbpsWarn    atomic.Value // string: xbps repositories that could not be read while others could

	aptUpdated time.Time
	pending    pendingCache
	pendMu     sync.Mutex // guards pending, pendGen, pendBusy: a refresh runs in the background
	pendGen    uint64     // counts resets: a refresh started before one is not stored
	pendBusy   bool       // a background refresh runs
	pkgs       pkgCache
	provides   providesCache
}

// providesCache keeps pacman -T answers, found or not, until the package
// database changes: the catalog asks for every app each cycle.
type providesCache struct {
	stamp string
	found map[string]bool
}

// pkgCache keeps the package list until the package database changes.
type pkgCache struct {
	stamp string // modification times of the package database
	list  []api.Package
	hash  string
	names map[string]bool
}

// pkgDBStamp changes whenever packages are installed, removed or upgraded.
func (h *host) pkgDBStamp() string {
	paths := map[string][]string{
		"debian": {"/var/lib/dpkg/status"},
		"fedora": {"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/rpmdb.sqlite"},
		"arch":   {"/var/lib/pacman/local"},
		"alpine": {"/lib/apk/db/installed"},
		"void":   {xbpsDB + "/pkgdb-0.38.plist"},
		"suse":   {"/usr/lib/sysimage/rpm/Packages.db", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages"},
	}[h.family]
	var b strings.Builder
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", p, st.ModTime().UnixNano(), st.Size())
		}
	}
	return b.String()
}

type pendingCache struct {
	at   time.Time
	list []api.PendingUpdate
	err  error
}

func detectHost() (*host, error) {
	osr := parseOSRelease(readFile("/etc/os-release"))
	h := &host{ID: osr["ID"], Version: osVersion(osr, readFile("/etc/lsb-release")), Name: osr["PRETTY_NAME"], Like: osr["ID_LIKE"],
		BaseCodename: firstNonEmpty(osr["UBUNTU_CODENAME"], osr["DEBIAN_CODENAME"]), supportEnd: osr["SUPPORT_END"]}
	h.family = familyOf(osr)
	if h.family == "" {
		return nil, fmt.Errorf("unsupported distribution %q", h.ID)
	}
	if h.family == "void" && h.Version == "" { // rolling, without VERSION_ID or BUILD_ID
		h.Version = "rolling"
	}
	return h, nil
}

// osVersion is VERSION_ID; rolling distributions (Manjaro, Arch) have
// none, then the release in lsb-release, then BUILD_ID.
func osVersion(osr map[string]string, lsb string) string {
	return firstNonEmpty(osr["VERSION_ID"], parseOSRelease(lsb)["DISTRIB_RELEASE"], osr["BUILD_ID"])
}

// familyOf maps os-release to the package family: debian (apt), fedora
// (dnf: Fedora, CentOS Stream, RHEL, Rocky, Alma), suse (zypper: openSUSE
// Leap, Tumbleweed, SLES), arch (pacman: Arch, Manjaro, EndeavourOS, CachyOS),
// alpine (apk, OpenRC) or void (xbps, runit; glibc and musl).
func familyOf(osr map[string]string) string {
	like := " " + osr["ID"] + " " + osr["ID_LIKE"] + " "
	switch {
	case strings.Contains(like, " debian ") || strings.Contains(like, " ubuntu "):
		return "debian"
	case strings.Contains(like, " suse ") || strings.Contains(like, " opensuse ") || strings.Contains(like, " sles "):
		return "suse"
	case strings.Contains(like, " fedora ") || strings.Contains(like, " rhel ") || strings.Contains(like, " centos "):
		return "fedora"
	case strings.Contains(like, " arch ") || strings.Contains(like, " manjaro "): // BigLinux names only Manjaro
		return "arch"
	case strings.Contains(like, " alpine "):
		return "alpine"
	case strings.Contains(like, " void "):
		return "void"
	}
	return ""
}

func parseOSRelease(s string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			m[k] = strings.Trim(v, `"'`)
		}
	}
	return m
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func readTrim(p string) string { return strings.TrimSpace(readFile(p)) }

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func hasCmd(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// killGrace is how long a command that ran out of time has after SIGTERM:
// package managers finish or roll back their transaction and drop their
// locks instead of dying mid-way.
var killGrace = 2 * time.Minute

// userKillGrace is killGrace for a program run as a user: no package
// transaction to finish, and a user who stops their own process must not
// hold up the agent for minutes.
const userKillGrace = 5 * time.Second

func killGraceFor(cred *syscall.Credential) time.Duration {
	if cred != nil {
		return userKillGrace
	}
	return killGrace
}

// pacmanLock is pacman's database lock, left behind when pacman is killed.
const pacmanLock = "/var/lib/pacman/db.lck"

// run executes a command with a timeout and returns combined output. On
// timeout the command's process group gets SIGTERM, SIGKILL only after
// killGrace.
func run(timeout time.Duration, name string, args ...string) (string, error) {
	return runAs(nil, nil, timeout, name, args...)
}

// runAs is run with another identity (cred, nil keeps root) and extra
// environment variables. Unlike runuser it opens no PAM session.
func runAs(cred *syscall.Credential, env []string, timeout time.Duration, name string, args ...string) (string, error) {
	realDB := name == "pacman" && !slices.Contains(args, "--dbpath")
	if realDB && len(args) > 0 && len(args[0]) > 1 && args[0][0] == '-' && strings.ContainsRune("SUR", rune(args[0][1])) {
		// pacman fails at once on a held lock, unlike apt with DPkg::Lock::Timeout
		if err := waitPacmanLock(pacmanLock, 15*time.Minute, func() bool { return pacmanLockHolder("/proc") }); err != nil {
			return "", err
		}
	}
	env, endRun := withPkgRun(cred == nil, name, args, env) // the store lock's guards let it pass (pkgguard.go)
	defer endRun()
	argv0, argv, unit, unitLog, procCred := name, args, "", "", cred
	switch {
	case cred == nil && pkgTransaction(name, args) && txUnits():
		cleanTxLogs()
		unit = "limdm-pkg-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		unitLog = filepath.Join(stateDir, unit+".log")
		argv0, argv = "systemd-run", txUnitArgs(unit, unitLog, env, name, args)
	case cred != nil && txUnits():
		uid := strconv.FormatUint(uint64(cred.Uid), 10)
		kind := "scope"
		if name == "flatpak" { // userScopeArgs: bubblewrap needs a fresh mount namespace
			kind = "service"
		}
		unit = fmt.Sprintf("limdm-user-%s-%d.%s", uid, time.Now().UnixNano(), kind)
		argv0, argv = "systemd-run", userScopeArgs(unit, cred, userLabel(uid), append([]string{userPath, "LC_ALL=C"}, env...), name, args)
		procCred = &syscall.Credential{} // systemd-run stays root, without supplementary groups
	}
	cmd := exec.CommandContext(context.Background(), argv0, argv...) // the timeout is the timer below: SIGTERM first
	// libzypp waits for its lock like apt's DPkg::Lock::Timeout instead of failing at once
	cmd.Env = append(append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C", "ZYPP_LOCK_TIMEOUT=300"), env...)
	if cred != nil { // a user's program gets none of the agent's environment
		cmd.Env = append([]string{userPath, "LC_ALL=C"}, env...)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: procCred} // the timeout reaches dpkg and other children too
	// a background child (a script starting a daemon) keeps the output pipe
	// open; without a bound, Wait would wait for it forever
	cmd.WaitDelay = 5 * time.Second
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if unit == "" && cred == nil && pkgTransaction(name, args) {
		// without transient units (runit, OpenRC) the transaction is a child
		// in its own process group, which outlives an agent restart: a pipe
		// would lose its reader then and kill it by SIGPIPE mid unpack
		if f, ferr := os.CreateTemp(stateDir, "limdm-pkg-*.log"); ferr == nil {
			cleanTxLogs()
			unitLog = f.Name()
			cmd.Stdout, cmd.Stderr = f, f
			defer f.Close()
		}
	}
	var err error
	timedOut := false
	if err = cmd.Start(); err == nil {
		done, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			t := time.NewTimer(timeout)
			defer t.Stop()
			select {
			case <-done:
				return
			case <-t.C:
			}
			timedOut = true
			if unit != "" {
				killUnit(unit, "SIGTERM")
			} else {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			}
			t.Reset(killGraceFor(cred))
			select {
			case <-done:
			case <-t.C:
				if unit != "" {
					killUnit(unit, "SIGKILL")
				}
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		}()
		err = cmd.Wait()
		close(done)
		<-stopped
	}
	out := buf.String()
	if unitLog != "" { // the transaction's output, then what systemd-run said
		b, _ := os.ReadFile(unitLog)
		_ = os.Remove(unitLog)
		out = string(b) + out
	}
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		err = nil // exited fine; a background child it started keeps the output open
	}
	if timedOut {
		if realDB && !pacmanInterrupted(tailFile(pacmanLog)) {
			_ = os.Remove(pacmanLock) // the pacman holding it is gone, its transaction ended
		}
		err = fmt.Errorf("timed out after %v: %w", timeout, err)
	}
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, lastLines(out, 5))
	}
	return out, nil
}

// pacmanLog is pacman's transaction log.
const pacmanLog = "/var/log/pacman.log"

// syncedAfterUpgrade reports whether a sync database changed after the
// last full upgrade pacman.log records ("starting full system upgrade",
// pacman and pamac alike). Without such a line it reports false: the
// install keeps its old path.
// ponytail: pacman sets a database's mtime to the mirror's Last-Modified,
// so a database a lagging mirror published before the last upgrade but
// served after it is missed; ctime would catch it but is not portable here.
func syncedAfterUpgrade(syncDir, logFile string) bool {
	last := lastFullUpgrade(tailFile(logFile))
	if last.IsZero() {
		return false
	}
	dbs, _ := filepath.Glob(filepath.Join(syncDir, "*.db"))
	for _, db := range dbs {
		if fi, err := os.Stat(db); err == nil && fi.ModTime().After(last) {
			return true
		}
	}
	return false
}

// lastFullUpgrade finds the time of the last "starting full system
// upgrade" in pacman.log: "[2026-12-01T06:49:00+0100] [PACMAN] …", or the
// older "[2026-12-01 06:49] …" in local time.
func lastFullUpgrade(log string) time.Time {
	lines := strings.Split(log, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		if !strings.Contains(l, "starting full system upgrade") {
			continue
		}
		if t, ok := pacmanLogTime(l); ok {
			return t
		}
	}
	return time.Time{}
}

// tailFile reads at most the last MiB of a file.
func tailFile(path string) string {
	const n = 1 << 20
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil && fi.Size() > n {
		_, _ = f.Seek(-n, io.SeekEnd)
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return string(b)
}

// pacmanLockSleep is the poll interval of waitPacmanLock.
var pacmanLockSleep = 10 * time.Second

// waitPacmanLock waits up to max while a living process holds pacman's
// database lock (pamac, yay, a user's pacman). A lock without a holder is
// left from a crash and removed, it would block every run until someone
// deletes it by hand; unless pacman.log shows its transaction never ended:
// then the packages may be half applied and the error says so.
func waitPacmanLock(lock string, max time.Duration, held func() bool) error {
	deadline := time.Now().Add(max)
	for exists(lock) {
		if !held() {
			if pacmanInterrupted(tailFile(pacmanLog)) {
				return errPacmanInterrupted
			}
			_ = os.Remove(lock)
			return nil
		}
		if time.Now().After(deadline) {
			return nil // pacman reports the lock
		}
		time.Sleep(pacmanLockSleep)
	}
	return nil
}

// pacmanLockHolder reports whether a process that takes pacman's lock runs.
func pacmanLockHolder(proc string) bool {
	comms, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "comm"))
	for _, c := range comms {
		switch readTrim(c) {
		case "pacman", "pamac", "pamac-daemon", "pamac-manager", "yay", "paru", "packagekitd", "makepkg":
			return true
		}
	}
	return false
}

// repairDpkg finishes a dpkg run that was interrupted (killed, power
// loss), which apt refuses to work after ("dpkg was interrupted"). dpkg
// keeps the journal of a running transaction in /var/lib/dpkg/updates;
// a run killed between unpack and configure leaves that empty, which
// dpkg --audit still reports. While another dpkg runs, its lock makes
// this fail harmlessly.
func repairDpkg() {
	e, _ := os.ReadDir("/var/lib/dpkg/updates")
	if len(e) == 0 {
		if out, _ := run(time.Minute, "dpkg", "--audit"); strings.TrimSpace(out) == "" { // its exit code differs between versions
			return
		}
	}
	_, _ = run(30*time.Minute, "dpkg", "--force-confdef", "--force-confold", "--configure", "-a")
}

func sh(name string, args ...string) (string, error) { return run(2*time.Minute, name, args...) }

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// mkdirReadable creates dir and every missing parent as 0755. MkdirAll alone
// would leave the parents at 0700: the service runs with UMask=0077, and apt,
// polkitd and dconf read these as other users.
func mkdirReadable(dir string) error {
	if exists(dir) {
		return nil
	}
	if err := mkdirReadable(filepath.Dir(dir)); err != nil {
		return err
	}
	return errors.Join(os.Mkdir(dir, 0o755), os.Chmod(dir, 0o755)) //nolint:gosec // system config dirs (/etc/*.d) are world readable by design
}

// writeIfChanged writes atomically and reports whether the content changed.
func writeIfChanged(path, content string, mode os.FileMode) (bool, error) {
	if cur, err := os.ReadFile(path); err == nil && string(cur) == content {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm() != mode {
			return true, os.Chmod(path, mode)
		}
		return false, nil
	}
	created := missingDirs(filepath.Dir(path))
	if err := mkdirReadable(filepath.Dir(path)); err != nil {
		return false, err
	}
	defer func() { relabelEtc(append(created, path)) }()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".limdm-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return false, err
	}
	// synced before and after the rename: a crash leaves the old or the new
	// file, never an empty one (XFS, ext4 without auto_da_alloc)
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync() // not every file system syncs directories; the file itself is synced
		d.Close()
	}
	return true, nil
}

// ---- package management ----

func (h *host) installedPackages() ([]api.Package, string, error) {
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	stamp := h.pkgDBStamp()
	if stamp != "" && stamp == h.pkgs.stamp {
		return h.pkgs.list, h.pkgs.hash, nil
	}
	pkgs, err := h.osqueryPackages()
	if err != nil || len(pkgs) == 0 {
		if pkgs, err = h.nativePackages(); err != nil {
			return nil, "", err
		}
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })
	sum := sha256.New()
	for _, p := range pkgs {
		fmt.Fprintf(sum, "%s=%s=%s=%s=%s\n", p.Name, p.Version, p.Arch, p.Source, p.SourceVersion)
	}
	h.pkgs = pkgCache{stamp: stamp, list: pkgs, hash: hex.EncodeToString(sum.Sum(nil)), names: pkgNames(pkgs)}
	return pkgs, h.pkgs.hash, nil
}

// pkgNames is the lookup of isInstalled: every name bare and with its
// architecture as dpkg (foo:i386) and rpm (glibc.i686) accept it.
func pkgNames(pkgs []api.Package) map[string]bool {
	names := make(map[string]bool, 2*len(pkgs))
	for _, p := range pkgs {
		names[p.Name] = true
		if p.Arch != "" {
			names[p.Name+":"+p.Arch], names[p.Name+"."+p.Arch] = true, true
		}
	}
	return names
}

func (h *host) nativePackages() ([]api.Package, error) {
	var out string
	var err error
	switch h.family {
	case "arch":
		pkgs, err := parsePacmanQ(run(time.Minute, "pacman", "-Q"))
		for i := range pkgs { // the security tracker lists pkgbase for split packages
			desc := readFile(filepath.Join(pacmanLocal, pkgs[i].Name+"-"+pkgs[i].Version, "desc"))
			pkgs[i].Source, pkgs[i].Arch = sourceName(pkgs[i].Name, pacmanBase(desc)), pacmanField(desc, "ARCH")
		}
		return pkgs, err
	case "alpine":
		// apk list -I carries the origin (the secdb's package); apk info -v is the fallback
		if pkgs, err := parseApkList(run(time.Minute, "apk", "list", "-I")); err == nil && len(pkgs) > 0 {
			return pkgs, nil
		}
		return parseApkInfo(run(time.Minute, "apk", "info", "-v"))
	case "void":
		return h.xbpsPackages()
	}
	if h.family == "debian" {
		out, err = run(time.Minute, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n")
	} else {
		// the source rpm's name is what security advisories (SUSE, Red Hat) list
		out, err = run(time.Minute, "rpm", "-qa", "--qf", "ii \t%{NAME}\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\t%|ARCH?{%{ARCH}}|\t%|SOURCERPM?{%{SOURCERPM}}|\n")
	}
	if err != nil {
		return nil, err
	}
	var pkgs []api.Package
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) >= 4 && dpkgOnDisk(f[0]) && f[1] != "gpg-pubkey" {
			p := api.Package{Name: f[1], Version: f[2], Arch: f[3]}
			if len(f) > 4 {
				src := f[4]
				if h.family != "debian" {
					src = srpmName(src)
				}
				p.Source = sourceName(p.Name, src)
			}
			if len(f) > 5 {
				p.SourceVersion = sourceVersion(p.Version, "", f[5])
			}
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}

// srpmName is the package name of a source rpm file name:
// openssl-3-3.5.3-11.1.src.rpm is openssl-3. "" for anything else.
func srpmName(srpm string) string {
	s, ok := strings.CutSuffix(srpm, ".rpm")
	if i := strings.LastIndexByte(s, '.'); ok && i > 0 {
		s = s[:i] // .src or .nosrc
		if i = strings.LastIndexByte(s, '-'); i > 0 {
			if i = strings.LastIndexByte(s[:i], '-'); i > 0 {
				return s[:i]
			}
		}
	}
	return ""
}

// dpkgInstalled reads a dpkg Status-Abbrev: the second letter is the state,
// the first only the wanted action ("hi" is a held, installed package).
func dpkgInstalled(abbrev string) bool { return len(abbrev) >= 2 && abbrev[1] == 'i' }

// dpkgOnDisk: the package has its files on disk, also when a dpkg run was
// cut off (unpacked, half configured, half installed, triggers pending).
// The inventory and the CVE matching need those too.
func dpkgOnDisk(abbrev string) bool {
	return len(abbrev) >= 2 && strings.ContainsRune("iUFHWT", rune(abbrev[1]))
}

func (h *host) isInstalled(name string) bool {
	// answered from the cached list while the package database is unchanged
	h.cacheMu.Lock()
	if stamp := h.pkgDBStamp(); stamp != "" && stamp == h.pkgs.stamp {
		ok := h.pkgs.names[name]
		h.cacheMu.Unlock()
		if ok || h.family != "arch" { // pacman -T also knows provided names (cron by cronie)
			return ok
		}
	} else {
		h.cacheMu.Unlock()
	}
	switch h.family {
	case "debian":
		out, err := run(30*time.Second, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}", name)
		return err == nil && dpkgInstalled(out)
	case "arch": // a package or a name one provides
		stamp := h.pkgDBStamp()
		h.cacheMu.Lock()
		found, ok := h.provides.found[name]
		ok = ok && stamp != "" && stamp == h.provides.stamp
		h.cacheMu.Unlock()
		if ok {
			return found
		}
		_, err := run(30*time.Second, "pacman", "-T", "--", name)
		if err != nil && exitCode(err) != 127 { // 127: not satisfied; else unknown, ask again
			return false
		}
		h.cacheMu.Lock()
		if h.provides.stamp != stamp || h.provides.found == nil {
			h.provides = providesCache{stamp: stamp, found: map[string]bool{}}
		}
		h.provides.found[name] = err == nil
		h.cacheMu.Unlock()
		return err == nil
	case "alpine":
		_, err := run(30*time.Second, "apk", "info", "-e", "--", name)
		return err == nil
	case "void": // exits 2 for a package that is not installed
		_, err := run(30*time.Second, "xbps-query", "--", name)
		return err == nil
	}
	_, err := run(30*time.Second, "rpm", "-q", "--quiet", name)
	return err == nil
}

// aptListsPartial changes with every apt-get update.
var aptListsPartial = "/var/lib/apt/lists/partial"

func (h *host) aptUpdate() error {
	if h.family != "debian" {
		return nil
	}
	if h.aptUpdated.IsZero() {
		// after an agent restart: the last refresh by anyone (the agent,
		// apt-daily, an admin), so restarts do not fetch the lists again
		if st, err := os.Stat(aptListsPartial); err == nil && st.ModTime().Before(time.Now()) {
			h.aptUpdated = st.ModTime()
		}
	}
	if !h.aptStale.Swap(false) && time.Since(h.aptUpdated) < time.Hour {
		return nil
	}
	out, err := run(10*time.Minute, "apt-get", "update", "-q") // -q keeps the Hit/Get lines aptPartial reads
	warn := ""
	if err != nil {
		if warn = firstNonEmpty(aptEnterpriseOnly(out), aptPartial(out)); warn == "" {
			h.aptStale.Store(true)
			return err
		}
	}
	h.aptWarn.Store(warn)
	h.aptUpdated = time.Now()
	return nil
}

// aptPartial returns a warning when apt-get update failed only for some
// repositories: apt refreshed the other lists and keeps the old ones of the
// failing repositories, so installs and updates go on. A general error
// (lock, broken sources) or no refreshed list at all stays an error.
func aptPartial(out string) string {
	refreshed, first := false, ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Hit:"), strings.HasPrefix(line, "Get:"):
			refreshed = true
		case !strings.HasPrefix(line, "E: "), strings.HasPrefix(line, "E: Some index files failed to download"):
		case strings.HasPrefix(line, "E: Failed to fetch"), strings.HasPrefix(line, "E: The repository '"):
			if first == "" {
				first = line
			}
		default:
			return ""
		}
	}
	if !refreshed || first == "" {
		return ""
	}
	return "apt-get update failed for some repositories, the others were refreshed: " + truncate(first, 200)
}

func (h *host) install(pkgs ...string) error {
	if len(pkgs) == 0 {
		return nil // nothing to do: do not wait behind a running catalog install
	}
	h.pkgMu.Lock()
	defer h.pkgMu.Unlock()
	return h.installLocked(pkgs...)
}

func (h *host) installLocked(pkgs ...string) error {
	if len(pkgs) == 0 {
		return nil
	}
	if h.family == "debian" {
		if err := h.aptUpdate(); err != nil {
			return err
		}
		_, err := aptGet(30*time.Minute, append([]string{"install", "-y", "-q", "--no-install-recommends", "-o", "DPkg::Lock::Timeout=300",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "--"}, pkgs...)...)
		return err
	}
	var err error
	switch h.family {
	case "arch":
		// from the databases of the last update run: never a sync or a full
		// upgrade outside the update rules (window, ring, pause). Databases
		// another tool synced after the last full upgrade (pamac's background
		// refresh, a user's pacman -Sy) would make -S a partial upgrade: the
		// install waits for the next update run.
		if syncedAfterUpgrade(pacmanSync, pacmanLog) {
			return errArchSyncedAhead
		}
		args := append([]string{"-S", "--noconfirm", "--needed", "--"}, pkgs...)
		if err = pacmanHoldGuard(args); err == nil {
			_, err = run(30*time.Minute, "pacman", args...)
		}
	case "alpine":
		_, err = run(30*time.Minute, "apk", append([]string{"add", "--no-interactive", "--"}, pkgs...)...)
	case "suse":
		err = h.zypperInstall(pkgs)
	case "void":
		// Void's mirrors keep only the newest version: a stale index would
		// name files that are gone, so the index is synced first. xbps
		// refuses every install while a newer xbps is in the index ("The
		// 'xbps' package must be updated"): xbps first, a no op when
		// current. xbps updates the dependencies the new packages need in
		// the same run.
		if _, _, err = xbpsSync(30 * time.Minute); err == nil {
			if _, err = xbps(30*time.Minute, "xbps-install", "-yu", "xbps"); err == nil {
				_, err = xbps(30*time.Minute, "xbps-install", append([]string{"-y", "--"}, pkgs...)...)
			}
		}
	default:
		_, err = run(30*time.Minute, "dnf", append([]string{"install", "-y", "-q", "--"}, pkgs...)...)
	}
	return err
}

func (h *host) remove(pkgs ...string) error {
	_, err := h.removeConfirmed(nil, pkgs...)
	return err
}

// removeConfirmed removes pkgs and, when the simulation shows the package
// manager would take more, those packages too, but only when every one of
// them is in confirmed (what an admin or the user saw and accepted). It
// returns those additional packages.
func (h *host) removeConfirmed(confirmed []string, pkgs ...string) ([]string, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	h.pkgMu.Lock()
	defer h.pkgMu.Unlock()
	more, err := h.removeGuard(pkgs, confirmed)
	if err != nil {
		return nil, err
	}
	// the simulated set named explicitly: nothing else goes
	all := append(slices.Clone(pkgs), more...)
	switch h.family {
	case "debian":
		_, err = aptGet(30*time.Minute, append([]string{"remove", "-y", "-q", "-o", "DPkg::Lock::Timeout=300", "--"}, all...)...)
	case "arch":
		_, err = run(30*time.Minute, "pacman", append([]string{"-R", "--noconfirm", "--"}, all...)...)
	case "alpine": // as simulated; apk also purges the dependencies nothing needs any more
		_, err = run(30*time.Minute, "apk", append([]string{"del", "--no-interactive", "-r", "--"}, pkgs...)...)
	case "suse":
		_, err = zypper(30*time.Minute, append([]string{"remove", "--"}, all...)...)
	case "void":
		_, err = xbps(30*time.Minute, "xbps-remove", append([]string{"-y", "--"}, all...)...)
	default:
		_, err = run(30*time.Minute, "dnf", append([]string{"remove", "-y", "-q", "--"}, all...)...)
	}
	return more, err
}

// alsoRemoves refuses a removal that would take more packages than
// requested (dependents, on Fedora and Alpine also dependencies nothing
// needs any more). The console, the desktop app and the CLI show More and
// offer to remove them after a confirmation.
type alsoRemoves struct{ Pkgs, More []string }

func (e *alsoRemoves) Error() string {
	return fmt.Sprintf("not removed: removing %s would also remove %d more packages: %s",
		strings.Join(e.Pkgs, ", "), len(e.More), strings.Join(e.More, ", "))
}

// removeSim simulates removing pkgs with the family's package manager;
// replaced in tests.
var removeSim = func(family string, pkgs []string) (string, error) {
	switch family {
	case "debian":
		return aptSim(append([]string{"remove", "--"}, pkgs...)...)
	case "arch": // -c: with everything depending on them, as a list of names
		return run(5*time.Minute, "pacman", append([]string{"-Rc", "--print", "--print-format", "%n", "--"}, pkgs...)...)
	case "alpine":
		return run(5*time.Minute, "apk", append([]string{"del", "-r", "--simulate", "--"}, pkgs...)...)
	case "suse":
		return zypper(5*time.Minute, append([]string{"remove", "--dry-run", "--"}, pkgs...)...)
	case "void": // refuses (breaks installed pkg) instead of taking dependents along
		return run(5*time.Minute, "xbps-remove", append([]string{"-n", "--"}, pkgs...)...)
	}
	// --assumeno shows the transaction and exits 1
	return run(5*time.Minute, "dnf", append([]string{"remove", "--assumeno", "--disablerepo=*", "--"}, pkgs...)...)
}

// simRemovals lists the packages a removeSim output removes.
func simRemovals(family, out string) []string {
	var names []string
	lines := strings.Split(out, "\n")
	switch family {
	case "debian":
		names = aptRemovals(out)
	case "arch":
		for _, l := range lines {
			if f := strings.Fields(l); len(f) == 1 {
				names = append(names, f[0])
			}
		}
	case "alpine": // "(1/2) Purging name (1.0-r0)"
		for _, l := range lines {
			if _, rest, ok := strings.Cut(l, " Purging "); ok {
				if f := strings.Fields(rest); len(f) > 0 {
					names = append(names, f[0])
				}
			}
		}
	case "void": // "pkgver remove arch repository size size"
		names = xbpsRemovals(out)
	case "suse": // "The following 2 packages are going to be REMOVED:", then indented names
		in := false
		for _, l := range lines {
			switch {
			case strings.Contains(l, "going to be REMOVED:"):
				in = true
			case !in:
			case strings.HasPrefix(l, " ") && strings.TrimSpace(l) != "":
				names = append(names, strings.Fields(l)...)
			default:
				in = false
			}
		}
	default: // dnf 4 and 5: indented rows under "Removing:", "Removing dependent packages:", ...
		in, wrapped := false, false
		for _, l := range lines {
			t := strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(t, "Removing") && strings.HasSuffix(t, ":"):
				in = true
				continue
			case t == "" || !strings.HasPrefix(l, " "):
				in = false
				continue
			case !in:
				continue
			case wrapped: // the rest of a row whose long name dnf 4 put on its own line
				wrapped = false
				continue
			}
			f := strings.Fields(t)
			wrapped = len(f) == 1
			names = append(names, f[0])
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// removeGuard refuses a removal of protected packages. It simulates the
// removal: apt-get, dnf and zypper take dependent packages along silently
// (the agent itself, a desktop meta package), pacman -Rc and apk del -r
// list them. A protected package among them refuses, others not in
// confirmed refuse with alsoRemoves; else it returns them.
func (h *host) removeGuard(pkgs, confirmed []string) ([]string, error) {
	for _, p := range pkgs {
		if protectedPackage(p) {
			return nil, fmt.Errorf("%s is needed by LiMDM or the system and is not removed", p)
		}
	}
	out, err := removeSim(h.family, pkgs)
	took := simRemovals(h.family, out)
	if err != nil && (len(took) == 0 || slices.Contains([]string{"debian", "arch", "alpine", "suse", "void"}, h.family)) {
		return nil, fmt.Errorf("not removed: the simulation failed: %w %s", err, lastLines(out, 3))
	}
	var more []string
	for _, p := range took {
		if slices.Contains(pkgs, p) {
			continue
		}
		if protectedPackage(p) {
			return nil, fmt.Errorf("not removed: it would also remove %s, which LiMDM or the system needs", p)
		}
		more = append(more, p)
	}
	for _, p := range more {
		if !slices.Contains(confirmed, p) {
			return nil, &alsoRemoves{Pkgs: pkgs, More: more}
		}
	}
	return more, nil
}

// upgrade installs OS updates. securityOnly uses unattended-upgrades on
// Debian family (security origins by default), dnf's security filter on
// Fedora and security patches on SUSE. Flatpak is its own source
// (flatpakUpgrade).
func (h *host) upgrade(securityOnly bool) (string, error) {
	h.pkgMu.Lock()
	defer h.pkgMu.Unlock()
	out, err := h.upgradeLocked(securityOnly)
	if err == nil && securityOnly {
		more, oerr := h.upgradeOsqueryLocked()
		out, err = out+more, oerr
	}
	return out, err
}

func (h *host) upgradeLocked(securityOnly bool) (string, error) {
	h.resetPending()
	switch h.family { // rolling releases have no separate security channel: always everything
	case "arch":
		if err := pacmanHoldGuard([]string{"-Syu", "--noconfirm"}); err != nil {
			return "", err
		}
		return run(2*time.Hour, "pacman", "-Syu", "--noconfirm")
	case "alpine":
		return run(2*time.Hour, "apk", "upgrade", "--update-cache", "--no-interactive")
	case "suse":
		return h.zypperUpgrade(securityOnly, nil)
	case "void":
		// xbps exits 0 when no repository could be synced: that run checked
		// and installed nothing and must not count as an update run
		out, _, err := xbpsSync(time.Hour)
		if err != nil {
			return out, err
		}
		// xbps refuses every other update while xbps itself is outdated:
		// xbps first (a no op when current), then everything
		more, err := xbps(time.Hour, "xbps-install", "-yu", "xbps")
		if out += more; err != nil {
			return out, err
		}
		more, err = xbps(2*time.Hour, "xbps-install", "-yu")
		return out + more, err
	}
	if h.family == "debian" {
		h.aptStale.Store(true) // a fresh list for the upgrade
		if err := h.aptUpdate(); err != nil {
			return "", err
		}
		if securityOnly {
			if !hasCmd("unattended-upgrade") {
				if err := h.installLocked("unattended-upgrades"); err != nil {
					return "", err
				}
			}
			return run(2*time.Hour, "unattended-upgrade", "-v")
		}
		// wait for dpkg instead of failing while unattended-upgrades or PackageKit holds it
		return aptGet(2*time.Hour, append(aptUpgradeVerb(), "-y", "-q", "-o", "DPkg::Lock::Timeout=900",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold")...)
	}
	args := []string{"upgrade", "-y", "-q", "--refresh"}
	if securityOnly {
		args = append(args, "--security")
	}
	return run(2*time.Hour, "dnf", args...)
}

// flatpakUpgrade updates the Flatpak apps and runtimes of the system
// installation and of every user installation. A failing user installation
// does not stop the others; its error is returned with theirs.
func flatpakUpgrade() (string, error) {
	if !hasCmd("flatpak") {
		return "", nil
	}
	out, err := run(time.Hour, "flatpak", "update", "-y", "--noninteractive", "--system")
	accts, _ := nssAccounts()
	for _, u := range flatpakUsers(accts, false) {
		uo, uerr := flatpakCmd(&u, time.Hour, "update", "-y", "--noninteractive")
		out += uo
		if uerr != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", u.Name, uerr))
		}
	}
	return out, err
}

func (h *host) rebootRequired() bool {
	switch h.family {
	case "debian": // Debian writes the flag only with unattended-upgrades installed
		return exists("/run/reboot-required") || kernelLinkStale(readTrim("/proc/sys/kernel/osrelease"), "/vmlinuz", "/boot/vmlinuz")
	case "arch": // also microcode, firmware, glibc and systemd upgraded since boot
		return kernelReplaced() || len(archRebootPkgs(tailFile(pacmanLog), bootTime())) > 0
	case "alpine":
		return kernelReplaced()
	case "void":
		return xbpsRebootRequired("/usr/lib/modules", xbpsDB, readTrim("/proc/sys/kernel/osrelease"), bootTime(), xbpsUpdated)
	case "suse":
		return zypperRebootRequired()
	}
	if !hasCmd("dnf") {
		return false
	}
	return dnfRebootRequired(run(5*time.Minute, "dnf", "needs-restarting", "-r"))
}

// dnfRebootRequired reads dnf needs-restarting -r: exit 1 and its message.
// dnf4 exits 1 on every error too, "No such command" without dnf-plugins-core
// included; that is unknown (false), not a reboot every night.
func dnfRebootRequired(out string, err error) bool {
	return exitCode(err) == 1 && strings.Contains(out, "Reboot is required")
}

func (h *host) adminGroup() string {
	if h.family == "debian" {
		return "sudo"
	}
	return "wheel" // Fedora and SUSE family, Arch, Alpine, Void
}

// adminSudoers grants the wheel group sudo where the distribution does not:
// openSUSE and Arch ship the %wheel line commented out, openSUSE asks for
// the root password (targetpw).
const adminSudoers = "/etc/sudoers.d/50-limdm-admin"

// grantAdmin adds name to the admin group and makes sure sudo grants it.
func (h *host) grantAdmin(name string) error {
	g := h.adminGroup()
	if _, err := sh("usermod", "-aG", g, name); err != nil {
		return err
	}
	if g != "wheel" || !hasCmd("visudo") || exists(adminSudoers) {
		return nil // Debian grants %sudo itself; without sudo, doas decides (Alpine permits :wheel)
	}
	granted := false
	for _, f := range sudoersAll() {
		granted = granted || sudoersNames(readFile(f), nil, g)
	}
	if granted && h.family != "suse" {
		return nil
	}
	content := managedHeader + "Defaults:%wheel !targetpw\n%wheel ALL=(ALL:ALL) ALL\n"
	tmp, err := os.CreateTemp("/run", "limdm-sudo-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(content)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if out, err := sh("visudo", "-c", "-q", "-f", tmp.Name()); err != nil {
		return fmt.Errorf("admin rule for %%wheel rejected by visudo: %s", lastLines(out, 2))
	}
	_, err = writeIfChanged(adminSudoers, content, 0o440)
	return err
}

// metrics reads memory, root filesystem usage and load for history charts.
func metrics() *api.Metrics {
	m := &api.Metrics{}
	var total, avail uint64
	for _, line := range strings.Split(readFile("/proc/meminfo"), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
		}
	}
	m.MemTotalMB, m.MemUsedMB = total/1024, (total-min(avail, total))/1024
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil && st.Blocks > 0 {
		m.RootUsedPct = float64(st.Blocks-st.Bfree) * 100 / float64(st.Blocks)
	}
	if f := strings.Fields(readFile("/proc/loadavg")); len(f) > 0 {
		m.Load1, _ = strconv.ParseFloat(f[0], 64)
	}
	return m
}

// ---- inventory ----

// inventory collects hardware and OS facts. Personal data (IPs, logged in
// users) is only collected when the privacy declaration allows it.
func (h *host) inventory(priv api.Privacy) api.Inventory {
	inv := api.Inventory{
		Source:    "native",
		MachineID: readTrim("/etc/machine-id"), OSID: h.ID, OSVersion: h.Version, OSName: h.Name,
		OSLike: h.Like, OSBaseCodename: h.BaseCodename,
		Kernel: readTrim("/proc/sys/kernel/osrelease"), Arch: runtime.GOARCH,
		Vendor: cleanDMI(readTrim("/sys/class/dmi/id/sys_vendor")),
		Model:  dmiModel(readTrim("/sys/class/dmi/id/sys_vendor"), readTrim("/sys/class/dmi/id/product_name"), readTrim("/sys/class/dmi/id/product_version")),
		Serial: cleanDMI(readTrim("/sys/class/dmi/id/product_serial")),
	}
	if inv.Model == "" { // ARM boards (Raspberry Pi …) describe themselves in the device tree
		inv.Model = strings.TrimRight(readTrim("/proc/device-tree/model"), "\x00")
	}
	if inv.Serial == "" {
		inv.Serial = strings.TrimRight(readTrim("/proc/device-tree/serial-number"), "\x00")
	}
	inv.Hostname, _ = os.Hostname()
	inv.OSProduct, inv.Proxmox = proxmoxInventory()
	inv.UbuntuPro = ubuntuPro() // ubuntu_pro.go
	sc := bufio.NewScanner(strings.NewReader(readFile("/proc/cpuinfo")))
	for sc.Scan() { // x86 has "model name"; ARM kernels "Hardware", "Model" or "CPU part"
		if k, v, ok := strings.Cut(sc.Text(), ":"); ok {
			switch strings.TrimSpace(k) {
			case "model name":
				inv.CPU = strings.TrimSpace(v)
			case "Hardware", "Model":
				if inv.CPU == "" {
					inv.CPU = strings.TrimSpace(v)
				}
			}
		}
	}
	inv.CPUCores, inv.CPUThreads = cpuCounts(readFile("/proc/cpuinfo"))
	inv.BIOSVendor, inv.BIOSVersion = cleanDMI(readTrim("/sys/class/dmi/id/bios_vendor")), cleanDMI(readTrim("/sys/class/dmi/id/bios_version"))
	for _, line := range strings.Split(readFile("/proc/meminfo"), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && (f[0] == "MemTotal:" || f[0] == "SwapTotal:") {
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			if f[0] == "MemTotal:" {
				inv.MemoryMB = kb / 1024
			} else {
				inv.SwapMB = kb / 1024
			}
		}
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		inv.DiskGB = st.Blocks * uint64(st.Bsize) >> 30 //nolint:gosec // block size is a small positive kernel value
	}
	for _, line := range strings.Split(readFile("/proc/stat"), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			inv.BootTime, _ = strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil && priv.NetworkInfo {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				inv.IPs = append(inv.IPs, ipn.IP.String())
			}
		}
	}
	inv.Disks, inv.Volumes = nativeDisks(), nativeVolumes()
	nvmeHealth(inv.Disks) // hardware_health.go
	inv.Batteries = batteries("/sys/class/power_supply")
	inv.TPM = tpmInventory()
	inv.Wipe = wipeInventory()
	inv.ImageBased, inv.Init, inv.Libc = h.imageBased(), initSystem(), hostLibc() // hooks.go
	inv.Accounts, inv.Groups = nssAccounts()
	annotateSSO(inv.Accounts)
	annotateAccountAudit(inv.Accounts, priv) // accounts_audit.go
	inv.Repos = h.repos()
	inv.Flatpaks, inv.FlatpakRemotes = flatpakInventory(inv.Accounts)
	inv.Snaps, inv.AppImages = snapInventory(), appImageInventory(inv.Accounts, !priv.LoggedInUsers)
	scrubAccounts(inv.Accounts, priv) // inventory_privacy.go, after the scans that need the homes
	inv.Desktop, inv.DisplayManager = desktop()
	inv.Interfaces, inv.DNS, inv.Routes, inv.VPNs = network(priv)
	if out, err := run(30*time.Second, "who"); err == nil && priv.LoggedInUsers {
		seen := map[string]bool{}
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 0 && !seen[f[0]] {
				seen[f[0]] = true
				inv.Users = append(inv.Users, f[0])
			}
		}
	}
	enrichFromOsquery(&inv)
	return inv
}

// cpuCounts reads physical cores and logical CPUs from /proc/cpuinfo: a
// core is a distinct (physical id, core id) pair. Kernels without core ids
// (most ARM) count each processor as a core.
func cpuCounts(cpuinfo string) (cores, threads int) {
	seen := map[string]bool{}
	phys := ""
	for _, line := range strings.Split(cpuinfo, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "processor":
			threads++
		case "physical id":
			phys = strings.TrimSpace(v)
		case "core id":
			seen[phys+"/"+strings.TrimSpace(v)] = true
		}
	}
	if len(seen) == 0 {
		return threads, threads
	}
	return len(seen), threads
}

// commandWithStdin runs a command with input on stdin (secrets never go into argv).
func commandWithStdin(in string) func(name string, args ...string) (string, error) {
	return func(name string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		cmd.Stdin = strings.NewReader(in)
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
			err = nil
		}
		return string(out), err
	}
}

// kernelReplaced: the running kernel's modules are gone, the package
// manager installed another kernel (Arch and Alpine keep only one).
func kernelReplaced() bool {
	rel := readTrim("/proc/sys/kernel/osrelease")
	return rel != "" && !exists("/lib/modules/"+rel) && !exists("/usr/lib/modules/"+rel)
}

// kernelLinkStale: the vmlinuz symlink (linux-update-symlinks points it to
// the newest installed kernel) names another kernel than the running one.
// Without the link (do_symlinks = no) nothing is known.
func kernelLinkStale(running string, links ...string) bool {
	for _, l := range links {
		if t, err := os.Readlink(l); err == nil {
			return running != "" && filepath.Base(t) != "vmlinuz-"+running
		}
	}
	return false
}

// parsePacmanQ reads "name version" lines of pacman -Q.
func parsePacmanQ(out string, err error) ([]api.Package, error) {
	if err != nil {
		return nil, err
	}
	var pkgs []api.Package
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			pkgs = append(pkgs, api.Package{Name: f[0], Version: f[1]})
		}
	}
	return pkgs, nil
}

// parseApkInfo reads "name-version-rREL" lines of apk info -v.
func parseApkInfo(out string, err error) ([]api.Package, error) {
	if err != nil {
		return nil, err
	}
	var pkgs []api.Package
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		// the version starts at the last dash followed by a digit, before -rN
		i := strings.LastIndex(l, "-r")
		if i <= 0 {
			continue
		}
		j := strings.LastIndex(l[:i], "-")
		if j <= 0 {
			continue
		}
		pkgs = append(pkgs, api.Package{Name: l[:j], Version: l[j+1:]})
	}
	return pkgs, nil
}

// pacmanLocal is pacman's local database, one directory per package.
const pacmanLocal = "/var/lib/pacman/local"

// pacmanBase reads %BASE% of a local database desc file.
func pacmanBase(desc string) string { return pacmanField(desc, "BASE") }

// pacmanField is the first value of a %NAME% section of a local desc file.
func pacmanField(desc, name string) string {
	_, rest, ok := strings.Cut(desc, "%"+name+"%\n")
	if !ok {
		return ""
	}
	base, _, _ := strings.Cut(rest, "\n")
	return strings.TrimSpace(base)
}

// parseApkList reads apk list -I: "name-version-rN arch {origin} (license) [installed]".
func parseApkList(out string, err error) ([]api.Package, error) {
	if err != nil {
		return nil, err
	}
	var pkgs []api.Package
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || !strings.HasPrefix(f[2], "{") || !strings.HasSuffix(f[2], "}") {
			continue
		}
		p, _ := parseApkInfo(f[0], nil)
		if len(p) != 1 {
			continue
		}
		p[0].Arch, p[0].Source = f[1], sourceName(p[0].Name, strings.Trim(f[2], "{}"))
		pkgs = append(pkgs, p[0])
	}
	return pkgs, nil
}
