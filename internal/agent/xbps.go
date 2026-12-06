package agent

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
	"golang.org/x/sys/unix"
)

// Void Linux (glibc and musl): xbps packages, runit services, elogind.
// There is no systemd and no separate security channel (rolling release).

const (
	xbpsDB        = "/var/db/xbps"
	xbpsEtcConf   = "/etc/xbps.d"
	xbpsShareConf = "/usr/share/xbps.d"
)

// xbpsLockSleep is the poll interval while another xbps holds the package
// database lock; replaced in tests.
var xbpsLockSleep = 10 * time.Second

// xbps runs an xbps tool that changes the package database (a
// transaction, xbps-pkgdb -m). xbps waits for its lock without failing and
// prints only "package database locked, waiting...": the agent waits up
// to 15 minutes itself and then names the holder, instead of running into
// the tool's own timeout. Queries, syncs and dry runs use run.
func xbps(timeout time.Duration, name string, args ...string) (string, error) {
	if err := waitXbpsLock(xbpsDB+"/lock", 15*time.Minute); err != nil {
		return "", err
	}
	return run(timeout, name, args...)
}

// waitXbpsLock waits until no process holds the flock(2) lock, at most max.
func waitXbpsLock(lock string, max time.Duration) error {
	deadline := time.Now().Add(max)
	for {
		holder, held := xbpsLockHeld(lock)
		if !held {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the xbps package database %s is locked by %s for more than %v: finish or stop that xbps first", lock, holder, max)
		}
		time.Sleep(xbpsLockSleep)
	}
}

// xbpsLockHeld tries the lock without blocking and releases it at once.
// It names the holder ("pid 123 (xbps-install)") when the lock is taken.
func xbpsLockHeld(lock string) (string, bool) {
	f, err := os.Open(lock)
	if err != nil {
		return "", false // no xbps ran yet
	}
	defer f.Close()
	fd := int(f.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return "", false
		}
		holder := "another process"
		if fi, serr := f.Stat(); serr == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				if pid := flockHolder(readFile("/proc/locks"), uint64(st.Ino)); pid != "" { //nolint:unconvert // Ino differs in type between platforms
					holder = "pid " + pid + " (" + readTrim("/proc/"+pid+"/comm") + ")"
				}
			}
		}
		return holder, true
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	return "", false
}

// flockHolder finds the pid holding a FLOCK on inode ino in /proc/locks:
// "1: FLOCK  ADVISORY  WRITE 1234 00:1f:5678 0 EOF". Waiters ("1: -> FLOCK")
// do not hold it.
func flockHolder(locks string, ino uint64) string {
	suffix := ":" + strconv.FormatUint(ino, 10)
	for _, l := range strings.Split(locks, "\n") {
		f := strings.Fields(l)
		if len(f) >= 6 && f[1] == "FLOCK" && strings.HasSuffix(f[5], suffix) {
			return f[4]
		}
	}
	return ""
}

// xbpsRepoCheck reads the ERROR lines xbps prints while it still exits 0:
// "ERROR: failed to open repository: URL: Input/output error" (no index)
// and "ERROR: [reposync] failed to fetch file `URL/x86_64-repodata': ..."
// (sync failed). Without any usable enabled repository it fails: nothing
// was checked or installed. Some failing repositories are a warning.
func xbpsRepoCheck(out string, repos []api.Repo) (warn string, err error) {
	var errs, failed []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "ERROR:") {
			continue
		}
		errs = append(errs, l)
		if _, rest, ok := strings.Cut(l, "failed to open repository: "); ok {
			u, _, _ := strings.Cut(rest, ": ")
			failed = append(failed, strings.TrimRight(u, "/"))
		} else if _, rest, ok := strings.Cut(l, "failed to fetch file `"); ok {
			u, _, _ := strings.Cut(rest, "'")
			if i := strings.LastIndexByte(u, '/'); i > 0 {
				failed = append(failed, strings.TrimRight(u[:i], "/"))
			}
		}
	}
	usable := 0
	for _, r := range repos {
		if r.Enabled && !slices.Contains(failed, strings.TrimRight(r.URL, "/")) {
			usable++
		}
	}
	msg := strings.Join(errs, "; ")
	if usable == 0 {
		if msg == "" {
			msg = "no enabled repository"
		}
		return "", errors.New("xbps: no usable repository: " + msg)
	}
	if msg != "" {
		return "xbps: " + msg, nil
	}
	return "", nil
}

// xbpsSync syncs the repository indexes on disk (-S). xbps fetches an
// index only when it changed (If-Modified-Since). A sync alone takes no
// package database lock, and without -y xbps imports no new repository
// key on its own. err is set when no enabled repository is usable.
func xbpsSync(timeout time.Duration) (out, warn string, err error) {
	out, serr := run(timeout, "xbps-install", "-S")
	if serr != nil {
		out += "\nERROR: " + serr.Error() // e.g. a declined key import: a warning unless nothing is usable
	}
	warn, err = xbpsRepoCheck(out, xbpsRepos())
	return out, warn, err
}

// xbpsArch is the xbps architecture of the host: x86_64, x86_64-musl,
// aarch64 or aarch64-musl. xbps-uhelper knows it (XBPS_ARCH included);
// without it the Go architecture and the musl loader decide.
func (h *host) xbpsArch() string {
	if out, err := run(10*time.Second, "xbps-uhelper", "arch"); err == nil && strings.TrimSpace(out) != "" {
		return strings.TrimSpace(out)
	}
	musl, _ := filepath.Glob("/usr/lib/ld-musl-*")
	return xbpsArchOf(runtime.GOARCH, len(musl) > 0)
}

// unameMachine is the kernel's machine name (uname -m: armv7l, armv6l).
var unameMachine = func() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Machine[:])
}

func xbpsArchOf(goarch string, musl bool) string {
	a := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "386": "i686"}[goarch]
	if goarch == "arm" { // GOARM does not tell armv6l from armv7l, the kernel does
		a = unameMachine()
	}
	if a == "" {
		a = goarch
	}
	if musl {
		a += "-musl"
	}
	return a
}

// splitPkgver splits an xbps pkgver ("linux-firmware-amd-20260810_1") at
// the last dash: the version always ends in _revision. A string without
// such a version is a bare name.
func splitPkgver(s string) (name, version string) {
	i := strings.LastIndexByte(s, '-')
	if i <= 0 || !strings.Contains(s[i+1:], "_") {
		return s, ""
	}
	return s[:i], s[i+1:]
}

// parseXbpsList reads xbps-query -l: "ii pkgver description". Installed
// (ii) and unpacked (uu) packages have their files on disk.
func parseXbpsList(out string, err error) ([]api.Package, error) {
	if err != nil {
		return nil, err
	}
	var pkgs []api.Package
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || (f[0] != "ii" && f[0] != "uu") {
			continue
		}
		if n, v := splitPkgver(f[1]); v != "" {
			pkgs = append(pkgs, api.Package{Name: n, Version: v})
		}
	}
	return pkgs, nil
}

// parseXbpsArchs reads xbps-query -p architecture with an empty search
// (-s ""): "pkgver: arch".
func parseXbpsArchs(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if pv, arch, ok := strings.Cut(l, ": "); ok {
			m[strings.TrimSpace(pv)] = strings.TrimSpace(arch)
		}
	}
	return m
}

// xbpsPackages is the native inventory: xbps-query -l, with the
// architectures xbps-query lists (noarch included), else the host's.
func (h *host) xbpsPackages() ([]api.Package, error) {
	pkgs, err := parseXbpsList(run(time.Minute, "xbps-query", "-l"))
	if err != nil {
		return nil, err
	}
	archs := map[string]string{}
	if out, aerr := run(time.Minute, "xbps-query", "-p", "architecture", "-s", ""); aerr == nil {
		archs = parseXbpsArchs(out)
	}
	def := ""
	for i := range pkgs {
		if pkgs[i].Arch = archs[pkgs[i].Name+"-"+pkgs[i].Version]; pkgs[i].Arch == "" {
			if def == "" {
				def = h.xbpsArch()
			}
			pkgs[i].Arch = def
		}
	}
	return pkgs, nil
}

// xbpsTransaction is one line of an xbps dry run (xbps-install -n,
// xbps-remove -n): "pkgver action arch repository installedsize downloadsize".
type xbpsTransaction struct{ Name, Version, Action, Repo string }

func parseXbpsTransaction(out string) []xbpsTransaction {
	var list []xbpsTransaction
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		switch f[1] {
		case "install", "update", "remove", "reinstall", "downgrade", "configure", "hold":
		default:
			continue // messages ("Package 'xbps' is up to date.", errors)
		}
		if n, v := splitPkgver(f[0]); v != "" {
			list = append(list, xbpsTransaction{Name: n, Version: v, Action: f[1], Repo: f[3]})
		}
	}
	return list
}

// parseXbpsPending reads xbps-install -Mun: the updates of installed
// packages; new dependencies (install) are not updates of their own.
func parseXbpsPending(out string) []api.PendingUpdate {
	var list []api.PendingUpdate
	for _, t := range parseXbpsTransaction(out) {
		if t.Action == "update" {
			list = append(list, api.PendingUpdate{Name: t.Name, Candidate: t.Version, Origin: t.Repo, Source: api.SourceOSAll})
		}
	}
	return list
}

// xbpsPending syncs the indexes on disk and lists the pending updates. A
// memory sync (-M) would download every index in full every hour; a
// synced index is safe for installs since they update xbps first
// (installLocked). Repositories xbps could not read make the list fail
// (none usable) or a pending warning (some), never a silent empty list.
func (h *host) xbpsPending() ([]api.PendingUpdate, error) {
	sync, warn, err := xbpsSync(10 * time.Minute)
	h.xbpsWarn.Store(warn)
	if err != nil {
		return nil, err
	}
	out, err := run(10*time.Minute, "xbps-install", "-un")
	if err != nil {
		return nil, err
	}
	warn, err = xbpsRepoCheck(sync+"\n"+out, xbpsRepos())
	h.xbpsWarn.Store(warn)
	if err != nil {
		return nil, err
	}
	return parseXbpsPending(out), nil
}

// xbpsRemovals lists the packages an xbps-remove -n output removes.
func xbpsRemovals(out string) []string {
	var names []string
	for _, t := range parseXbpsTransaction(out) {
		if t.Action == "remove" {
			names = append(names, t.Name)
		}
	}
	return names
}

// xbpsConfFiles are the xbps.d files in effect: a file in /etc/xbps.d
// masks the file of the same name in /usr/share/xbps.d, all in name order.
func xbpsConfFiles(etc, share string) []string {
	byName := map[string]string{}
	for _, d := range []string{share, etc} {
		files, _ := filepath.Glob(filepath.Join(d, "*.conf"))
		for _, f := range files {
			byName[filepath.Base(f)] = f
		}
	}
	var out []string
	for _, n := range slices.Sorted(maps.Keys(byName)) {
		out = append(out, byName[n])
	}
	return out
}

// parseXbpsRepos reads the repository= lines of one xbps.d file. xbps
// refuses remote repositories without a valid RSA signature; a local
// directory is used unsigned.
func parseXbpsRepos(content, file string) []api.Repo {
	var out []api.Repo
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		enabled := true
		if l, ok := strings.CutPrefix(line, disabledLine); ok { // switched off by LiMDM
			line, enabled = strings.TrimSpace(l), false
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "repository" {
			continue
		}
		url := strings.TrimSpace(v)
		r := api.Repo{Type: "xbps", Name: url, URL: url, Enabled: enabled, File: file, Signed: true, Check: "global"}
		if !strings.Contains(url, "://") || strings.HasPrefix(url, "file://") {
			r.Signed, r.Check = false, "none"
		}
		out = append(out, r)
	}
	return out
}

// xbpsRepos are the configured repositories; KeyFile names the trusted
// key (xbpsDB/keys/<fingerprint>.plist) a remote repository is signed with.
func xbpsRepos() []api.Repo {
	var out []api.Repo
	for _, f := range xbpsConfFiles(xbpsEtcConf, xbpsShareConf) {
		out = append(out, parseXbpsRepos(readFile(f), f)...)
	}
	signers, _ := xbpsSigners()
	for i := range out {
		if fp := signers[strings.TrimRight(out[i].URL, "/")]; fp != "" {
			out[i].KeyFile = filepath.Join(xbpsDB, "keys", fp+".plist")
		}
	}
	return out
}

// xbpsSigners maps each repository with an index to the fingerprint of
// its signing key (xbps-query -vL).
func xbpsSigners() (map[string]string, error) {
	out, err := run(time.Minute, "xbps-query", "-vL")
	if err != nil {
		return nil, err
	}
	return parseXbpsSigners(out), nil
}

// parseXbpsSigners reads xbps-query -vL: "14793 URL (RSA signed)", then
// "Signed-by: Void Linux" and "4096 60:ae:...:2d" (size, fingerprint).
func parseXbpsSigners(out string) map[string]string {
	m := map[string]string{}
	url := ""
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) >= 2 && f[0] != "Signed-by:" && strings.Contains(f[1], "/"):
			url = strings.TrimRight(f[1], "/")
		case len(f) == 2 && url != "" && strings.Count(f[1], ":") >= 15:
			m[url] = f[1]
		}
	}
	return m
}

// xbpsUnusedKeys lists the trusted keys (keysDir/<fingerprint>.plist) no
// repository with an index is signed with: left from a removed repository,
// xbps would accept that signer again without asking.
func xbpsUnusedKeys(keysDir string, signers map[string]string) []string {
	used := map[string]bool{}
	for _, fp := range signers {
		used[fp] = true
	}
	var out []string
	files, _ := filepath.Glob(filepath.Join(keysDir, "*.plist"))
	for _, f := range files {
		if fp := strings.TrimSuffix(filepath.Base(f), ".plist"); !used[fp] {
			out = append(out, fp)
		}
	}
	return out
}

// parseXbpsHolds reads xbps-query -H: one pkgver per line.
func parseXbpsHolds(out string) []string {
	var names []string
	for _, l := range strings.Fields(out) {
		n, _ := splitPkgver(l)
		names = append(names, n)
	}
	return names
}

// xbpsRebootPkgs are the packages whose upgrade needs a reboot besides the
// kernel: the C library, the init system and the CPU microcode.
var xbpsRebootPkgs = []string{"glibc", "musl", "runit", "runit-void", "elogind", "dbus", "intel-ucode", "linux-firmware-amd"}

// xbpsUpdated reports whether xbps ever updated an installed package: a
// package installed and never updated has no update-date.
func xbpsUpdated(name string) bool {
	out, err := run(30*time.Second, "xbps-query", "-p", "update-date", "--", name)
	return err == nil && strings.TrimSpace(out) != ""
}

// vkpurgeVictims are the kernels of vkpurge list (sorted by version; it
// leaves out the running kernel and those a package still owns) except the
// newest one, which stays as a fallback.
func vkpurgeVictims(list string) []string {
	ks := strings.Fields(list)
	if len(ks) <= 1 {
		return nil
	}
	return ks[:len(ks)-1]
}

// vkpurgeOld removes the files of replaced kernels (Void keeps /boot and
// /usr/lib/modules of every kernel package version, preserve=yes) but the
// newest replaced one.
func vkpurgeOld() (string, error) {
	if !hasCmd("vkpurge") {
		return "", nil
	}
	list, err := run(time.Minute, "vkpurge", "list")
	if err != nil {
		return list, err
	}
	old := vkpurgeVictims(list)
	if len(old) == 0 {
		return "", nil
	}
	return run(10*time.Minute, "vkpurge", append([]string{"rm"}, old...)...)
}

// xbpsRebootRequired: Void keeps the old kernels until vkpurge, so the
// running kernel's modules stay. A reboot is due when a newer kernel than
// the running one is installed (modDir), or when xbps wrote the file list
// of the C library, the init system or the microcode
// (dbDir/.<name>-files.plist) after boot in an update: a first install
// after boot (updated false) replaced nothing that runs.
func xbpsRebootRequired(modDir, dbDir, running string, boot time.Time, updated func(string) bool) bool {
	dirs, _ := os.ReadDir(modDir)
	dotted := func(v string) string { return strings.ReplaceAll(v, "_", ".") } // 6.18.66_1: release 6.18.66, revision 1
	for _, d := range dirs {
		if d.IsDir() && running != "" && api.CompareVersions(dotted(d.Name()), dotted(running)) > 0 && exists(filepath.Join(modDir, d.Name(), "modules.dep")) {
			return true
		}
	}
	if boot.IsZero() {
		return false
	}
	for _, p := range xbpsRebootPkgs {
		if st, err := os.Stat(filepath.Join(dbDir, "."+p+"-files.plist")); err == nil && st.ModTime().After(boot) && updated(p) {
			return true
		}
	}
	return false
}
