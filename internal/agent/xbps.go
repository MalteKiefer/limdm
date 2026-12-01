package agent

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Void Linux (glibc and musl): xbps packages, runit services, elogind.
// There is no systemd and no separate security channel (rolling release).

const (
	xbpsDB        = "/var/db/xbps"
	xbpsEtcConf   = "/etc/xbps.d"
	xbpsShareConf = "/usr/share/xbps.d"
)

// xbpsLockSleep is the poll interval of xbps while another xbps holds the
// package database lock; replaced in tests.
var xbpsLockSleep = 10 * time.Second

// xbps runs an xbps tool. xbps fails at once when another xbps (a user's
// xbps-install) holds the package database lock: it tries again for up to
// 15 minutes, like waitPacmanLock.
func xbps(timeout time.Duration, name string, args ...string) (string, error) {
	deadline := time.Now().Add(15 * time.Minute)
	for {
		out, err := run(timeout, name, args...)
		if err == nil || !xbpsLocked(out) || time.Now().After(deadline) {
			return out, err
		}
		time.Sleep(xbpsLockSleep)
	}
}

// xbpsLocked reads the failure of an xbps tool that could not lock the
// package database ("Failed to lock the pkgdb: Resource temporarily unavailable").
func xbpsLocked(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, "lock") && strings.Contains(l, "pkgdb")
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

func xbpsArchOf(goarch string, musl bool) string {
	a := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[goarch]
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

// xbpsPending lists the pending updates against repository data fetched
// into memory only (-M): the on disk indexes stay as the last update run
// left them.
func xbpsPending() ([]api.PendingUpdate, error) {
	out, err := xbps(10*time.Minute, "xbps-install", "-Mun")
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

func xbpsRepos() []api.Repo {
	var out []api.Repo
	for _, f := range xbpsConfFiles(xbpsEtcConf, xbpsShareConf) {
		out = append(out, parseXbpsRepos(readFile(f), f)...)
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
// kernel: the C library and the init system.
var xbpsRebootPkgs = []string{"glibc", "musl", "runit", "runit-void", "elogind", "dbus"}

// xbpsRebootRequired: Void keeps the old kernels until vkpurge, so the
// running kernel's modules stay. A reboot is due when a newer kernel than
// the running one is installed (modDir), or when xbps wrote the file list
// of the C library or the init system (dbDir/.<name>-files.plist) after boot.
func xbpsRebootRequired(modDir, dbDir, running string, boot time.Time) bool {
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
		if st, err := os.Stat(filepath.Join(dbDir, "."+p+"-files.plist")); err == nil && st.ModTime().After(boot) {
			return true
		}
	}
	return false
}
