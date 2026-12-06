package agent

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Uploaded package files (kind deb, rpm, apk, pacman, xbps; design 0.49
// sections 5 and 8, S7). The caller checked the file's SHA-256 against
// signed data. Before the package manager sees it, the agent reads the
// package's own metadata with the family's native tools (the server parses
// only some formats) and refuses a package that does not fit the device
// (architecture, C library) or that names the agent or a package the
// system needs. After the install it checks that the agent is still
// installed and unchanged, restores the package manager guards and relabels
// the package's files where the package manager does not (SELinux).

// pkgMeta is what a package file says about itself.
type pkgMeta struct {
	Name    string
	Version string
	// Arch is x86_64, aarch64 or "any"; xbps keeps its C library suffix
	// (x86_64-musl), since glibc and musl packages differ there.
	Arch string
	// Removes are the names in Conflicts, Breaks, Replaces and Obsoletes:
	// the package manager may remove or overwrite those packages.
	Removes  []string
	Provides []string
}

var (
	// errPkgLocked: another process held the package manager's lock past
	// the wait (apt's DPkg::Lock::Timeout, pacman, zypper, apk, xbps). The
	// install is tried again on the next cycle and is no failed attempt.
	errPkgLocked = errors.New("the package manager is busy (another process holds its lock), trying again on the next check in")
	// errPreflight: the package does not fit the device or names the
	// agent; the same file never will.
	errPreflight = errors.New("package refused before install")
)

// pkgArchOf normalizes the architecture names of the formats to the
// kernel's (uname -m): amd64 is x86_64, arm64 aarch64; all, noarch and any
// are "any".
func pkgArchOf(a string) string {
	a = strings.ToLower(strings.TrimSpace(a))
	switch a {
	case "all", "noarch", "any", "":
		return "any"
	}
	base, musl := strings.CutSuffix(a, "-musl")
	switch base {
	case "amd64":
		base = "x86_64"
	case "arm64":
		base = "aarch64"
	}
	if musl {
		base += "-musl"
	}
	return base
}

// pkgHostArch is the architecture packages must have on this host: the
// kernel's, and on Void the xbps one with its C library (x86_64-musl).
func (h *host) pkgHostArch() string {
	if h.family == "void" {
		return h.xbpsArch()
	}
	return xbpsArchOf(runtime.GOARCH, false)
}

// refFits says whether an uploaded package of an app's source is meant for
// this device by its declaration (kind, families, arch). The package's own
// metadata is checked again before the install (preflightPackage).
func refFits(r api.ArtifactRef, family, hostArch string) bool {
	if !artifactFits(r.Kind, family) || len(r.Families) > 0 && !slices.Contains(r.Families, family) {
		return false
	}
	a := pkgArchOf(r.Arch)
	// Alpine is musl: its apk packages say x86_64, an admin may say x86_64-musl
	return a == "any" || a == hostArch || family == "alpine" && a == hostArch+"-musl"
}

// pkgDepName is the package name of a relation entry: "foo (>= 1.0)",
// "foo>=1.0", "foo=1.0", "foo:any".
func pkgDepName(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " (<>=:"); i >= 0 {
		s = s[:i]
	}
	return s
}

// splitDebRelations splits a deb relation field ("a (>= 1), b | c") into
// package names.
func splitDebRelations(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '|' }) {
		if n := pkgDepName(f); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// parseDebMeta reads dpkg-deb -f output ("Field: value", continuation
// lines start with a space).
func parseDebMeta(out string) pkgMeta {
	var m pkgMeta
	fields := map[string]string{}
	key := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t") {
			if key != "" {
				fields[key] += " " + strings.TrimSpace(l)
			}
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(k))
		fields[key] = strings.TrimSpace(v)
	}
	m.Name, m.Version, m.Arch = fields["package"], fields["version"], pkgArchOf(fields["architecture"])
	for _, k := range []string{"conflicts", "breaks", "replaces"} {
		m.Removes = append(m.Removes, splitDebRelations(fields[k])...)
	}
	m.Provides = splitDebRelations(fields["provides"])
	return m
}

// rpmMetaFormat is the rpm -qp --qf format parseRpmMeta reads.
const rpmMetaFormat = `N %{NAME}\nV %{VERSION}-%{RELEASE}\nA %{ARCH}\nS %{SOURCERPM}\n[O %{OBSOLETENAME}\n][C %{CONFLICTNAME}\n][P %{PROVIDENAME}\n]`

func parseRpmMeta(out string) (pkgMeta, error) {
	var m pkgMeta
	src := ""
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, " ")
		if !ok || len(k) != 1 {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "N":
			m.Name = v
		case "V":
			m.Version = v
		case "A":
			m.Arch = pkgArchOf(v)
		case "S":
			src = v
		case "O", "C":
			m.Removes = append(m.Removes, pkgDepName(v))
		case "P":
			m.Provides = append(m.Provides, pkgDepName(v))
		}
	}
	if src == "(none)" { // a source rpm carries no SOURCERPM
		return m, errors.New("this is a source rpm, upload the built package")
	}
	return m, nil
}

// parsePkgInfo reads a .PKGINFO of pacman or apk ("key = value").
func parsePkgInfo(s string) pkgMeta {
	var m pkgMeta
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "pkgname":
			m.Name = v
		case "pkgver":
			m.Version = v
		case "arch":
			m.Arch = pkgArchOf(v)
		case "conflict", "replaces":
			m.Removes = append(m.Removes, pkgDepName(strings.TrimPrefix(v, "!")))
		case "depend": // apk: "!name" is a conflict, apk removes name
			if n, ok := strings.CutPrefix(v, "!"); ok {
				m.Removes = append(m.Removes, pkgDepName(n))
			}
		case "provides":
			m.Provides = append(m.Provides, pkgDepName(v))
		}
	}
	return m
}

// apkMetaLimit bounds what readApkInfo reads of a package: .PKGINFO is in
// the control segment right after the signature.
const apkMetaLimit = 4 << 20

// readApkInfo reads .PKGINFO from an apk v2 package: gzip streams of tar
// segments (signature, control, data) that read as one tar stream.
func readApkInfo(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err == nil && string(head[:3]) == "ADB" {
		return "", errors.New("apk v3 packages (ADB format) are not supported yet, build a v2 package with abuild")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	zr, err := gzip.NewReader(bufio.NewReader(io.LimitReader(f, apkMetaLimit)))
	if err != nil {
		return "", fmt.Errorf("not an apk package: %w", err)
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err != nil {
			return "", errors.New("not an apk package: .PKGINFO missing")
		}
		if h.Name == ".PKGINFO" {
			b, err := io.ReadAll(io.LimitReader(tr, 64<<10))
			return string(b), err
		}
	}
}

// xbpsMetaScript reads the metadata of the xbps package $1. xbps has no
// query for a package file, so a temporary local repository indexes it:
// xbps-rindex reads props.plist ("index: added `pkgver' (arch).") and
// refuses another architecture or C library ("unmatched arch"); xbps-query
// then reads the relations from that repository only.
const xbpsMetaScript = `d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
cp "$1" "$d/p.xbps" || exit 1
out=$(xbps-rindex -a "$d/p.xbps" 2>&1)
printf '%s\n' "$out"
pv=$(printf '%s\n' "$out" | sed -n "s/^index: added \` + "`" + `\([^']*\)'.*/\1/p")
[ -n "$pv" ] || exit 0
for p in conflicts replaces provides; do
  xbps-query -i --repository="$d" -R --property="$p" "$pv" 2>/dev/null | sed "s/^/$p: /"
done`

var (
	xbpsAddedRe   = regexp.MustCompile("index: added `([^']+)' \\(([^)]+)\\)")
	xbpsUnmatched = regexp.MustCompile(`unmatched arch \(([^)]+)\)`)
)

func parseXbpsMeta(out string) (pkgMeta, error) {
	var m pkgMeta
	if u := xbpsUnmatched.FindStringSubmatch(out); u != nil {
		m.Arch = pkgArchOf(u[1])
		return m, nil // checkPkgMeta tells the mismatch
	}
	a := xbpsAddedRe.FindStringSubmatch(out)
	if a == nil {
		return m, fmt.Errorf("not an xbps package: %s", lastLines(out, 2))
	}
	m.Name, m.Version = splitPkgver(a[1])
	m.Arch = pkgArchOf(a[2])
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		switch k {
		case "conflicts", "replaces":
			m.Removes = append(m.Removes, xbpsDepName(v))
		case "provides":
			m.Provides = append(m.Provides, xbpsDepName(v))
		}
	}
	return m, nil
}

// xbpsDepName: "foo>=1.0_1", "foo-1.0_1" (a provides pkgver) and the
// pattern "foo-[0-9]*" name foo.
func xbpsDepName(s string) string {
	s = pkgDepName(s)
	if i := strings.IndexAny(s, "*?["); i >= 0 {
		s = strings.TrimRight(s[:i], "-")
	}
	if n, v := splitPkgver(s); v != "" {
		return n
	}
	return s
}

// agentPkg names the agent's package, also with a version or a suffix the
// package managers add (limdm-agent-0.49.0_1 is a provides pkgver).
var agentPkg = regexp.MustCompile(`^limdm-agent($|[-_][0-9])`)

// checkPkgMeta refuses a package that does not fit the host or that would
// replace or remove the agent or a package the system needs.
func checkPkgMeta(kind string, m pkgMeta, hostArch string) error {
	if m.Arch != "any" && m.Arch != hostArch {
		hostBase, hostMusl := strings.CutSuffix(hostArch, "-musl")
		pkgBase, pkgMusl := strings.CutSuffix(m.Arch, "-musl")
		if hostBase == pkgBase && hostMusl != pkgMusl {
			libc := map[bool]string{true: "musl", false: "glibc"}
			return fmt.Errorf("%w: built for %s, this device uses %s", errPreflight, libc[pkgMusl], libc[hostMusl])
		}
		return fmt.Errorf("%w: built for %s, this device is %s", errPreflight, m.Arch, hostArch)
	}
	if !api.ArtifactNameRe.MatchString(m.Name) {
		return fmt.Errorf("%w: the %s package has no valid name (%q)", errPreflight, kind, m.Name)
	}
	if agentPkg.MatchString(m.Name) || protectedPackage(m.Name) {
		return fmt.Errorf("%w: it is %s, which LiMDM or the system needs", errPreflight, m.Name)
	}
	for _, n := range m.Removes {
		if agentPkg.MatchString(n) || protectedPackage(n) {
			return fmt.Errorf("%w: it conflicts with, replaces or obsoletes %s, which LiMDM or the system needs", errPreflight, n)
		}
	}
	for _, n := range m.Provides {
		if agentPkg.MatchString(n) {
			return fmt.Errorf("%w: it provides %s", errPreflight, n)
		}
	}
	return nil
}

// readPkgMeta reads a package file's metadata with the native tool of its
// format.
func readPkgMeta(kind, file string) (pkgMeta, error) {
	var (
		out string
		err error
	)
	switch kind {
	case "deb":
		if out, err = run(time.Minute, "dpkg-deb", "-f", file, "Package", "Version", "Architecture", "Conflicts", "Breaks", "Replaces", "Provides"); err != nil {
			return pkgMeta{}, err
		}
		return parseDebMeta(out), nil
	case "rpm": // the SHA-256 pin replaces the signature check (unsigned suse rpms)
		if out, err = run(time.Minute, "rpm", "-qp", "--nosignature", "--qf", rpmMetaFormat, file); err != nil {
			return pkgMeta{}, err
		}
		return parseRpmMeta(out)
	case "pacman": // libarchive's bsdtar comes with pacman
		if out, err = run(time.Minute, "bsdtar", "-xOqf", file, ".PKGINFO"); err != nil {
			return pkgMeta{}, err
		}
		return parsePkgInfo(out), nil
	case "apk":
		if out, err = readApkInfo(file); err != nil {
			return pkgMeta{}, err
		}
		return parsePkgInfo(out), nil
	case "xbps":
		if out, err = run(2*time.Minute, "sh", "-c", xbpsMetaScript, "sh", file); err != nil {
			return pkgMeta{}, err
		}
		return parseXbpsMeta(out)
	}
	return pkgMeta{}, fmt.Errorf("%s is no package kind", kind)
}

// preflightPackage reads and checks a package file before its install.
func (a *Agent) preflightPackage(kind, file string) (pkgMeta, error) {
	if !artifactFits(kind, a.host.family) {
		return pkgMeta{}, fmt.Errorf("%w: a %s package does not install on %s", errPreflight, kind, a.host.family)
	}
	m, err := readPkgMeta(kind, file)
	if err != nil {
		return m, fmt.Errorf("%w: reading the package metadata: %w", errPreflight, err)
	}
	return m, checkPkgMeta(kind, m, a.host.pkgHostArch())
}

// pkgLocked: the output of a failed install shows a held package manager
// lock (apk says "Unable to lock database").
func pkgLocked(out string) bool {
	return lockFailure(out) || strings.Contains(strings.ToLower(out), "unable to lock database")
}

// installLocalPackage installs a downloaded package file whose SHA-256 the
// caller checked: preflight, the install under the package lock, then the
// agent self protection (S7) and the SELinux labels. It returns the
// package's metadata for the report (name, version) and for its removal.
func (a *Agent) installLocalPackage(kind, file string) (pkgMeta, error) {
	m, err := a.preflightPackage(kind, file)
	if err != nil {
		return m, err
	}
	locked := !uninstallAllowed(time.Now())
	a.applyDnfProtected(locked) // dnf refuses an Obsoletes that would remove the agent
	hadAgent, exeSum := a.host.isInstalled("limdm-agent"), agentExeSum()
	cmd := localInstall(a.host.family, file)
	if kind == "xbps" {
		arch := m.Arch
		if arch == "any" {
			arch = "noarch"
		}
		cmd = []string{"sh", "-c", xbpsLocalInstall, "sh", file, m.Name + "-" + m.Version, arch}
	}
	// one package manager call at a time (catalog installs run in the
	// background); apt through aptGet: no removals, the Proxmox VE guard
	a.host.pkgMu.Lock()
	if cmd[0] == "apt-get" {
		if uerr := a.host.aptUpdate(); uerr != nil { // stale lists miss a new dependency
			a.log.Warn("apt-get update before a package install", "err", uerr)
		}
		_, err = aptGet(30*time.Minute, cmd[1:]...)
	} else { // sh -c dnf (rpm), sh -c xbps: the store lock's guards let it pass
		_, err = runPkgRun(30*time.Minute, cmd[0], cmd[1:]...)
	}
	a.host.pkgMu.Unlock()
	if err != nil && pkgLocked(err.Error()) {
		err = fmt.Errorf("%w: %w", errPkgLocked, err)
	}
	// a package may still have removed or overwritten the agent (a file
	// conflict forced, a script): a tamper report, whatever the result
	if hadAgent && !a.host.isInstalled("limdm-agent") {
		a.tamperEvent(fmt.Sprintf("agent: the uploaded package %s removed the agent package", m.Name))
		err = errors.Join(err, errors.New("the agent package is gone after the install"))
	} else if exeSum != "" && !exists(updateMarker) && agentExeSum() != exeSum {
		a.tamperEvent(fmt.Sprintf("agent: the uploaded package %s replaced the agent binary", m.Name))
		err = errors.Join(err, errors.New("the agent binary changed during the install"))
	}
	// a conffile or a script of the package may have changed a guard
	if exists(rp(storeLockMarker)) && locked {
		a.applyPkgGuard(true)
	}
	if err == nil {
		relabelPackage(a.host.family, m.Name)
	}
	return m, err
}

// agentExeSum is the SHA-256 of the running agent's binary, "" when it
// cannot be read.
func agentExeSum() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return fileSHA256(exe)
}

// dnfProtectedPath lists the agent as a protected package for dnf 4 and 5:
// dnf refuses every transaction that would remove it (an uploaded rpm's
// Obsoletes, a dnf remove of a dependency) until IT releases the uninstall.
const dnfProtectedPath = "/etc/dnf/protected.d/limdm.conf"

// applyDnfProtected writes the dnf protection while the agent's removal is
// not released, removes it once it is (or the removal would be refused).
func (a *Agent) applyDnfProtected(on bool) {
	p := rp(dnfProtectedPath)
	if !exists(rp("/etc/dnf/protected.d")) {
		return
	}
	content := ""
	if on {
		content = "# Managed by LiMDM: the agent is removed only after the console released it.\nlimdm-agent\n"
	}
	if _, err := writeOrRemove(p, content, 0o644); err != nil {
		a.event("store lock: %v", err) // an existing, translated format
	}
}

// pkgFilesCmd lists the files of an installed package (a name
// checkPkgMeta accepted, no option) where the package
// manager does not set SELinux labels itself: rpm and dpkg (built with
// SELinux support) label what they unpack, pacman, apk and xbps do not.
func pkgFilesCmd(family, name string) []string {
	switch family {
	case "arch":
		return []string{"pacman", "-Qlq", name}
	case "alpine":
		return []string{"apk", "info", "-qL", name}
	case "void":
		return []string{"xbps-query", "-f", name}
	}
	return nil
}

// pkgFileList reads pkgFilesCmd output: one path per line, apk without the
// leading slash, xbps with " -> target" for symlinks.
func pkgFileList(out string) []string {
	var paths []string
	for _, l := range strings.Split(out, "\n") {
		l, _, _ = strings.Cut(strings.TrimSpace(l), " -> ")
		if l == "" || strings.HasSuffix(l, " contains:") {
			continue
		}
		if !strings.HasPrefix(l, "/") {
			l = "/" + l
		}
		if l != "/" {
			paths = append(paths, strings.TrimSuffix(l, "/"))
		}
	}
	return paths
}

// relabelPackage restores the SELinux labels of an installed package's
// files where the package manager left the parent directory's label.
func relabelPackage(family, name string) {
	cmd := pkgFilesCmd(family, name)
	if cmd == nil || !exists("/sys/fs/selinux/enforce") || !hasCmd("restorecon") {
		return
	}
	out, err := run(time.Minute, cmd[0], cmd[1:]...)
	if err != nil {
		return
	}
	paths := pkgFileList(out)
	for len(paths) > 0 { // bounded argument lists
		n := min(len(paths), 500)
		_, _ = run(5*time.Minute, "restorecon", append([]string{"-F", "--"}, paths[:n]...)...)
		paths = paths[n:]
	}
}
