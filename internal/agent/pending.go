package agent

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// The pending update list: what the package managers already know, no
// extra downloads beyond their own metadata refresh. Security flags,
// severities and CVE IDs come from the distribution's advisories where the
// package manager has them (dnf updateinfo, zypper patches); apt knows only
// whether an update comes from a security archive.

const maxPending = 1000

// pendingList lists available updates; cached for an hour because it hits
// the mirrors. The age is wall clock time (at carries no monotonic
// reading): an hour of suspend counts. An expired list is still returned
// while a refresh runs in the background: with slow DNS or dead mirrors
// the refresh takes minutes, which must not hold up the check in (lock,
// wipe). Only without any list (first cycle, after an update run) the
// caller waits for it.
func (h *host) pendingList() ([]api.PendingUpdate, error) {
	h.pendMu.Lock()
	c, gen := h.pending, h.pendGen
	switch {
	case c.at.IsZero():
		h.pendMu.Unlock()
		return h.refreshPending(gen, false)
	case time.Since(c.at) >= time.Hour && !h.pendBusy:
		h.pendBusy = true
		go h.refreshPending(gen, true) //nolint:errcheck // the result goes to the cache
	}
	h.pendMu.Unlock()
	return c.list, c.err
}

// errPendingCollecting: no pending update list yet, it is being collected
// in the background (first cycle after the agent started or after an
// update run).
var errPendingCollecting = errors.New("pending update list is being collected")

// pendingSnapshot is pendingList for the check in and the checks: it never
// waits for the mirrors. Without any list it starts the collection in the
// background and reports errPendingCollecting, so the first check in after
// a start or a resume is not held up for minutes (lock, wipe).
func (h *host) pendingSnapshot() ([]api.PendingUpdate, error) {
	h.pendMu.Lock()
	c, gen := h.pending, h.pendGen
	if c.at.IsZero() || time.Since(c.at) >= time.Hour {
		if !h.pendBusy {
			h.pendBusy = true
			go h.refreshPending(gen, true) //nolint:errcheck // the result goes to the cache
		}
	}
	h.pendMu.Unlock()
	if c.at.IsZero() {
		return nil, errPendingCollecting
	}
	return c.list, c.err
}

func (h *host) refreshPending(gen uint64, bg bool) ([]api.PendingUpdate, error) {
	list, err := h.fetchPending()
	if len(list) > maxPending {
		list = list[:maxPending]
	}
	h.pendMu.Lock()
	defer h.pendMu.Unlock()
	if bg {
		h.pendBusy = false
	}
	if gen == h.pendGen { // no update run reset the cache meanwhile
		h.pending = pendingCache{at: time.Now().Round(0), list: list, err: err}
	}
	return list, err
}

// resetPending drops the cached list: the next pendingList fetches it.
func (h *host) resetPending() {
	h.pendMu.Lock()
	h.pending = pendingCache{}
	h.pendGen++
	h.pendMu.Unlock()
}

// pendingUpdates counts the pending OS updates and the security updates
// among them (rolling releases: every one, see markRolling).
func (h *host) pendingUpdates() (all, security int, err error) {
	list, err := h.pendingSnapshot()
	for _, p := range list {
		switch {
		case p.Source == api.SourceFlatpak:
		case p.Patch:
			security++ // SUSE: needed security patches
		default:
			all++
			if p.Security {
				security++
			}
		}
	}
	return all, security, err
}

// markRolling flags every pending OS update of a rolling release as a
// security update: they have no separate security channel, every update
// can carry security fixes. The flag drives the check, the console and the
// fleet view alike.
func (h *host) markRolling(list []api.PendingUpdate) {
	if h.family != "arch" && h.family != "alpine" && h.family != "void" && !h.rolling() {
		return
	}
	for i := range list {
		if !list[i].Patch && list[i].Source != api.SourceFlatpak {
			list[i].Security = true
		}
	}
}

func (h *host) fetchPending() ([]api.PendingUpdate, error) {
	list, err := h.osPending()
	if pkgs, _, perr := h.installedPackages(); perr == nil {
		installed := make(map[string]string, len(pkgs))
		for _, p := range pkgs {
			installed[p.Name] = p.Version
		}
		for i := range list {
			if list[i].Current == "" && !list[i].Patch {
				list[i].Current = installed[list[i].Name]
			}
		}
	}
	h.markRolling(list)
	// Flatpak updates are their own source: an OS error must not hide them
	return append(list, h.flatpakPending()...), err
}

// osPending lists the pending updates of the distribution's package manager.
func (h *host) osPending() ([]api.PendingUpdate, error) {
	var list []api.PendingUpdate
	var err error
	switch h.family {
	case "arch":
		list, err = archPending()
	case "void":
		h.pkgMu.Lock() // the sync rewrites the indexes: not under the agent's own transactions
		list, err = h.xbpsPending()
		h.pkgMu.Unlock()
	case "alpine":
		if _, err = run(10*time.Minute, "apk", "update", "-q"); err != nil {
			return nil, err
		}
		out, verr := run(5*time.Minute, "apk", "version", "-l", "<")
		if verr != nil {
			return nil, verr
		}
		list = parseApkVersion(out)
	case "suse":
		h.pkgMu.Lock() // zypper takes the zypp lock: not next to the agent's own installs
		list, err = h.zypperPending()
		h.pkgMu.Unlock()
	case "debian":
		h.pkgMu.Lock()
		repairDpkg() // apt-get -s refuses to simulate after an interrupted dpkg
		err = h.aptUpdate()
		h.pkgMu.Unlock()
		if err != nil {
			return nil, err
		}
		var out string
		if out, err = aptSim(aptUpgradeVerb()...); err != nil {
			return nil, err
		}
		list = parseAptPending(out, h.ID)
		if onPVE() { // on a Proxmox VE node its own repositories are the distribution's
			for i := range list {
				if strings.EqualFold(list[i].Origin, "proxmox") {
					list[i].Source = api.SourceOSAll
				}
			}
		}
	default:
		list, err = h.dnfPending()
	}
	return list, err
}

// pacmanSync is pacman's sync database directory.
const pacmanSync = "/var/lib/pacman/sync"

// archPendingMu runs one private refresh at a time: pacman's lock in the
// private copy would fail a second one.
var archPendingMu sync.Mutex

// archPending lists pacman updates against a private copy of the sync
// databases, like checkupdates without its fakeroot dependency and its
// predictable /tmp path: a pacman -Sy on the real databases would leave a
// partial upgrade behind. The copy stays between runs in a 0700 directory
// under the agent's state directory, so pacman asks the mirror only for
// databases newer than the last private refresh instead of downloading
// them again every hour; a real database newer than the copy (the update
// run synced) replaces it.
func archPending() ([]api.PendingUpdate, error) {
	archPendingMu.Lock()
	defer archPendingMu.Unlock()
	dir := filepath.Join(stateDir, "pacman-db")
	if err := privateDir(dir); err != nil {
		return nil, err
	}
	if t, err := os.Readlink(filepath.Join(dir, "local")); err != nil || t != pacmanLocal {
		_ = os.RemoveAll(filepath.Join(dir, "local")) // removes a link, not its target
		if err := os.Symlink(pacmanLocal, filepath.Join(dir, "local")); err != nil {
			return nil, err
		}
	}
	if err := privateDir(filepath.Join(dir, "sync")); err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(dir, "db.lck")) // left by a killed refresh; archPendingMu keeps others out
	seedPacmanDBs(pacmanSync, filepath.Join(dir, "sync"))
	if _, err := run(10*time.Minute, "pacman", "-Sy", "--dbpath", dir, "--logfile", "/dev/null"); err != nil {
		return nil, err
	}
	out, err := run(5*time.Minute, "pacman", "-Qu", "--dbpath", dir)
	if exitCode(err) == 1 && strings.TrimSpace(out) == "" { // 1 without output: nothing to update
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return parseCheckupdates(out), nil
}

// privateDir makes dir a root owned 0700 directory, recreating whatever
// else is there.
func privateDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if fi.IsDir() && fi.Mode().Perm() == 0o700 && ok && int(st.Uid) == os.Geteuid() {
			return nil
		}
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	return os.Mkdir(dir, 0o700)
}

// seedPacmanDBs copies the real sync databases that are newer than the
// private copy (or missing there), with their modification time: pacman
// sends it as If-Modified-Since.
func seedPacmanDBs(from, to string) {
	dbs, _ := filepath.Glob(filepath.Join(from, "*.db"))
	for _, db := range dbs {
		fi, err := os.Stat(db)
		if err != nil {
			continue
		}
		dst := filepath.Join(to, filepath.Base(db))
		if cur, err := os.Stat(dst); err == nil && !fi.ModTime().After(cur.ModTime()) {
			continue
		}
		b, err := os.ReadFile(db)
		if err == nil && os.WriteFile(dst, b, 0o600) == nil { //nolint:gosec // a file name of pacman's sync directory in our private copy
			_ = os.Chtimes(dst, fi.ModTime(), fi.ModTime())
		}
	}
}

// aptDistroOrigins are the apt origins of the distributions themselves;
// every other origin is a third party repository. The host's os-release ID
// counts too (derivatives: pop, zorin, kali, neon, tuxedo), and so do the
// Launchpad PPAs elementary OS ships its own packages in.
var aptDistroOrigins = []string{"debian", "debian-security", "debian backports", "ubuntu", "ubuntuesm", "ubuntuesmapps", "raspbian", "raspberry pi foundation", "linuxmint"}

const elementaryPPA = "lp-ppa-elementary-os"

// parseAptPending reads apt-get -s upgrade: "Inst name [current]
// (candidate Origin:Version/Archive, Origin:… [arch])"; new packages have
// no current version.
func parseAptPending(out, osID string) []api.PendingUpdate {
	var list []api.PendingUpdate
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(line, "Inst ")
		if !ok {
			continue
		}
		name, rest, _ := strings.Cut(rest, " ")
		p := api.PendingUpdate{Name: name, Source: api.SourceOSAll}
		if cur, after, ok := strings.Cut(rest, "] "); ok && strings.HasPrefix(cur, "[") {
			p.Current, rest = strings.TrimPrefix(cur, "["), after
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(rest, "("), ")")
		if i := strings.LastIndex(inner, " ["); i >= 0 {
			inner = inner[:i]
		}
		p.Candidate, inner, _ = strings.Cut(inner, " ")
		origin, _, _ := strings.Cut(inner, ":")
		p.Origin = strings.TrimSpace(origin)
		p.Security = strings.Contains(strings.ToLower(inner), "-security")
		o := strings.ToLower(p.Origin)
		if !slices.Contains(aptDistroOrigins, o) && !strings.HasPrefix(o, elementaryPPA) && (osID == "" || !strings.HasPrefix(o, strings.ToLower(osID))) {
			p.Source = api.SourceThirdParty
		}
		list = append(list, p)
	}
	return list
}

// dnfDistroRepo reports whether a repo ID belongs to the distribution
// (Fedora, RHEL and its rebuilds); EPEL and vendor repos are third party.
func dnfDistroRepo(id string) bool {
	id = strings.ToLower(id)
	switch id {
	case "fedora", "updates", "updates-testing", "fedora-cisco-openh264", "baseos", "appstream", "extras", "crb", "powertools",
		"highavailability", "resilientstorage", "rt", "nfv", "sap", "saphana", "plus":
		return true
	}
	return strings.HasPrefix(id, "rhel-") || strings.HasPrefix(id, "fedora-") || strings.HasPrefix(id, "updates-") || oracleRepoRe.MatchString(id)
}

var oracleRepoRe = regexp.MustCompile(`^ol[0-9]+_`) // Oracle Linux: ol9_baseos_latest

func (h *host) dnfPending() ([]api.PendingUpdate, error) {
	// dnf check-update exits 100 when updates exist.
	// -y: imports the key of a repository with repo_gpgcheck (signed_metadata)
	// instead of declining the prompt and failing the metadata check
	out, err := run(10*time.Minute, "dnf", "-q", "-y", "check-update", "--refresh")
	var ee *exec.ExitError
	if err != nil && (!errors.As(err, &ee) || ee.ExitCode() != 100) {
		return nil, err
	}
	list := parseDnfCheckUpdate(out)
	sec, err := run(10*time.Minute, "dnf", "-q", "updateinfo", "list", "--security")
	if err != nil {
		return list, err
	}
	// a failed CVE listing is an error: an empty one would make the
	// server remediate every finding of the device
	cves, err := run(10*time.Minute, "dnf", "-q", "updateinfo", "list", "--security", "--with-cve")
	if err != nil {
		markDnfSecurity(list, sec, "")
		return list, fmt.Errorf("dnf updateinfo --with-cve: %w", err)
	}
	markDnfSecurity(list, sec, cves)
	return list, nil
}

// parseDnfCheckUpdate reads "name.arch version repo" lines.
func parseDnfCheckUpdate(out string) []api.PendingUpdate {
	var list []api.PendingUpdate
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Obsoleting Packages") {
			break // dnf4: obsoleting pairs, the indented line is the installed package (@repo)
		}
		f := strings.Fields(line)
		if len(f) != 3 || !strings.Contains(f[0], ".") || strings.HasSuffix(line, ":") {
			continue
		}
		name := f[0][:strings.LastIndex(f[0], ".")]
		p := api.PendingUpdate{Name: name, Candidate: f[1], Origin: f[2], Source: api.SourceOSAll}
		if !dnfDistroRepo(f[2]) {
			p.Source = api.SourceThirdParty
		}
		list = append(list, p)
	}
	return list
}

// advisoryRe matches the advisory ID that starts every package line of
// "dnf updateinfo list" (dnf4: ID, severity, package) and of dnf5's
// "advisory list" table (ID, type, severity, package, issued).
var advisoryRe = regexp.MustCompile(`^[A-Z][A-Z0-9]*(-[A-Z][A-Z0-9]*)*-[0-9]{4}[:-][0-9A-Za-z]+`) // FEDORA-, FEDORA-EPEL-, RHSA- …

// dnfAdvisoryLine splits an updateinfo line into ID, severity and package
// name (dnf4 "ID Important/Sec. nevra", dnf5 "ID security Important nevra issued").
func dnfAdvisoryLine(line string) (id, severity, name string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 3 || !advisoryRe.MatchString(f[0]) {
		return "", "", "", false
	}
	nevra := f[2]
	severity = strings.TrimSuffix(f[1], "/Sec.")
	if len(f) >= 4 && f[1] == "security" {
		severity, nevra = f[2], f[3]
	}
	return f[0], severity, nevraName(nevra), true
}

// nevraName strips ".arch" and "-version-release" from a NEVRA.
func nevraName(nevra string) string {
	if i := strings.LastIndex(nevra, "."); i > 0 {
		nevra = nevra[:i]
	}
	for range 2 {
		if i := strings.LastIndex(nevra, "-"); i > 0 {
			nevra = nevra[:i]
		}
	}
	return nevra
}

func markDnfSecurity(list []api.PendingUpdate, sec, cves string) {
	idx := map[string]int{}
	for i, p := range list {
		idx[p.Name] = i
	}
	for _, line := range strings.Split(sec, "\n") {
		if _, sev, name, ok := dnfAdvisoryLine(line); ok {
			if i, found := idx[name]; found {
				list[i].Security = true
				if list[i].Severity == "" || severityRank(sev) > severityRank(list[i].Severity) {
					list[i].Severity = sev
				}
			}
		}
	}
	for _, line := range strings.Split(cves, "\n") {
		if id, _, name, ok := dnfAdvisoryLine(line); ok && strings.HasPrefix(id, "CVE-") {
			if i, found := idx[name]; found && !slices.Contains(list[i].CVEs, id) && len(list[i].CVEs) < 50 {
				list[i].CVEs = append(list[i].CVEs, id)
			}
		}
	}
}

// severityRank orders the severities of Red Hat, Fedora and SUSE advisories.
func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "important":
		return 3
	case "moderate":
		return 2
	case "low":
		return 1
	}
	return 0
}

// parseCheckupdates reads pacman -Qu: "name current -> candidate"; held
// packages carry a fifth field "[ignored]" and are left out.
func parseCheckupdates(out string) []api.PendingUpdate {
	var list []api.PendingUpdate
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 4 && f[2] == "->" {
			list = append(list, api.PendingUpdate{Name: f[0], Current: f[1], Candidate: f[3], Source: api.SourceOSAll})
		}
	}
	return list
}

// parseApkVersion reads "name-version-rN < candidate" after a header line.
func parseApkVersion(out string) []api.PendingUpdate {
	var list []api.PendingUpdate
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[1] != "<" {
			continue
		}
		p, _ := parseApkInfo(f[0], nil)
		if len(p) == 1 {
			list = append(list, api.PendingUpdate{Name: p[0].Name, Current: p[0].Version, Candidate: f[2], Source: api.SourceOSAll})
		}
	}
	return list
}

// flatpakPending lists updates of the system installation and of every
// user installation; the remotes' summaries are all it fetches. Each remote
// is asked on its own: one broken remote (a failed remote-add, an expired
// key) must not hide the updates of the others. Failures become the
// pending warning instead of an empty list.
func (h *host) flatpakPending() []api.PendingUpdate {
	if !hasCmd("flatpak") {
		h.flatpakWarn.Store("")
		return nil
	}
	accts, _ := nssAccounts()
	installs := []*api.Account{nil}
	for _, u := range flatpakUsers(accts, false) {
		installs = append(installs, &u)
	}
	var list []api.PendingUpdate
	var warns []string
	for _, inst := range installs {
		out, err := flatpakCmd(inst, time.Minute, "remotes", "--columns=name") // enabled remotes only
		if err != nil {
			warns = append(warns, fmt.Sprintf("flatpak (%s): %v", installName(inst), err))
			continue
		}
		// the remotes are asked at the same time: each one waits up to
		// minutes for a name that does not resolve
		remotes := parseFlatpakRemotes(out, "")
		outs, errs := make([]string, len(remotes)), make([]error, len(remotes))
		var wg sync.WaitGroup
		for i, r := range remotes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				outs[i], errs[i] = flatpakCmd(inst, 5*time.Minute, "remote-ls", "--updates", "--columns=application,version,origin", r.Name)
			}()
		}
		wg.Wait()
		for i, r := range remotes {
			if errs[i] != nil {
				warns = append(warns, fmt.Sprintf("flatpak remote %s (%s): %s", r.Name, installName(inst), lastLines(outs[i], 1)))
				continue
			}
			list = append(list, parseFlatpakPending(outs[i], inst)...)
		}
	}
	h.flatpakWarn.Store(strings.Join(warns, "; "))
	return list
}

// parseFlatpakPending reads remote-ls --updates; updates of a user
// installation name the user next to the remote.
func parseFlatpakPending(out string, inst *api.Account) []api.PendingUpdate {
	var list []api.PendingUpdate
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := flatpakColumns(line, 3)
		if f[0] == "" || f[0] == "Application ID" {
			continue
		}
		origin := f[2]
		if inst != nil {
			origin += " (" + inst.Name + ")"
		}
		list = append(list, api.PendingUpdate{Name: f[0], Candidate: f[1], Origin: origin, Source: api.SourceFlatpak})
	}
	return list
}

// zypperDistroRepo: the repositories of openSUSE and SUSE themselves;
// OBS home and project repositories and vendor repositories are third party.
func zypperDistroRepo(alias, url string) bool {
	if strings.Contains(url, "/repositories/") {
		return false
	}
	a := strings.ToLower(alias)
	for _, p := range []string{"repo-", "opensuse", "sle", "suse", "basesystem", "server-applications", "desktop-applications"} {
		if strings.HasPrefix(a, p) {
			return true
		}
	}
	return strings.Contains(url, "download.opensuse.org") || strings.Contains(url, "cdn.opensuse.org") || strings.Contains(url, "updates.suse.com")
}

func (h *host) zypperPending() ([]api.PendingUpdate, error) {
	if h.rolling() {
		// list-updates has no --dup and follows the update policy, not the
		// distribution upgrade a run does: the dry run of that upgrade is
		// the list (zypper_dup.go). Rolling releases have no patches.
		out, err := zypper(10*time.Minute, append([]string{"--xmlout"}, zypperDupPreviewArgs...)...)
		if err != nil {
			return nil, err
		}
		return parseZypperDup(out)
	}
	out, err := zypper(10*time.Minute, "--xmlout", "list-updates")
	if err != nil {
		return nil, err
	}
	list, err := parseZypperUpdates(out)
	if err != nil {
		return list, err
	}
	out, err = zypper(10*time.Minute, "--xmlout", "list-patches", "--category", "security")
	if err != nil {
		return list, err
	}
	patches, err := parseZypperUpdates(out)
	return append(list, patches...), err
}

// parseZypperUpdates reads the <update> elements of zypper's XML output:
// packages of list-updates, patches of list-patches (with severity and the
// CVE IDs of their issue list).
func parseZypperUpdates(out string) ([]api.PendingUpdate, error) {
	d := xml.NewDecoder(strings.NewReader(out))
	var list []api.PendingUpdate
	var cur *api.PendingUpdate
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return list, nil
		}
		if err != nil {
			return list, err
		}
		switch se := t.(type) {
		case xml.StartElement:
			attr := func(n string) string {
				for _, a := range se.Attr {
					if a.Name.Local == n {
						return a.Value
					}
				}
				return ""
			}
			switch se.Name.Local {
			case "update":
				list = append(list, api.PendingUpdate{Name: attr("name"), Current: attr("edition-old"), Candidate: attr("edition"), Source: api.SourceOSAll})
				cur = &list[len(list)-1]
				if attr("kind") == "patch" {
					cur.Patch, cur.Security, cur.Severity = true, attr("category") == "security", attr("severity")
				}
			case "source":
				if cur != nil {
					cur.Origin = attr("alias")
					if !zypperDistroRepo(cur.Origin, attr("url")) {
						cur.Source = api.SourceThirdParty
					}
				}
			case "issue":
				if id := attr("id"); cur != nil && attr("type") == "cve" && id != "" && len(cur.CVEs) < 50 {
					if !strings.HasPrefix(id, "CVE-") {
						id = "CVE-" + id
					}
					cur.CVEs = append(cur.CVEs, id)
				}
			}
		case xml.EndElement:
			if se.Name.Local == "update" {
				cur = nil
			}
		}
	}
}

// matchRepo reports whether origin matches one of the patterns (shell
// glob); no patterns match everything.
func matchRepo(patterns []string, origin string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if ok, _ := path.Match(p, origin); ok || p == origin {
			return true
		}
	}
	return false
}

// sourceName is the source package of a Debian package ("openssl", or
// "glibc (2.36-9)" as osquery shows it), empty when it is the package itself.
func sourceName(name, source string) string {
	source, _, _ = strings.Cut(strings.TrimSpace(source), " ")
	if source == name {
		return ""
	}
	return source
}

// sourceVersion is the version of a Debian package's source when it
// differs from the package's own version: dpkg's ${source:Version}, or the
// "(278+deb13u1)" osquery shows after the source name.
func sourceVersion(version, source, srcVersion string) string {
	if srcVersion == "" {
		if _, v, ok := strings.Cut(strings.TrimSpace(source), " ("); ok {
			srcVersion = strings.TrimSuffix(v, ")")
		}
	}
	if srcVersion = strings.TrimSpace(srcVersion); srcVersion == version {
		return ""
	}
	return srcVersion
}
