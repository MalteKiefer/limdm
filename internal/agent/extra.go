package agent

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// syncManaged makes dir contain exactly the desired files among those matching
// prefix*suffix: missing ones are written, stale ones removed. keep lists names
// owned by other parts of the agent (e.g. the osquery repository).
func syncManaged(dir, prefix, suffix string, desired map[string]string, keep ...string) (bool, error) {
	return syncManagedMode(dir, prefix, suffix, 0o644, desired, keep...) // public config and keys
}

// syncManagedMode is syncManaged with the file mode of the written files.
func syncManagedMode(dir, prefix, suffix string, mode os.FileMode, desired map[string]string, keep ...string) (bool, error) {
	changed := false
	var errs []error
	for name, content := range desired {
		c, err := writeIfChanged(filepath.Join(dir, name), content, mode)
		changed = changed || c
		errs = append(errs, err)
	}
	existing, _ := filepath.Glob(filepath.Join(dir, prefix+"*"+suffix))
	for _, f := range existing {
		base := filepath.Base(f)
		if _, ok := desired[base]; ok || slices.Contains(keep, base) {
			continue
		}
		errs = append(errs, os.Remove(f))
		changed = true
	}
	return changed, errors.Join(errs...)
}

// writeOrRemove keeps a single managed drop-in in sync with content ("" removes it).
func writeOrRemove(path, content string, mode os.FileMode) (bool, error) {
	if content == "" {
		if err := os.Remove(path); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return false, err
		}
		return false, nil
	}
	return writeIfChanged(path, content, mode)
}

func (a *Agent) applyExtra() {
	x := a.pol.Extra
	run := func(typ string, err error) {
		if err != nil {
			a.problem(typ, "%s: %v", strings.TrimPrefix(typ, "com.limdm."), err)
		}
	}
	// an invalid declaration reads as none: keep the sources as they are
	// instead of deleting every managed one and enabling disabled ones
	if !slices.ContainsFunc(a.declStatus, func(s api.DeclarationStatus) bool { return s.Type == api.TypeRepositories && !s.Valid }) {
		run(api.TypeRepositories, a.applyRepositories(x.Repositories))
		run(api.TypeRepositories, a.applyRepoDisable(x.RepoDisable))
	}
	run(api.TypeCertificates, errors.Join(a.applyCertificates(x.Certificates), a.ensureNSSTrust(len(x.Certificates) > 0)))
	run(api.TypeSysctl, applySysctlCustom(x.Sysctl))
	run(api.TypeKernelModules, applyModulesCustom(x.KernelModules))
	run(api.TypeSSH, applySSHCustom(x.SSH))
	run(api.TypeBanner, applyBanner(x.Banner))
	run(api.TypeDNS, a.applyDNS(x.DNS))
	run(api.TypeNTP, applyNTP(x.NTP))
	run(api.TypeProxy, a.applyProxy(x.Proxy))
	run(api.TypeFlatpak, a.applyFlatpak(x.Flatpak))
	run(api.TypeScripts, a.applyScripts(x.Scripts))
	run(api.TypeDconf, a.applyDconf(x.Dconf))
	run(api.TypePolkit, applyPolkit(x.Polkit))
	run(api.TypeSudo, applySudo(x.Sudo))
	run(api.TypeBootloader, a.applyBootloader(x.Bootloader))
	run(api.TypeNetwork, a.applyNetwork(x.Network))
	run(api.TypePrinters, a.applyPrinters(x.Printers))
	run(api.TypeArtifacts, a.applyArtifacts(x.Artifacts))
	run(api.TypeHostname, a.applyHostname(x.Hostname))
	run(api.TypeScreenLock, a.revertScreenLock())
	a.ensureDependencies()
	a.notifyEscrow()
}

// repoFiles renders a repository for this host's family: key file name and
// content (none with KeyFile) and source file name and content. prefix is
// limdm- for declarations and limdm-app- for catalog apps.
func (h *host) repoFiles(prefix string, r api.Repository) (keyName, key, srcName, src string) {
	if h.family == "debian" {
		keyPath := r.KeyFile
		if keyPath == "" {
			keyName, key = prefix+r.Name+".asc", r.Key
			keyPath = "/etc/apt/keyrings/" + keyName
		}
		comp := "" // a flat suite (ending in /) has none
		if r.Components != "" {
			comp = "\nComponents: " + r.Components
		}
		return keyName, key, prefix + r.Name + ".sources", managedHeader + "Types: deb\nURIs: " + r.URL + "\nSuites: " + r.Suites +
			comp + "\nSigned-By: " + keyPath + "\n"
	}
	keyPath := r.KeyFile
	if keyPath == "" {
		keyName, key = "RPM-GPG-KEY-"+prefix+r.Name, r.Key
		keyPath = "/etc/pki/rpm-gpg/" + keyName
	}
	check := "gpgcheck=1\nrepo_gpgcheck=0"
	if r.SignedMetadata {
		check = "gpgcheck=0\nrepo_gpgcheck=1"
	}
	if h.family == "suse" {
		if !r.SignedMetadata {
			check += "\npkg_gpgcheck=1" // explicit: zypper ties it to gpgcheck otherwise
		}
		check += "\nautorefresh=1\ntype=rpm-md"
	}
	return keyName, key, prefix + r.Name + ".repo", managedHeader + "[" + prefix + r.Name + "]\nname=" + r.Name + "\nbaseurl=" + r.URL +
		"\nenabled=1\n" + check + "\ngpgkey=file://" + keyPath + "\n"
}

// repoDirs are the key and source directories of this host's family.
func (h *host) repoDirs() (keyDir, srcDir string) {
	if h.family == "debian" {
		return "/etc/apt/keyrings", "/etc/apt/sources.list.d"
	}
	if h.family == "suse" {
		return "/etc/pki/rpm-gpg", "/etc/zypp/repos.d"
	}
	return "/etc/pki/rpm-gpg", "/etc/yum.repos.d"
}

func (a *Agent) applyRepositories(repos []api.Repository) error {
	keys, sources := map[string]string{}, map[string]string{}
	existing := a.host.repos()
	var errs []error
	for _, r := range repos {
		if r.Family != a.host.family {
			continue
		}
		if f := aptServedBy(a.host.family, existing, r, func(f string) bool { return strings.HasPrefix(filepath.Base(f), "limdm-") }); f != "" {
			errs = append(errs, fmt.Errorf("repository %s: %s already has this source; remove it there to manage it with LiMDM", r.Name, f))
			continue
		}
		kn, k, sn, src := a.host.repoFiles("limdm-", r)
		if kn != "" {
			keys[kn] = k
		}
		sources[sn] = src
	}
	keyDir, srcDir := a.host.repoDirs()
	// osquery's source and catalog app sources have their own owners
	keyKeep, srcKeep := appRepoFiles(keyDir), appRepoFiles(srcDir)
	keyPrefix, keySuffix, srcSuffix := "RPM-GPG-KEY-limdm-", "", ".repo"
	if a.host.family == "debian" {
		keyPrefix, keySuffix, srcSuffix = "limdm-", ".asc", ".sources"
	}
	keyKeep = append(keyKeep, keyPrefix+"osquery"+keySuffix)
	stale := staleFiles(keyDir, keyPrefix, keySuffix, keys, keyKeep)
	c1, err1 := syncManaged(keyDir, keyPrefix, keySuffix, keys, keyKeep...)
	c2, err2 := syncManaged(srcDir, "limdm-", srcSuffix, sources, append(srcKeep, "limdm-osquery"+srcSuffix)...)
	// every cycle, not only on a changed file: a failed import is retried
	errs = append(errs, err1, err2, a.host.trustKeys(keyPaths(keyDir, keys)...))
	a.host.untrustKeys(stale)
	if c1 || c2 {
		a.host.aptStale.Store(true) // refresh package lists with the new sources
		a.event("package sources updated")
	}
	return errors.Join(errs...)
}

func keyPaths(dir string, keys map[string]string) []string {
	var paths []string
	for kn := range keys {
		paths = append(paths, filepath.Join(dir, kn))
	}
	return paths
}

// staleFiles reads the files syncManaged is about to remove.
func staleFiles(dir, prefix, suffix string, desired map[string]string, keep []string) []string {
	var out []string
	existing, _ := filepath.Glob(filepath.Join(dir, prefix+"*"+suffix))
	for _, f := range existing {
		if _, ok := desired[filepath.Base(f)]; !ok && !slices.Contains(keep, filepath.Base(f)) {
			out = append(out, readFile(f))
		}
	}
	return out
}

// aptServedBy names a file outside own with an enabled apt source for r's
// URI and one of its suites: a second entry with another Signed-By makes
// apt refuse every source list.
func aptServedBy(family string, existing []api.Repo, r api.Repository, own func(file string) bool) string {
	if family != "debian" {
		return ""
	}
	norm := func(u string) string { return strings.TrimSuffix(u, "/") }
	suites := strings.Fields(r.Suites)
	for _, e := range existing {
		if !e.Enabled || own(e.File) {
			continue
		}
		if slices.ContainsFunc(strings.Fields(e.URL), func(u string) bool { return norm(u) == norm(r.URL) }) &&
			slices.ContainsFunc(strings.Fields(e.Suites), func(s string) bool { return slices.Contains(suites, s) }) {
			return e.File
		}
	}
	return ""
}

// appRepoFiles lists the catalog apps' repository files in dir.
func appRepoFiles(dir string) []string {
	var names []string
	for _, pat := range []string{"limdm-app-*", "RPM-GPG-KEY-limdm-app-*"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, f := range m {
			names = append(names, filepath.Base(f))
		}
	}
	return names
}

// appRepoMu serializes the catalog apps' repository files: installs run in
// the background next to the cycle's sync.
var appRepoMu sync.Mutex

// setAppRepos writes the vendor repositories of catalog apps for this host.
// A file is named by repository name, URI and suites: apps sharing a
// repository share one file, apps reusing a name do not overwrite each
// other, and a repository apt already has from another file is left out.
// With sync the files are exactly these repositories: those of apps no
// longer installed, or written under older names, are removed.
func (a *Agent) setAppRepos(repos []api.Repository, sync bool) error {
	appRepoMu.Lock()
	defer appRepoMu.Unlock()
	keyDir, srcDir := a.host.repoDirs()
	keys, sources := map[string]string{}, map[string]string{}
	existing := a.host.repos()
	seen := map[string]bool{}
	for _, r := range repos {
		// the catalog has Debian and Fedora sources; an rpm-md repository works with zypper too
		if r.Family != a.host.family && (r.Family != "fedora" || a.host.family != "suse") {
			continue
		}
		id := strings.TrimSuffix(r.URL, "/") + " " + strings.Join(strings.Fields(r.Suites), " ")
		if seen[id] || aptServedBy(a.host.family, existing, r, func(f string) bool { return strings.HasPrefix(filepath.Base(f), "limdm-app-") }) != "" {
			continue
		}
		seen[id] = true
		r.Name += "-" + contentSum([]byte(id))[:8]
		kn, k, sn, s := a.host.repoFiles("limdm-app-", r)
		if kn != "" {
			keys[kn] = k
		}
		sources[sn] = s
	}
	keyPrefix, keySuffix, srcSuffix := "RPM-GPG-KEY-limdm-app-", "", ".repo"
	if a.host.family == "debian" {
		keyPrefix, keySuffix, srcSuffix = "limdm-app-", ".asc", ".sources"
	}
	changed := false
	var stale []string
	var errs []error
	if sync {
		stale = staleFiles(keyDir, keyPrefix, keySuffix, keys, nil)
		c1, err1 := syncManaged(keyDir, keyPrefix, keySuffix, keys)
		c2, err2 := syncManaged(srcDir, "limdm-app-", srcSuffix, sources)
		changed, errs = c1 || c2, append(errs, err1, err2)
	} else {
		for dir, files := range map[string]map[string]string{keyDir: keys, srcDir: sources} {
			for n, content := range files {
				c, err := writeIfChanged(filepath.Join(dir, n), content, 0o644)
				changed, errs = changed || c, append(errs, err)
			}
		}
	}
	errs = append(errs, a.host.trustKeys(keyPaths(keyDir, keys)...))
	a.host.untrustKeys(stale)
	if changed {
		a.host.aptStale.Store(true)
		a.event("package sources updated")
	}
	return errors.Join(errs...)
}

// appRepos are the repositories of the catalog apps installed from packages
// or being installed: their sources stay, all others go (applyCatalog).
func (a *Agent) appRepos(c *api.Catalog, fl map[string]string) []api.Repository {
	var repos []api.Repository
	for _, app := range c.Apps {
		j := a.store.job(app.ID)
		busy := j != nil && j.Err == "" && j.Action == "install"
		if st := a.appState(app, fl); !busy && (!st.Installed || st.Via != "package") {
			continue
		}
		for _, src := range app.Sources {
			repos = append(repos, src.Repos...)
		}
	}
	return repos
}

// caAnchors is where this family keeps local CA certificates and the
// command that rebuilds the trust store.
func (h *host) caAnchors() (dir, ext, update string) {
	switch h.family {
	case "fedora":
		return "/etc/pki/ca-trust/source/anchors", ".pem", "update-ca-trust"
	case "suse":
		return "/etc/pki/trust/anchors", ".pem", "update-ca-certificates"
	case "arch":
		return "/etc/ca-certificates/trust-source/anchors", ".crt", "update-ca-trust"
	}
	return "/usr/local/share/ca-certificates", ".crt", "update-ca-certificates" // Debian family, Alpine
}

func (a *Agent) applyCertificates(certs []api.Certificate) error {
	desired := map[string]string{}
	dir, ext, update := a.host.caAnchors()
	for _, c := range certs {
		// only the validated certificate, encoded again: text around or
		// after it never reaches the trust store
		if b, _ := pem.Decode([]byte(c.PEM)); b != nil && b.Type == "CERTIFICATE" {
			desired["limdm-"+c.Name+ext] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes}))
		}
	}
	changed, err := syncManaged(dir, "limdm-", ext, desired)
	if err != nil {
		return err
	}
	// a failed rebuild is tried again every cycle until it succeeds: the
	// anchors are written already, so nothing else would change
	if changed {
		a.state.CATrustStale = true
	}
	if !a.state.CATrustStale {
		return nil
	}
	if _, err := sh(update); err != nil {
		return err
	}
	a.state.CATrustStale = false
	a.event("trusted CA certificates updated (%d managed)", len(certs))
	return nil
}

func applySysctlCustom(set map[string]string) error {
	const f = "/etc/sysctl.d/70-limdm-custom.conf"
	content := ""
	if len(set) > 0 {
		var b strings.Builder
		b.WriteString(managedHeader)
		for _, k := range sortedKeys(set) {
			fmt.Fprintf(&b, "%s = %s\n", k, set[k])
		}
		content = b.String()
	}
	changed, err := writeOrRemove(f, content, 0o644)
	if err != nil || !changed || content == "" {
		return err
	}
	_, err = sh("sysctl", "-q", "-e", "-p", f)
	return err
}

func applyModulesCustom(mods []string) error {
	content := ""
	if len(mods) > 0 {
		var b strings.Builder
		b.WriteString(managedHeader)
		for _, m := range slices.Sorted(slices.Values(mods)) {
			fmt.Fprintf(&b, "install %s /bin/false\nblacklist %s\n", m, m)
		}
		content = b.String()
	}
	// 00 sorts before vendor install lines, see modprobeHardening
	if _, err := writeOrRemove("/etc/modprobe.d/70-limdm-custom.conf", "", 0o644); err != nil { // name before 0.35
		return err
	}
	_, err := writeOrRemove("/etc/modprobe.d/00-limdm-custom.conf", content, 0o644)
	return err
}

// applySSHCustom adds allowed sshd options after the compliance drop-in
// (sshd keeps the first value, so the baseline cannot be overridden).
func applySSHCustom(opts map[string]string) error {
	bin := sshdBinary()
	if bin == "" {
		if len(opts) > 0 {
			return errors.New("no SSH server installed")
		}
		return nil
	}
	const f = "/etc/ssh/sshd_config.d/02-limdm-custom.conf"
	content := ""
	if len(opts) > 0 {
		if err := sshdDropinsActive(); err != nil {
			return err
		}
		var b strings.Builder
		b.WriteString(managedHeader)
		for _, k := range sortedKeys(opts) {
			fmt.Fprintf(&b, "%s %s\n", k, opts[k])
		}
		content = b.String()
	}
	old, readErr := os.ReadFile(f)
	changed, err := writeOrRemove(f, content, 0o600)
	if err != nil || !changed {
		return err
	}
	restore := func() error {
		if readErr == nil {
			return os.WriteFile(f, old, 0o600) //nolint:gosec // constant path, restoring the previous file
		}
		return os.Remove(f)
	}
	if _, err := sh(bin, "-t"); err != nil {
		return errors.Join(err, restore())
	}
	listen := sshListenChanged(string(old), content)
	var ports []int
	if listen {
		// SELinux label and firewall first: sshd must be able to bind
		// and be reached on the new port before it moves there
		ports = sshdPorts(bin, content)
		if err := allowSSHPorts(ports); err != nil {
			return errors.Join(err, restore())
		}
	}
	// Ubuntu 22.10 and newer listen through ssh.socket: its generator
	// turns Port and ListenAddress into the socket's addresses at
	// daemon-reload; sshd holds the old sockets until it restarts too
	// (KillMode=process keeps the sessions). A socket that cannot bind the
	// new address gets the previous drop in back, so sshd stays reachable
	// and the next cycle writes and restarts again.
	if listen && unitActive("ssh.socket") {
		err := restartSSHSocket()
		if err != nil {
			return errors.Join(err, restore(), restartSSHSocket())
		}
		closeOldSSHPorts(string(old), ports)
		return nil
	}
	if err := reloadSSHD(); err != nil || !listen {
		return err
	}
	// a port sshd cannot bind ends it: the previous drop in comes back
	if err := sshListening(ports); err != nil {
		return errors.Join(err, restore(), restartSSHD())
	}
	closeOldSSHPorts(string(old), ports)
	return nil
}

// closeOldSSHPorts closes the firewall ports only the previous drop in
// declared. The SELinux label stays: it opens nothing by itself.
func closeOldSSHPorts(old string, now []int) {
	for _, p := range sshConfPorts(old) {
		if p != 22 && !slices.Contains(now, p) {
			_ = sshFirewallPort(strconv.Itoa(p), false)
		}
	}
}

func restartSSHSocket() error {
	if _, err := sh("systemctl", "daemon-reload"); err != nil {
		return err
	}
	_, err := sh("systemctl", "restart", "ssh.socket", "ssh.service")
	return err
}

var sshListenOpt = regexp.MustCompile(`(?im)^(port|listenaddress)\s.*$`)

// sshListenChanged: the Port or ListenAddress lines of two sshd drop-ins differ.
func sshListenChanged(old, cur string) bool {
	return !slices.Equal(sshListenOpt.FindAllString(old, -1), sshListenOpt.FindAllString(cur, -1))
}

func applyBanner(b *api.Banner) error {
	if b == nil {
		return applyGDMBanner("")
	}
	errs := []error{applyGDMBanner(b.Issue)}
	if b.Issue != "" {
		text := strings.TrimRight(b.Issue, "\n") + "\n"
		_, e1 := writeIfChanged("/etc/issue", text, 0o644)
		_, e2 := writeIfChanged("/etc/issue.net", text, 0o644)
		errs = append(errs, e1, e2)
	}
	if b.Motd != "" {
		_, err := writeIfChanged("/etc/motd", strings.TrimRight(b.Motd, "\n")+"\n", 0o644)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

var (
	resolvedDNSConf = "/etc/systemd/resolved.conf.d/60-limdm.conf"
	nmDNSConf       = "/etc/NetworkManager/conf.d/60-limdm-dns.conf"
)

// resolvedInUse reports whether the system resolver is systemd-resolved:
// /etc/resolv.conf points at its stub (or lists it), so a resolved.conf
// drop in reaches every program. Otherwise NetworkManager or another tool
// writes resolv.conf itself and the drop in has no effect.
func resolvedInUse() bool {
	if !unitActive("systemd-resolved") {
		return false
	}
	if t, err := os.Readlink(resolvConf); err == nil && strings.Contains(t, "/run/systemd/resolve/") {
		return true
	}
	for _, l := range strings.Split(readFile(resolvConf), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "nameserver" && (f[1] == "127.0.0.53" || f[1] == "127.0.0.54") {
			return true
		}
	}
	return false
}

// dnsFiles renders the declaration for systemd-resolved and for
// NetworkManager's global DNS (resolv.conf written by NetworkManager, the
// default of Arch, Manjaro and many desktops). The global DNS of
// NetworkManager replaces the servers of every connection, VPNs included.
func dnsFiles(d *api.DNS) (resolved, nm string) {
	sec := "allow-downgrade"
	if d.DNSSEC {
		sec = "yes"
	}
	// the routing domain ~. sends every query without a more specific
	// routing domain to these servers, not also to DHCP or VPN link servers
	resolved = managedHeader + "[Resolve]\nDNS=" + strings.Join(d.Servers, " ") + "\nDomains=" + strings.Join(append([]string{"~."}, d.Domains...), " ") + "\nDNSSEC=" + sec + "\n"
	nm = managedHeader + "[global-dns]\n"
	if len(d.Domains) > 0 {
		nm += "searches=" + strings.Join(d.Domains, ",") + "\n"
	}
	nm += "\n[global-dns-domain-*]\nservers=" + strings.Join(d.Servers, ",") + "\n"
	return resolved, nm
}

func (a *Agent) applyDNS(d *api.DNS) error {
	resolved, nm := "", ""
	var netconfig map[string]string
	if d != nil {
		r, n := dnsFiles(d)
		switch {
		case resolvedInUse():
			resolved = r
		case unitActive("NetworkManager"):
			if d.DNSSEC {
				return errors.New("DNSSEC needs systemd-resolved as the system resolver; NetworkManager writes /etc/resolv.conf here")
			}
			nm = n
		case netconfigInUse():
			if d.DNSSEC {
				return errors.New("DNSSEC needs systemd-resolved as the system resolver; netconfig writes /etc/resolv.conf here")
			}
			netconfig = netconfigDNSValues(d)
		default:
			return errors.New("neither systemd-resolved (with /etc/resolv.conf on its stub), NetworkManager nor wicked with netconfig manages DNS")
		}
	}
	errs := []error{a.syncNetconfigDNS(netconfig)}
	if changed, err := writeOrRemove(resolvedDNSConf, resolved, 0o644); err != nil {
		errs = append(errs, err)
	} else if changed {
		errs = append(errs, svc("try-restart", "systemd-resolved"))
	}
	if changed, err := writeOrRemove(nmDNSConf, nm, 0o644); err != nil {
		errs = append(errs, err)
	} else if changed && hasCmd("nmcli") {
		_, err := sh("nmcli", "general", "reload") // rereads the configuration and rewrites resolv.conf
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func applyNTP(n *api.NTP) error {
	timesyncd := "/etc/systemd/timesyncd.conf.d/60-limdm.conf"
	chrony := "/etc/chrony/sources.d/limdm.sources"
	if n == nil {
		_, e1 := writeOrRemove(timesyncd, "", 0o644)
		removed, e2 := writeOrRemove(chrony, "", 0o644)
		restored, e3 := chronyPools(ubuntuPools, true)
		var e4 error
		if (removed || restored) && hasCmd("chronyc") {
			_, e4 = sh("chronyc", "reload", "sources")
		}
		return errors.Join(e1, e2, e3, e4, applyChronyConfd(nil))
	}
	switch {
	case unitActive("systemd-timesyncd"):
		changed, err := writeIfChanged(timesyncd, managedHeader+"[Time]\nNTP="+strings.Join(n.Servers, " ")+"\n", 0o644)
		if err == nil && changed {
			err = svc("restart", "systemd-timesyncd")
		}
		if err == nil && n.NTS {
			err = errors.New("NTS needs chrony: systemd-timesyncd syncs these servers without authentication")
		}
		return err
	case exists("/etc/chrony/sources.d"):
		changed, err := writeIfChanged(chrony, chronyServers(n), 0o644)
		if err != nil {
			return err
		}
		// Ubuntu's NTS pools are marked prefer too: they stay off while
		// time servers are declared
		off, err := chronyPools(ubuntuPools, false)
		if err != nil || !changed && !off {
			return err
		}
		_, err = sh("chronyc", "reload", "sources")
		return err
	case chronyReadsConfd():
		return applyChronyConfd(n)
	case unitActive("chronyd") && exists("/etc/chrony.conf"):
		return applyChronyInclude(n)
	}
	return errors.New("no supported time service (systemd-timesyncd, or chrony with /etc/chrony/sources.d or /etc/chrony.d)")
}

// ubuntuPools is the chrony source file Ubuntu's chrony package keeps with
// ucf; a variable for tests.
var ubuntuPools = "/etc/chrony/sources.d/ubuntu-ntp-pools.sources"

// chronyPools switches a chrony source file off by renaming it (chrony
// reads *.sources only) or back on, and reports whether anything moved. A
// file the package recreated while switched off wins over the old copy.
func chronyPools(file string, on bool) (bool, error) {
	parked := file + ".limdm-off"
	switch {
	case !on && exists(file):
		return true, os.Rename(file, parked)
	case on && exists(parked) && exists(file):
		return false, os.Remove(parked)
	case on && exists(parked):
		return true, os.Rename(parked, file)
	}
	return false, nil
}

func (a *Agent) applyFlatpak(f *api.Flatpak) error {
	if f == nil || (len(f.Remotes) == 0 && len(f.Install) == 0 && len(f.Remove) == 0) {
		return nil
	}
	if !hasCmd("flatpak") {
		if err := a.host.install("flatpak"); err != nil {
			return err
		}
	}
	var errs []error
	sysRemotes, userRemotes := []api.FlatpakRemote{}, []api.FlatpakRemote{}
	for _, r := range f.Remotes {
		if r.InstallationScope() == "user" {
			userRemotes = append(userRemotes, r)
		} else {
			sysRemotes = append(sysRemotes, r)
		}
	}
	if len(sysRemotes) > 0 {
		out, _ := flatpakCmd(nil, time.Minute, "remotes", "--show-disabled", "--columns=name,url,title,options")
		existing := parseFlatpakRemotes(out, "system")
		for _, r := range sysRemotes {
			if err := applyRemote(nil, r, existing); err != nil {
				errs = append(errs, fmt.Errorf("remote %s: %w", r.Name, err))
			}
		}
	}
	if len(userRemotes) > 0 {
		accts, _ := nssAccounts()
		for _, u := range flatpakUsers(accts, true) {
			out, _ := flatpakCmd(&u, time.Minute, "remotes", "--show-disabled", "--columns=name,url,title,options")
			existing := parseFlatpakRemotes(out, u.Name)
			for _, r := range userRemotes {
				if err := applyRemote(&u, r, existing); err != nil {
					errs = append(errs, fmt.Errorf("remote %s for %s: %w", r.Name, u.Name, err))
				}
			}
		}
	}
	out, _ := sh("flatpak", "list", "--system", "--app", "--columns=application")
	installed := strings.Fields(out)
	for _, app := range f.Install {
		if !slices.Contains(installed, app) {
			if _, err := run(30*time.Minute, "flatpak", "install", "-y", "--system", "--noninteractive", app); err != nil {
				errs = append(errs, err)
			} else {
				a.event("installed flatpak %s", app)
			}
		}
	}
	for _, app := range f.Remove {
		if slices.Contains(installed, app) {
			if _, err := run(10*time.Minute, "flatpak", "uninstall", "-y", "--system", "--noninteractive", app); err != nil {
				errs = append(errs, err)
			} else {
				a.event("removed flatpak %s", app)
			}
		}
	}
	return errors.Join(errs...)
}

// applyScripts runs recurring scripts when due; devices must allow scripts.
func (a *Agent) applyScripts(scripts []api.Script) error {
	if len(scripts) == 0 {
		return nil
	}
	if !a.cfg.AllowScripts {
		return errors.New("scripts are disabled on this device (enroll with --allow-scripts)")
	}
	if a.state.ScriptRuns == nil {
		a.state.ScriptRuns = map[string]time.Time{}
	}
	if a.state.ScriptSums == nil {
		a.state.ScriptSums = map[string]string{}
	}
	var errs []error
	for _, sc := range scripts {
		now := time.Now().Round(0) // wall clock, suspend included
		sum := scriptSum(sc)
		if a.state.ScriptSums[sc.Name] == "" && !a.state.ScriptRuns[sc.Name].IsZero() {
			a.state.ScriptSums[sc.Name] = sum // ran before agents kept sums: not a change
		}
		if !scriptDue(sc, a.state.ScriptRuns[sc.Name], a.state.ScriptSums[sc.Name], sum, now, scriptJitter(a.cfg.DeviceID, sc)) {
			if _, seen := a.state.ScriptRuns[sc.Name]; !seen {
				a.state.ScriptRuns[sc.Name] = now // a new schedule waits for its next slot
			}
			continue
		}
		a.state.ScriptRuns[sc.Name], a.state.ScriptSums[sc.Name] = now, sum
		res, err := runScript(sc.Body, sc.Params, sc.TimeoutMinutes)
		res.Name = sc.Name
		if len(a.state.ScriptResults) >= 50 { // bounded while offline: the oldest go first
			a.state.ScriptResults = a.state.ScriptResults[1:]
		}
		a.state.ScriptResults = append(a.state.ScriptResults, res)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sc.Name, err))
		}
	}
	return errors.Join(errs...)
}
