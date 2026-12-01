package agent

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Snaps in the software catalog: on Ubuntu, Firefox, Thunderbird and the
// apps of App Center are snaps. The catalog has no snap source, but an app
// installed as a snap counts as installed (no duplicate Flatpak next to
// it) and its removal removes the snap.

// installedVia tells how name is installed: "package", "snap" or "".
// Ubuntu's transitional debs (firefox 1:1snap1) only install the snap of
// the same name: they count through the snap, so a removed snap is not
// installed even while the deb stays.
func (a *Agent) installedVia(name string) string {
	if a.host.isInstalled(name) && !a.host.snapTransitional(name) {
		return "package"
	}
	if snapInstalled(name) {
		return "snap"
	}
	return ""
}

// snapTransitional reports whether the installed deb name is one of
// Ubuntu's transitional packages that install a snap.
func (h *host) snapTransitional(name string) bool {
	if h.family != "debian" {
		return false
	}
	pkgs, _, err := h.installedPackages() // cached while dpkg's database is unchanged
	if err != nil {
		return false
	}
	for _, p := range pkgs {
		if p.Name == name {
			return snapVersionRe.MatchString(p.Version)
		}
	}
	return false
}

// snapVersionRe matches the versions of Ubuntu's transitional snap debs
// ("1:1snap1-0ubuntu11", "2:1snap1-0ubuntu5").
var snapVersionRe = regexp.MustCompile(`^(?:[0-9]+:)?[0-9]+snap[0-9]`)

// snapRoots are where snapd mounts installed snaps (Fedora and Arch use
// the second).
var snapRoots = []string{"/snap", "/var/lib/snapd/snap"}

// snapInstalled reports whether the snap name is installed, without asking
// snapd: every installed snap has its current revision link.
func snapInstalled(name string) bool {
	if name == "" || strings.ContainsAny(name, "/.") {
		return false
	}
	for _, r := range snapRoots {
		if _, err := os.Lstat(filepath.Join(r, name, "current")); err == nil {
			return true
		}
	}
	return false
}

// preferPackages reports whether package sources go before Flatpak ones:
// on a host with snapd and without flatpak (stock Ubuntu) a package needs
// no new runtime, and the first Flatpak install would pull flatpak and the
// GNOME runtimes onto the system.
func preferPackages() bool {
	return hasCmd("snap") && !hasCmd("flatpak")
}
