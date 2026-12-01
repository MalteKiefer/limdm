package agent

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The agent does not rely on what a device happens to have installed: the
// packages declare the core tools as dependencies, and every day the agent
// installs whatever is missing (a package may have been removed, or the
// agent was installed from the tarball). Desktop tools are only installed on
// devices with a desktop.

type dependency struct {
	cmd            string   // program the agent calls, or a file pattern (contains "/")
	debian, fedora string   // package providing it
	arch, alpine   string   // where the name differs from Fedora's
	suse           string   // likewise; noPackage when openSUSE has none
	void           string   // likewise; noPackage when Void has none
	desktop        bool     // only on devices with a desktop
	with           []string // only if one of these programs is installed
}

var dependencies = []dependency{
	{cmd: "cryptsetup", debian: "cryptsetup-bin", fedora: "cryptsetup"},
	{cmd: "findmnt", debian: "util-linux", fedora: "util-linux", alpine: "findmnt"},
	{cmd: "lsblk", debian: "util-linux", fedora: "util-linux", alpine: "lsblk"},
	{cmd: "runuser", debian: "util-linux", fedora: "util-linux", alpine: "runuser"},
	{cmd: "ip", debian: "iproute2", fedora: "iproute", arch: "iproute2", alpine: "iproute2", suse: "iproute2", void: "iproute2"},
	{cmd: "sysctl", debian: "procps", fedora: "procps-ng", arch: "procps-ng", alpine: "procps", suse: "procps"},
	{cmd: "modprobe", debian: "kmod", fedora: "kmod"},
	{cmd: "gpg", debian: "gpg", fedora: "gnupg2", arch: "gnupg", alpine: "gnupg", suse: "gpg2", void: "gnupg"},
	{cmd: "nft", debian: "nftables", fedora: "nftables"},
	{cmd: "auditctl", debian: "auditd", fedora: "audit"},
	// firmware erase of a wipe (wipe.go): the deb and rpm only recommend them,
	// pacman and apk packages cannot
	{cmd: "nvme", debian: "nvme-cli", fedora: "nvme-cli"},
	{cmd: "hdparm", debian: "hdparm", fedora: "hdparm"},
	{cmd: "notify-send", debian: "libnotify-bin", fedora: "libnotify", desktop: true, suse: "libnotify-tools"},
	{cmd: "dconf", debian: "dconf-cli", fedora: "dconf", desktop: true},
	// the GTK 4 desktop app (packaging/limdm-desktop-ui)
	{cmd: "python3", debian: "python3", fedora: "python3", desktop: true, arch: "python", alpine: "python3"},
	{cmd: "/usr/lib*/python3*/*-packages/gi/__init__.py", debian: "python3-gi", fedora: "python3-gobject", desktop: true, arch: "python-gobject", alpine: "py3-gobject3"},
	{cmd: "/usr/lib*/*/girepository-1.0/Gtk-4.0.typelib", debian: "gir1.2-gtk-4.0", fedora: "gtk4", desktop: true, alpine: "gtk4.0", suse: "typelib-1_0-Gtk-4_0"},
	{cmd: "/usr/lib*/*/girepository-1.0/Adw-1.typelib", debian: "gir1.2-adw-1", fedora: "libadwaita", desktop: true, suse: "typelib-1_0-Adw-1"},
	// GNOME Shell has no tray: the tray icon of the desktop helper needs the
	// AppIndicator extension (Ubuntu ships its own copy, which counts too).
	// Installed only; users enable it, a dconf default for enabled-extensions
	// would replace the distribution's list (Ubuntu's dock). openSUSE and
	// Void Linux do not package it (Void's status-icons extension is XEmbed
	// only): the helper says so with a notification every 30 days
	// (trayhost.go); the extension comes from extensions.gnome.org there.
	{cmd: "/usr/share/gnome-shell/extensions/*appindicator*/metadata.json", debian: "gnome-shell-extension-appindicator",
		fedora: "gnome-shell-extension-appindicator", desktop: true, with: []string{"gnome-shell"}, suse: noPackage, void: noPackage},
	// idle screen lock for compositors and window managers (screenlock.go)
	{cmd: "swayidle", debian: "swayidle", fedora: "swayidle", desktop: true, with: waylandCompositors},
	{cmd: "swaylock", debian: "swaylock", fedora: "swaylock", desktop: true, with: waylandCompositors},
	{cmd: "xss-lock", debian: "xss-lock", fedora: "xss-lock", desktop: true, with: x11WindowManagers},
	{cmd: "i3lock", debian: "i3lock", fedora: "i3lock", desktop: true, with: x11WindowManagers},
	{cmd: "xset", debian: "x11-xserver-utils", fedora: "xset", desktop: true, with: x11WindowManagers, arch: "xorg-xset"},
	{cmd: "xfce4-screensaver", debian: "xfce4-screensaver", fedora: "xfce4-screensaver", desktop: true, with: []string{"xfce4-session"}},
}

// noPackage marks a dependency the family does not package: it is skipped.
const noPackage = "-"

var depsChecked time.Time

// missingPackages lists the packages to install for absent tools.
func missingPackages(family string, desktopPresent, kde bool, has func(string) bool) []string {
	var pkgs []string
	add := func(p string) {
		for _, x := range pkgs {
			if x == p {
				return
			}
		}
		pkgs = append(pkgs, p)
	}
	for _, d := range dependencies {
		if (d.desktop && !desktopPresent) || has(d.cmd) || (d.with != nil && !slices.ContainsFunc(d.with, has)) {
			continue
		}
		if p := d.pkg(family); p != "" {
			add(p)
		}
	}
	// dialogs for the desktop helper: kdialog on KDE Plasma, zenity elsewhere
	if desktopPresent && !has("zenity") && !has("kdialog") {
		if kde {
			add("kdialog")
		} else {
			add("zenity")
		}
	}
	return pkgs
}

// ensureDependencies installs missing tools, at most once a day (hourly
// after a failure).
func (a *Agent) ensureDependencies() {
	if time.Since(depsChecked) < 24*time.Hour {
		return
	}
	depsChecked = time.Now()
	env, dm := desktop()
	pkgs := missingPackages(a.host.family, env != "" || dm != "", strings.HasPrefix(env, "KDE"), present)
	if len(pkgs) == 0 {
		return
	}
	err := a.host.install(pkgs...)
	installed := pkgs
	if err != nil && len(pkgs) > 1 {
		// one unknown name aborts the whole transaction (zypper exit 104,
		// apt "unable to locate"): one at a time, the others still install
		installed = nil
		var failed []string
		for _, p := range pkgs {
			if e := a.host.install(p); e != nil {
				failed = append(failed, p)
				err = e
			} else {
				installed = append(installed, p)
			}
		}
		if len(installed) > 0 {
			// the rest is missing from the repositories, not the network:
			// the next daily round tries it again
			a.event("installing missing tools %v failed: %v", failed, err)
			err = nil
		}
	}
	if err != nil {
		a.event("installing missing tools %v failed: %v", pkgs, err)
		// no network at boot or a busy package manager: again in an hour
		depsChecked = time.Now().Add(-23 * time.Hour)
		return
	}
	a.event("installed missing tools %v", installed)
	forgetWipePlan() // nvme-cli or hdparm may change the wipe method
}

// installFor installs the package that provides cmd (an entry of
// dependencies) when it is missing: a declared setting that needs a tool gets
// it right away, not only with the daily round.
func (a *Agent) installFor(cmd string) error {
	if present(cmd) {
		return nil
	}
	for _, d := range dependencies {
		if d.cmd == cmd {
			return a.installPkg(d)
		}
	}
	return fmt.Errorf("%s is not installed", cmd)
}

// installPkg installs the package of d for this host's family.
func (a *Agent) installPkg(d dependency) error {
	p := d.pkg(a.host.family)
	if p == "" {
		return fmt.Errorf("%s is not installed and %s has no package for it", d.cmd, a.host.family)
	}
	if err := a.host.install(p); err != nil {
		return fmt.Errorf("installing %s: %w", p, err)
	}
	a.event("installed missing tools %v", []string{p})
	return nil
}

// present reports whether a program is on PATH, or a file matching a pattern exists.
func present(c string) bool {
	if strings.Contains(c, "/") {
		m, _ := filepath.Glob(c)
		if len(m) == 0 && strings.HasPrefix(c, "/usr/lib*/*/") { // Fedora: /usr/lib64/girepository-1.0
			m, _ = filepath.Glob(strings.Replace(c, "/usr/lib*/*/", "/usr/lib*/", 1))
		}
		return len(m) > 0
	}
	_, err := exec.LookPath(c)
	return err == nil
}

// pkg is the package providing the dependency on a family, empty when the
// family has none.
func (d dependency) pkg(family string) string {
	switch {
	case family == "suse" && d.suse == noPackage, family == "void" && d.void == noPackage:
		return ""
	case family == "void" && d.void != "":
		return d.void
	case family == "debian":
		return d.debian
	case family == "arch" && d.arch != "":
		return d.arch
	case family == "alpine" && d.alpine != "":
		return d.alpine
	case family == "suse" && d.suse != "":
		return d.suse
	}
	return d.fedora
}
