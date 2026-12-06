package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// ---- snaps and AppImages in the inventory ----

func snapInventory() []api.SnapApp {
	if !hasCmd("snap") {
		return nil
	}
	out, err := sh("snap", "list", "--unicode=never", "--color=never")
	if err != nil {
		return nil
	}
	snaps := parseSnapList(out)
	// snap list shortens long channels to "1/stable/…": snapd's API has them whole
	tracking := snapdTracking()
	pending := snapRefreshes()
	for i := range snaps {
		if t := tracking[snaps[i].Name]; t != "" {
			snaps[i].Tracking = t
		}
		for _, p := range pending {
			// an applied refresh leaves the cached entry behind: same revision
			if p.Name == snaps[i].Name && p.Revision != snaps[i].Revision {
				snaps[i].RefreshVersion, snaps[i].RefreshRevision = p.Version, p.Revision
			}
		}
	}
	return snaps
}

// parseSnapList reads "Name Version Rev Tracking Publisher Notes" of snap
// list and "Name Version Rev Size Publisher Notes" of snap refresh --list
// (the header is localized and skipped). Under --unicode=never a verified
// publisher ends in "**", a starred one in "*".
func parseSnapList(out string) []api.SnapApp {
	var res []api.SnapApp
	for i, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 5 {
			continue
		}
		s := api.SnapApp{Name: f[0], Version: f[1], Revision: f[2], Tracking: f[3], Publisher: strings.TrimRight(f[4], "*✓✪")}
		switch {
		case strings.HasSuffix(f[4], "**"), strings.HasSuffix(f[4], "✓"):
			s.Validation = "verified"
		case strings.HasSuffix(f[4], "*"), strings.HasSuffix(f[4], "✪"):
			s.Validation = "starred"
		}
		if len(f) > 5 && f[5] != "-" {
			s.Notes = f[5]
		}
		res = append(res, s)
	}
	return res
}

// appImageInventory lists the AppImage files of appImageScan. With private
// set (privacy.logged_in_users off) a file in a person's home is reported
// as ~/<file name> without owner: directory names in a home often tell
// private matters. Removal resolves the short form again (resolveAppImage).
func appImageInventory(accts []api.Account, private bool) []api.AppImage {
	var res []api.AppImage
	for _, h := range appImageScan(accts) {
		if private && h.home {
			h.Path, h.Owner = "~/"+filepath.Base(h.Path), ""
		}
		res = append(res, h.AppImage)
	}
	return res
}

// resolveAppImage maps a ~/<file name> of a private inventory back to the
// one file it stands for.
func resolveAppImage(name string) (string, error) {
	if !strings.HasPrefix(name, "~/") {
		return name, nil
	}
	accts, _ := nssAccounts()
	var match []string
	for _, h := range appImageScan(accts) {
		if h.home && "~/"+filepath.Base(h.Path) == name {
			match = append(match, h.Path)
		}
	}
	if len(match) != 1 {
		return "", fmt.Errorf("%s matches %d AppImage files in the homes", name, len(match))
	}
	return match[0], nil
}

type appImageHit struct {
	api.AppImage
	home bool // below a person's home directory
}

// appImageScan finds AppImage files where people keep them: below each
// person's home as passwd names it (four levels, so /var/home and homes
// outside /home count too), /root (four), /opt (three) and
// /usr/local/bin. Bounded to 200.
func appImageScan(accts []api.Account) []appImageHit {
	var res []appImageHit
	roots := map[string]int{"/opt": 3, "/usr/local/bin": 1, "/root": 4}
	homes := map[string]bool{}
	for _, a := range accts {
		if h := filepath.Clean(a.Home); !a.System && a.UID >= 1000 && filepath.IsAbs(a.Home) && h != "/" {
			if _, ok := roots[h]; !ok {
				roots[h], homes[h] = 4, true
			}
		}
	}
	seen := map[string]bool{} // a home below another root
	for root, depth := range roots {
		base := strings.Count(root, "/")
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || len(res) >= 200 {
				return filepath.SkipDir
			}
			if d.IsDir() {
				if strings.Count(p, "/")-base >= depth || (p != root && strings.HasPrefix(d.Name(), ".") && d.Name() != ".local") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), ".appimage") || d.Type()&fs.ModeSymlink != 0 || seen[p] {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			seen[p] = true
			ai := api.AppImage{Path: p, SizeMB: info.Size() >> 20}
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				if u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err == nil {
					ai.Owner = u.Username
				}
			}
			res = append(res, appImageHit{ai, homes[root]})
			return nil
		})
	}
	return res
}

// ---- software_remove ----

// removeSoftware removes a package, snap, Flatpak (system or a user's) or
// AppImage file that IT picked in the console.
func (a *Agent) removeSoftware(payload string) (string, error) {
	var r api.SoftwareRemove
	if err := json.Unmarshal([]byte(payload), &r); err != nil {
		return "", err
	}
	if err := r.Validate(); err != nil {
		return "", err
	}
	switch r.Kind {
	case "package":
		if !a.host.isInstalled(r.Name) {
			return "", fmt.Errorf("package %s is not installed", r.Name)
		}
		// refuses protected packages, and more packages than r.Also confirms
		more, err := a.host.removeConfirmed(r.Also, r.Name)
		if err != nil {
			var ar *alsoRemoves
			if errors.As(err, &ar) { // machine readable lines for the console's confirmation
				return "", fmt.Errorf("%w\n%s%s\n%s%s", err, api.RemoveRequestedPrefix, r.Name, api.AlsoRemovesPrefix, strings.Join(ar.More, " "))
			}
			return "", err
		}
		if len(more) > 0 {
			all := r.Name + " " + strings.Join(more, " ")
			a.event("removed %s %s on IT's request", "packages", all)
			return "removed packages " + all, nil
		}
	case "snap":
		if _, err := run(30*time.Minute, "snap", "remove", "--purge", r.Name); err != nil {
			return "", err
		}
	case "flatpak":
		if r.Installation == "system" {
			if _, err := flatpakCmd(nil, 30*time.Minute, "uninstall", "-y", "--noninteractive", "--system", r.Name); err != nil {
				return "", err
			}
		} else if _, err := run(30*time.Minute, "runuser", "-u", r.Installation, "--", "flatpak", "uninstall", "-y", "--noninteractive", "--user", r.Name); err != nil {
			return "", err
		}
	case "appimage":
		path, err := resolveAppImage(r.Name) // reported as named: a ~/ form stays short
		if err != nil {
			return "", err
		}
		// the path lies below a home its user controls: a directory swapped
		// for a symlink since the inventory must not redirect root's unlink
		if err := removeRegularNoFollow(path); err != nil {
			return "", fmt.Errorf("no such AppImage file: %w", err)
		}
	}
	a.event("removed %s %s on IT's request", r.Kind, r.Name)
	return "removed " + r.Kind + " " + r.Name, nil
}

// archKernel matches the kernel packages of Arch and its derivatives:
// linux, linux-lts, linux-zen, linux-hardened, linux-rt, Manjaro's linux612
// and CachyOS' linux-cachyos with its variants (not headers or modules).
var archKernel = regexp.MustCompile(`^linux(\d{2,3}|-lts|-zen|-hardened|-rt|-cachyos(-(lts|bore|eevdf|bmq|rc|rt-bore|server|hardened|deckify))?)?$`)

// protectedPackage: removing these would take down the agent or the system.
func protectedPackage(name string) bool {
	switch name {
	case "limdm-agent", "systemd", "dpkg", "apt", "rpm", "dnf", "pacman", "bash", "coreutils", "sudo", "openssh-server", "openssh", "linux-image-generic", "kernel", "kernel-core", "glibc", "libc6", "osquery", "cryptsetup",
		// the agent package's dependencies (.goreleaser.yml): removing one removes the agent
		"util-linux", "cryptsetup-bin", "iproute2", "procps", "procps-ng", "kmod", "gpg", "gnupg", "openssl", "openssl-3",
		"nftables", "auditd", "audit", "nvme-cli", "hdparm", "shadow", "pacman-contrib", "openrc", "findmnt", "lsblk", "runuser",
		// Proxmox VE: the stack, its cluster, storage and guests
		"proxmox-ve", "pve-manager", "pve-cluster", "pve-qemu-kvm", "lxc-pve", "zfsutils-linux", "corosync",
		// Void: the package manager, the base meta package (runit, the C library, elogind) and the syslog
		"xbps", "base-system", "runit-void", "socklog-void",
		// Alpine: the C library, the shell tools, the package manager and the base meta package
		"musl", "busybox", "apk-tools", "alpine-base",
		// openSUSE: the package manager and the boot chain
		"zypper", "libzypp", "shim",
		// Debian, Ubuntu, Arch: init, the base layout and the C library tools
		"systemd-sysv", "init", "base-files", "libc-bin", "filesystem", "base":
		return true
	}
	return bootPackage.MatchString(name) || archKernel.MatchString(name) || pveKernel.MatchString(name) || voidKernel.MatchString(name)
}

// bootPackage matches the kernels of openSUSE (kernel-default,
// kernel-longterm and their flavors) and Debian (linux-image-*) and the
// grub2 boot loader packages.
var bootPackage = regexp.MustCompile(`^(kernel-(default|longterm)|linux-image-|grub2($|-))`)

// voidKernel matches Void's kernel series packages (linux6.18), not the
// headers or dbg packages.
var voidKernel = regexp.MustCompile(`^linux\d+\.\d+$`)

// pveKernel matches the Proxmox VE kernels and their meta packages
// (proxmox-kernel-6.8, proxmox-kernel-6.8.12-4-pve-signed, the older
// pve-kernel-*), not the headers.
var pveKernel = regexp.MustCompile(`^(proxmox|pve)-kernel-`)
