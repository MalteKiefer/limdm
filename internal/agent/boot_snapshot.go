package agent

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Btrfs snapshot boots (openSUSE: snapper with sdbootutil or
// grub2-snapper-plugin). Every snapper snapshot gets a boot menu entry;
// one taken before the agent was installed boots a system without it: no
// lock, wipe, hardening or check in. /etc/limdm and /usr/bin are inside
// the root snapshot, /var/lib/limdm is not.

var (
	snapshotsDir     = "/.snapshots"
	sdbootEntryDirs  = []string{"/boot/loader/entries", "/efi/loader/entries", "/boot/efi/loader/entries"}
	snapshotSubvolRe = regexp.MustCompile(`\.snapshots/([0-9]+)/snapshot`)
	// btrfsDefault names the default subvolume of /; replaced in tests
	btrfsDefault = func() string {
		out, err := run(30*time.Second, "btrfs", "subvolume", "get-default", "/")
		if err != nil {
			return ""
		}
		_, p, _ := strings.Cut(strings.TrimSpace(out), " path ")
		return p
	}
)

// agentInSnapshot is the agent binary relative to a snapshot's root.
const agentInSnapshot = "usr/bin/limdm-agent"

// bootableSnapshots lists the snapper snapshots the boot menu offers:
// systemd-boot entries whose rootflags name one (sdbootutil) and snapshots
// with a grub-snapshot.cfg (grub2-snapper-plugin).
func bootableSnapshots() []int {
	var ids []int
	add := func(s string) {
		if n, err := strconv.Atoi(s); err == nil && !slices.Contains(ids, n) {
			ids = append(ids, n)
		}
	}
	for _, dir := range sdbootEntryDirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
		for _, f := range files {
			for _, l := range strings.Split(readFile(f), "\n") {
				if l = strings.TrimSpace(l); strings.HasPrefix(l, "options") {
					for _, m := range snapshotSubvolRe.FindAllStringSubmatch(l, -1) {
						add(m[1])
					}
				}
			}
		}
	}
	cfgs, _ := filepath.Glob(filepath.Join(snapshotsDir, "*", "grub-snapshot.cfg"))
	for _, c := range cfgs {
		add(filepath.Base(filepath.Dir(c)))
	}
	slices.Sort(ids)
	return ids
}

// runBootSnapshots: the system runs from its default subvolume, and every
// snapshot the boot menu offers holds the agent. Report only: removing
// snapshots is the administrator's call (snapper delete; sdbootutil
// refreshes the entries), and only a firmware or GRUB password keeps
// users from picking another entry.
func runBootSnapshots(*Agent) (string, string) {
	root, fstype, ro := rootMount(readFile(mountInfo))
	if fstype != "btrfs" || !exists(snapshotsDir) {
		return na, "no btrfs root with snapper snapshots"
	}
	if def := btrfsDefault(); def != "" && strings.Trim(def, "/") != strings.Trim(root, "/") {
		state := "read write"
		if ro {
			state = "read only"
		}
		return fail, "booted from " + root + " (" + state + "), not the default subvolume " + def + ": a snapshot or rollback, policies may not apply"
	}
	var missing []string
	ids := bootableSnapshots()
	for _, n := range ids {
		if !exists(filepath.Join(snapshotsDir, strconv.Itoa(n), "snapshot", agentInSnapshot)) {
			missing = append(missing, strconv.Itoa(n))
		}
	}
	if len(missing) > 0 {
		return fail, "the boot menu offers snapshots without the LiMDM agent: " + strings.Join(missing, ", ") +
			" (booted, they run unmanaged; delete them with snapper delete)"
	}
	return pass, strconv.Itoa(len(ids)) + " bootable snapshots, all with the agent"
}

// identityBackup keeps device.pem outside the root snapshot: a snapper
// rollback restores an older /etc/limdm, whose certificate the server
// revoked when the renewed one was first used.
var identityBackup = stateDir + "/device.pem.bak"

// syncIdentityBackup copies the newer of device.pem and its backup over
// the other one. A backup newer than device.pem, for the same device,
// means /etc/limdm was rolled back: it is restored (true). Nothing happens
// while device.pem is missing (not enrolled, wiped).
func syncIdentityBackup(identity, backup string) (bool, error) {
	cur, err := os.ReadFile(identity)
	if err != nil {
		return false, nil
	}
	bak, _ := os.ReadFile(backup)
	c, b := pemLeaf(cur), pemLeaf(bak)
	if c == nil {
		return false, nil
	}
	if b != nil && b.Subject.CommonName == c.Subject.CommonName && b.NotBefore.After(c.NotBefore) {
		_, err := writeIfChanged(identity, string(bak), 0o600)
		return err == nil, err
	}
	_, err = writeIfChanged(backup, string(cur), 0o600) // a new enrollment replaces another device's backup
	return false, err
}

// pemLeaf is the first certificate of a PEM file, nil without one.
func pemLeaf(b []byte) *x509.Certificate {
	for len(b) > 0 {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			return nil
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil
			}
			return c
		}
	}
	return nil
}
