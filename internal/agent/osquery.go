package agent

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// osquery is mandatory: it is the inventory source. The agent installs it from
// the official repository and trusts only the signing key embedded here
// (fingerprint 1484 120A C4E9 F8A1 A577 AEEE 97A8 0C63 C9D8 B80B, osquery@fb.com,
// same key for deb and rpm). Enforcement and remediation stay in the agent;
// osquery is only queried with osqueryi, no osqueryd daemon is enabled.

var osqueryKey = api.OsqueryKey

const (
	OsqueryKeyFingerprint = "1484120AC4E9F8A1A577AEEE97A80C63C9D8B80B"
	osqueryRepoURL        = "https://pkg.osquerypackages.com"
	osqueryi              = "/usr/bin/osqueryi"
)

func hasOsquery() bool { return exists(osqueryi) }

// noOsquery: Arch, Alpine and Void have no osquery package; the native
// inventory is used.
func (h *host) noOsquery() bool {
	return h.family == "arch" || h.family == "alpine" || h.family == "void"
}

// ensureOsquery adds the osquery repository with the pinned key and installs osquery.
func (h *host) ensureOsquery() error {
	if hasOsquery() {
		return nil
	}
	if h.noOsquery() {
		return errors.New("osquery is not packaged for " + h.family + "; the native inventory is used")
	}
	if err := h.ensureOsqueryRepo(); err != nil {
		return err
	}
	return h.install("osquery")
}

// ensureOsqueryRepo writes the osquery repository with the pinned key. It
// runs before every osquery upgrade too: a release upgrade (Ubuntu's
// do-release-upgrade) switches third party sources off, and osquery would
// stay at its old version for good.
func (h *host) ensureOsqueryRepo() error {
	if h.family == "fedora" && rpmHasOsquerySource("/etc/yum.repos.d") {
		return nil // set up already (osquery's own repository, Fleet): no duplicate
	}
	if h.family == "debian" && aptHasOsquerySource("/etc/apt") {
		// set up already (Fleet, osquery's own docs): a second entry for the
		// same URI with another Signed-By breaks every apt run
		h.aptStale.Store(true)
	} else if h.family == "debian" {
		const key = "/etc/apt/keyrings/limdm-osquery.asc"
		k, err := writeIfChanged(key, osqueryKey, 0o644)
		if err != nil {
			return err
		}
		src := managedHeader + "Types: deb\nURIs: " + osqueryRepoURL + "/deb\nSuites: deb\nComponents: main\n" +
			"Architectures: amd64 arm64\nSigned-By: " + key + "\n"
		s, err := writeIfChanged("/etc/apt/sources.list.d/limdm-osquery.sources", src, 0o644)
		if err != nil {
			return err
		}
		if k || s {
			h.aptStale.Store(true) // pick up the new repository
		}
	} else { // Fedora and SUSE family: the osquery rpm repository works with dnf and zypper
		const key = "/etc/pki/rpm-gpg/RPM-GPG-KEY-limdm-osquery"
		if _, err := writeIfChanged(key, osqueryKey, 0o644); err != nil {
			return err
		}
		if err := h.trustKeys(key); err != nil {
			return err
		}
		_, dir := h.repoDirs()
		// osquery signs its rpms but not repomd.xml: zypper needs repo_gpgcheck=0
		// or the repository fails every refresh and blocks zypper dup
		_, _, _, repo := h.repoFiles("limdm-", api.Repository{Name: "osquery", URL: osqueryRepoURL + "/rpm/$basearch/", KeyFile: key})
		changed, err := writeIfChanged(dir+"/limdm-osquery.repo", repo, 0o644)
		if err != nil {
			return err
		}
		if changed {
			h.aptStale.Store(true)
		}
	}
	return nil
}

// aptHasOsquerySource reports whether an enabled source other than LiMDM's
// own below dir (/etc/apt) already points at the osquery repository. apt
// reads only *.list and *.sources: backups (*.save, *.distUpgrade),
// commented lines and stanzas with "Enabled: no" do not count.
func aptHasOsquerySource(dir string) bool {
	files, _ := filepath.Glob(filepath.Join(dir, "sources.list.d", "*"))
	for _, f := range append(files, filepath.Join(dir, "sources.list")) {
		base := filepath.Base(f)
		if base == "limdm-osquery.sources" || !strings.HasSuffix(base, ".list") && !strings.HasSuffix(base, ".sources") {
			continue
		}
		b, err := os.ReadFile(f)
		if err == nil && aptSourceHas(string(b), strings.HasSuffix(base, ".sources"), "pkg.osquerypackages.com") {
			return true
		}
	}
	return false
}

// rpmHasOsquerySource reports whether an enabled repository other than
// LiMDM's own in dir (/etc/yum.repos.d) points at the osquery repository.
func rpmHasOsquerySource(dir string) bool {
	files, _ := filepath.Glob(filepath.Join(dir, "*.repo"))
	for _, f := range files {
		if filepath.Base(f) == "limdm-osquery.repo" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		// per section: a URL line and no enabled=0; the final "[" ends the last one
		found, enabled := false, true
		for _, l := range append(strings.Split(string(b), "\n"), "[") {
			l = strings.TrimSpace(l)
			k, v, _ := strings.Cut(l, "=")
			switch {
			case strings.HasPrefix(l, "["):
				if found && enabled {
					return true
				}
				found, enabled = false, true
			case strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";"):
			case strings.TrimSpace(k) == "enabled":
				enabled = strings.TrimSpace(v) != "0"
			default:
				found = found || strings.Contains(l, "pkg.osquerypackages.com")
			}
		}
	}
	return false
}

// aptSourceHas reports an enabled entry of a one line (.list) or deb822
// (.sources) source file whose text contains uri.
func aptSourceHas(text string, deb822 bool, uri string) bool {
	if !deb822 {
		for _, l := range strings.Split(text, "\n") {
			if l = strings.TrimSpace(l); !strings.HasPrefix(l, "#") && strings.Contains(l, uri) {
				return true
			}
		}
		return false
	}
	for _, stanza := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n\n") {
		found, enabled := false, true
		for _, l := range strings.Split(stanza, "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "#") {
				continue
			}
			if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Enabled") {
				enabled = !strings.EqualFold(strings.TrimSpace(v), "no")
			}
			found = found || strings.Contains(l, uri)
		}
		if found && enabled {
			return true
		}
	}
	return false
}

// upgradeOsqueryLocked upgrades osquery on its own. It comes from its own
// repository, which security only runs never cover (unattended-upgrades
// allows the distribution's security origins, dnf and zypper follow
// advisories the osquery repository does not publish), so the inventory
// tool running as root would stay at its install version. The caller holds
// pkgMu.
func (h *host) upgradeOsqueryLocked() (string, error) {
	if !hasOsquery() || h.noOsquery() {
		return "", nil
	}
	if err := h.ensureOsqueryRepo(); err != nil {
		return "", err
	}
	switch h.family {
	case "debian":
		if err := h.aptUpdate(); err != nil { // only when the repository came back
			return "", err
		}
		return aptGet(time.Hour, "install", "--only-upgrade", "-y", "-q", "--no-install-recommends",
			"-o", "DPkg::Lock::Timeout=900", "-o", "Dpkg::Options::=--force-confold", "osquery")
	case "suse":
		return zypper(time.Hour, "update", "osquery")
	case "arch", "alpine", "void":
		return "", nil // no osquery package
	}
	return run(time.Hour, "dnf", "upgrade", "-y", "-q", "osquery")
}

// osq runs one query; osquery returns every column as a string.
func osq(query string) ([]map[string]string, error) { return osqWithin(time.Minute, query) }

func osqWithin(timeout time.Duration, query string, flags ...string) ([]map[string]string, error) {
	// an explicit database path: osqueryi otherwise writes below $HOME, which
	// is unset or / for a service; events are not needed for single queries
	args := append([]string{"--json", "--database_path=" + stateDir + "/osqueryi.db", "--disable_events", "--disable_extensions"}, flags...)
	out, err := run(timeout, osqueryi, append(args, query)...)
	if err != nil {
		return nil, err
	}
	var rows []map[string]string
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		return nil, fmt.Errorf("osquery output: %w", err)
	}
	return rows, nil
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func atou(s string) uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return n
}

// osqueryVersion returns e.g. "5.24.1".
func osqueryVersion() string {
	rows, err := osq("SELECT version FROM osquery_info")
	if err != nil || len(rows) == 0 {
		return ""
	}
	return rows[0]["version"]
}

// enrichFromOsquery overlays the native inventory with osquery data. Each
// section falls back to the native value when its query fails.
func enrichFromOsquery(inv *api.Inventory) {
	if !hasOsquery() {
		return
	}
	v := osqueryVersion()
	if v == "" {
		return
	}
	inv.Source = "osquery " + v
	if r, err := osq("SELECT cpu_brand, cpu_physical_cores, cpu_logical_cores, physical_memory, hardware_vendor, hardware_model, hardware_serial FROM system_info"); err == nil && len(r) == 1 {
		s := r[0]
		inv.CPU = firstNonEmpty(strings.TrimSpace(s["cpu_brand"]), inv.CPU)
		inv.CPUCores, inv.CPUThreads = atoi(s["cpu_physical_cores"]), atoi(s["cpu_logical_cores"])
		if mem := atou(s["physical_memory"]); mem > 0 {
			inv.MemoryMB = mem >> 20
		}
		inv.Vendor = firstNonEmpty(cleanDMI(s["hardware_vendor"]), inv.Vendor)
		inv.Model = firstNonEmpty(cleanDMI(s["hardware_model"]), inv.Model)
		inv.Serial = firstNonEmpty(cleanDMI(s["hardware_serial"]), inv.Serial)
	}
	if r, err := osq("SELECT name, version, codename FROM os_version"); err == nil && len(r) == 1 {
		inv.OSCodename = r[0]["codename"]
	}
	if r, err := osq("SELECT vendor, version FROM platform_info"); err == nil && len(r) == 1 {
		inv.BIOSVendor, inv.BIOSVersion = cleanDMI(r[0]["vendor"]), cleanDMI(r[0]["version"])
	}
	if r, err := osq("SELECT swap_total FROM memory_info"); err == nil && len(r) == 1 {
		inv.SwapMB = atou(r[0]["swap_total"]) >> 20
	}
	// whole disks: no parent, or an NVMe namespace whose parent is the
	// controller (/dev/nvme0), not a partition of /dev/nvme0n1
	if r, err := osq("SELECT name, model, size, block_size, type FROM block_devices WHERE (parent = '' OR (parent LIKE '/dev/nvme%' AND parent NOT LIKE '/dev/nvme%n%')) AND name NOT LIKE '/dev/loop%' AND name NOT LIKE '/dev/ram%' AND name NOT LIKE '/dev/zram%' AND name NOT LIKE '/dev/sr%'" +
		" AND name NOT LIKE '/dev/dm-%' AND name NOT LIKE '/dev/nbd%' AND name NOT LIKE '/dev/zd%' AND name NOT LIKE '/dev/mtdblock%' AND name NOT LIKE '/dev/fd%'"); err == nil && len(r) > 0 {
		var disks []api.Disk
		for _, d := range r {
			size := atou(d["size"]) * max(atou(d["block_size"]), 1)
			if size == 0 {
				continue
			}
			disks = append(disks, api.Disk{Name: d["name"], Model: strings.TrimSpace(d["model"]), SizeGB: gib(size), Type: diskType(d["name"])})
		}
		inv.Disks = mergeDisks(inv.Disks, disks)
	}
}

// mergeDisks fills gaps of the native disk list (type, NVMe health and
// removable media come from there) with osquery's model and size; osquery
// replaces the list only when the native one is empty.
func mergeDisks(native, osq []api.Disk) []api.Disk {
	if len(native) == 0 {
		return osq
	}
	for i := range native {
		for _, o := range osq {
			if o.Name == native[i].Name || o.Name == "/dev/"+native[i].Name {
				native[i].Model = firstNonEmpty(native[i].Model, o.Model)
				if native[i].SizeGB == 0 {
					native[i].SizeGB = o.SizeGB
				}
			}
		}
	}
	return native
}

// dmiModel is the model name from DMI. Lenovo puts the machine type
// (21E30065GE) into product_name and the model (ThinkPad E14 Gen 4) into
// product_version, as osquery reports it.
func dmiModel(vendor, name, version string) string {
	if strings.EqualFold(strings.TrimSpace(vendor), "LENOVO") && cleanDMI(version) != "" {
		return cleanDMI(version)
	}
	return cleanDMI(name)
}

// cleanDMI drops the placeholders vendors leave in firmware fields.
func cleanDMI(v string) string {
	if api.PlaceholderDMI(v) {
		return ""
	}
	return strings.TrimSpace(v)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// sysBlock is the kernel's block device directory (a variable for tests).
var sysBlock = "/sys/block"

// diskType reads the kernel's rotational flag; virtio and xen disks report
// as virtual, disks on USB and other removable media as usb or removable
// (USB flash drives claim to be rotational).
func diskType(dev string) string {
	name := filepath.Base(dev)
	dir := filepath.Join(sysBlock, name)
	switch {
	case strings.HasPrefix(name, "nvme"):
		return "nvme"
	case strings.HasPrefix(name, "vd") || strings.HasPrefix(name, "xvd"):
		return "virtual"
	case strings.HasPrefix(name, "mmcblk"): // eMMC or SD card
		if readTrim(dir+"/device/type") == "SD" {
			return "sd"
		}
		return "emmc"
	}
	if p, err := filepath.EvalSymlinks(dir); err == nil && strings.Contains(p, "/usb") {
		return "usb"
	}
	if readTrim(dir+"/removable") == "1" {
		return "removable"
	}
	switch readTrim(dir + "/queue/rotational") {
	case "0":
		return "ssd"
	case "1":
		return "hdd"
	}
	return ""
}

// gib converts bytes to GiB, rounded; anything above zero is at least 1, so
// a 300 MiB EFI partition does not show as 0 GB.
func gib(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	return max((n+1<<29)>>30, 1)
}

// volumeGB is a volume's size and free space in GiB; free keeps the real
// share of the rounded size (a full disk does not show 1 GB free).
func volumeGB(size, avail uint64) (uint64, uint64) {
	s := gib(size)
	if size == 0 {
		return 0, 0
	}
	return s, uint64(math.Round(float64(s) * float64(min(avail, size)) / float64(size)))
}

// ---- native collectors (also the fallback when osquery is unavailable) ----

type lsblkDev struct {
	Name     string     `json:"name"`
	Path     string     `json:"path"`
	Size     uint64     `json:"size"`
	Model    string     `json:"model"`
	Type     string     `json:"type"`
	Children []lsblkDev `json:"children"`
}

func nativeDisks() []api.Disk {
	out, err := sh("lsblk", "-J", "-b", "-d", "-o", "NAME,PATH,SIZE,MODEL,TYPE")
	if err != nil {
		return nil
	}
	var res struct {
		Devices []lsblkDev `json:"blockdevices"`
	}
	if json.Unmarshal([]byte(out), &res) != nil {
		return nil
	}
	var disks []api.Disk
	for _, d := range res.Devices {
		if d.Type == "disk" && !strings.HasPrefix(d.Name, "zram") {
			disks = append(disks, api.Disk{Name: d.Path, Model: strings.TrimSpace(d.Model), SizeGB: gib(d.Size), Type: diskType(d.Path)})
		}
	}
	return disks
}

var localFS = map[string]bool{"ext4": true, "ext3": true, "ext2": true, "xfs": true, "btrfs": true, "bcachefs": true, "vfat": true,
	"exfat": true, "ecryptfs": true, "ntfs": true, "ntfs3": true, "f2fs": true, "zfs": true, "jfs": true, "nilfs2": true, "reiserfs": true}

func nativeVolumes() []api.Volume {
	out, err := sh("findmnt", "-J", "-b", "-l", "-o", "SOURCE,TARGET,FSTYPE,SIZE,AVAIL")
	if err != nil {
		return nil
	}
	var res struct {
		FS []struct {
			Source string `json:"source"`
			Target string `json:"target"`
			FSType string `json:"fstype"`
			Size   uint64 `json:"size"`
			Avail  uint64 `json:"avail"`
		} `json:"filesystems"`
	}
	if json.Unmarshal([]byte(out), &res) != nil {
		return nil
	}
	seen := map[string]bool{}
	// btrfs subvolumes (Snapper's layout mounts one file system eight times)
	// share the device: probe encryption and lsblk once per device
	methods, kinds := map[string]string{}, map[string]string{}
	var vols []api.Volume
	for _, f := range res.FS {
		dev := f.Source
		if i := strings.Index(dev, "["); i > 0 { // btrfs subvolume
			dev = dev[:i]
		}
		if !localFS[f.FSType] || seen[f.Target] || strings.HasPrefix(f.Target, "/snap/") || snapshotMount(f.Target) {
			continue
		}
		seen[f.Target] = true
		method, ok := methods[dev+" "+f.FSType]
		if !ok {
			method = volumeEncryption(dev, f.FSType, f.Target)
			methods[dev+" "+f.FSType] = method
		}
		v := api.Volume{Device: dev, Mount: f.Target, FS: f.FSType, Encrypted: method != "", Encryption: method}
		v.SizeGB, v.FreeGB = volumeGB(f.Size, f.Avail)
		if strings.HasPrefix(dev, "/dev/") {
			out, ok := kinds[dev]
			if !ok {
				out, _ = sh("lsblk", "-nsPo", "RM,TRAN,PARTTYPE", dev)
				kinds[dev] = out
			}
			v.Role, v.Removable = volumeKind(f.Target, f.FSType, out)
		}
		vols = append(vols, v)
	}
	sort.Slice(vols, func(i, j int) bool { return vols[i].Mount < vols[j].Mount })
	return vols
}

// snapshotMount: Snapper's .snapshots subvolume (openSUSE, also below a
// separate /home), a read only view of the file system above it.
func snapshotMount(target string) bool {
	return strings.HasSuffix(target, "/.snapshots") || strings.Contains(target, "/.snapshots/")
}

// espType is the GPT partition type of the EFI system partition.
const espType = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"

var (
	lsblkPair = regexp.MustCompile(`(\w+)="([^"]*)"`)
	// systemMounts are never removable media, whatever lsblk reports
	systemMounts = []string{"/", "/boot", "/boot/efi", "/efi", "/usr", "/var", "/home", "/sysroot"}
)

// volumeKind reads lsblk -nsPo RM,TRAN,PARTTYPE of a volume's device (the
// device first, then every device it is built on): the role "esp" for the
// EFI system partition (by type, or vfat at a boot mount point) and whether
// the medium is removable: RM set or USB transport anywhere below it.
// HOTPLUG does not count: eMMC and SD controllers report it for built in
// storage, which would exempt an unencrypted root.
func volumeKind(mount, fstype, lsblk string) (role string, removable bool) {
	for i, l := range strings.Split(strings.TrimSpace(lsblk), "\n") {
		kv := map[string]string{}
		for _, m := range lsblkPair.FindAllStringSubmatch(l, -1) {
			kv[m[1]] = m[2]
		}
		if i == 0 && strings.EqualFold(kv["PARTTYPE"], espType) {
			role = "esp"
		}
		removable = removable || kv["RM"] == "1" || kv["TRAN"] == "usb"
	}
	if fstype == "vfat" && slices.Contains([]string{"/boot", "/boot/efi", "/efi"}, mount) {
		role = "esp"
	}
	return role, removable && !slices.Contains(systemMounts, mount)
}

// volumeEncryption names how a mounted file system is encrypted, "" when it
// is not: dm-crypt below it (any layering: LVM on LUKS, LUKS on LVM, RAID),
// native ZFS encryption, eCryptfs. A Btrfs file system spanning several
// devices counts only when every device is encrypted.
func volumeEncryption(src, fstype, target string) string {
	switch fstype {
	case "zfs":
		out, err := sh("zfs", "get", "-H", "-o", "value", "encryption", src)
		if v := strings.TrimSpace(out); err == nil && v != "off" && v != "-" && v != "" {
			return "ZFS native (" + v + ")"
		}
		return ""
	case "ecryptfs":
		return "eCryptfs"
	}
	if !strings.HasPrefix(src, "/dev/") {
		return ""
	}
	devs := []string{src}
	if fstype == "btrfs" && target != "" {
		if out, err := sh("btrfs", "filesystem", "show", target); err == nil {
			if d := btrfsDevices(out); len(d) > 0 {
				devs = d
			}
		}
	}
	method := ""
	for _, d := range devs {
		m := dmCryptType(d)
		if m == "" {
			return "" // one plain device leaves data unencrypted
		}
		method = m
	}
	return method
}

// btrfsDevices reads the "devid … path /dev/x" lines of btrfs filesystem show.
func btrfsDevices(out string) []string {
	var devs []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "devid" && strings.HasPrefix(f[len(f)-1], "/dev/") {
			devs = append(devs, f[len(f)-1])
		}
	}
	return devs
}

// dmCryptType finds the dm-crypt mapping below a device and its type from
// cryptsetup (LUKS1, LUKS2, PLAIN, TCRYPT, BITLK; hw-opal for self
// encrypting drives); "" when the device is not encrypted.
func dmCryptType(dev string) string {
	if !strings.HasPrefix(dev, "/dev/") {
		return ""
	}
	out, err := sh("lsblk", "-s", "-n", "-r", "-o", "NAME,TYPE", dev)
	if err != nil {
		return ""
	}
	name := ""
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == "crypt" {
			name = f[0]
			break
		}
	}
	if name == "" {
		return ""
	}
	st, err := sh("cryptsetup", "status", name)
	if err != nil {
		return "dm-crypt"
	}
	return cryptTypeOf(st)
}

func cryptTypeOf(status string) string {
	typ, opal := "dm-crypt", false
	for _, l := range strings.Split(status, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		switch {
		case ok && k == "type":
			typ = strings.TrimSpace(v)
			if typ == "PLAIN" {
				typ = "plain dm-crypt"
			}
		case strings.Contains(l, "hw-opal"):
			opal = true
		}
	}
	if opal {
		typ += " hw-opal"
	}
	return typ
}

// desktop reports the desktop in use (the running sessions' XDG_CURRENT_DESKTOP)
// or, without a session, the installed one, and the display manager.
func desktop() (env, dm string) {
	for _, gs := range graphicalSessions() {
		for _, kv := range gs.env {
			if v, ok := strings.CutPrefix(kv, "XDG_CURRENT_DESKTOP="); ok && v != "" {
				env = desktopName(v)
			}
		}
		if env != "" {
			break
		}
	}
	if env == "" {
		env = installedDesktop()
	}
	return strings.TrimSpace(env), displayManager()
}

// desktopName turns XDG_CURRENT_DESKTOP ("ubuntu:GNOME", "labwc:wlroots",
// "X-Cinnamon") into a name, with the version where the desktop reports one.
func desktopName(xdg string) string {
	parts := strings.Split(xdg, ":")
	name := parts[0]
	for _, p := range parts { // "ubuntu:GNOME", "Budgie:GNOME": the first known name wins
		if desktopVersion(p) != "" || knownDesktops[strings.ToLower(p)] != "" {
			name = p
			break
		}
	}
	if v := desktopVersion(name); v != "" {
		return v
	}
	if n := knownDesktops[strings.ToLower(name)]; n != "" {
		return n
	}
	return strings.TrimPrefix(name, "X-")
}

var knownDesktops = map[string]string{
	"x-cinnamon": "Cinnamon", "cinnamon": "Cinnamon", "xfce": "Xfce", "mate": "MATE", "cosmic": "COSMIC", "budgie": "Budgie",
	"lxqt": "LXQt", "lxde": "LXDE", "pantheon": "Pantheon", "deepin": "Deepin", "enlightenment": "Enlightenment",
	"hyprland": "Hyprland", "niri": "niri", "river": "river", "labwc": "labwc", "wayfire": "Wayfire", "i3": "i3",
	"openbox": "Openbox", "awesome": "awesome", "bspwm": "bspwm", "qtile": "Qtile", "dwm": "dwm", "unity": "Unity",
}

// desktopVersion asks the desktops that report a version.
func desktopVersion(name string) string {
	switch strings.ToLower(name) {
	case "gnome":
		if out, err := binVersion("gnome-shell"); err == nil {
			return "GNOME " + strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "GNOME Shell"))
		}
		return "GNOME"
	case "kde":
		if out, err := binVersion("plasmashell"); err == nil {
			return "KDE Plasma " + strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "plasmashell"))
		}
		return "KDE Plasma"
	case "sway":
		if out, err := binVersion("sway"); err == nil {
			return "Sway " + strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "sway version"))
		}
		return "Sway"
	}
	return ""
}

// installedDesktop is the first desktop found installed (servers, no session).
func installedDesktop() string {
	for _, c := range []struct{ cmd, name string }{
		{"gnome-shell", "GNOME"}, {"plasmashell", "KDE"}, {"cinnamon-session", "Cinnamon"}, {"xfce4-session", "Xfce"},
		{"mate-session", "MATE"}, {"cosmic-session", "COSMIC"}, {"budgie-desktop", "Budgie"}, {"lxqt-session", "LXQt"},
		{"gala", "Pantheon"}, {"startdde", "Deepin"}, {"lxsession", "LXDE"}, {"enlightenment", "Enlightenment"},
		{"sway", "sway"}, {"Hyprland", "Hyprland"}, {"niri", "niri"}, {"river", "river"}, {"labwc", "labwc"},
		{"wayfire", "Wayfire"}, {"i3", "i3"}, {"openbox", "Openbox"}, {"awesome", "awesome"}, {"bspwm", "bspwm"}, {"qtile", "Qtile"},
	} {
		if hasCmd(c.cmd) {
			return desktopName(c.name)
		}
	}
	return ""
}

// displayManager reads systemd's display-manager alias, or finds a running one.
func displayManager() string {
	if target, err := os.Readlink("/etc/systemd/system/display-manager.service"); err == nil {
		return strings.TrimSuffix(filepath.Base(target), ".service")
	}
	running := userProcs()["0"]
	for _, dm := range []string{"gdm", "gdm3", "sddm", "lightdm", "greetd", "lxdm", "ly", "slim", "xdm", "cosmic-greeter"} {
		if running[dm] {
			return dm
		}
	}
	return ""
}

// osqueryPackages returns installed packages from osquery.
func (h *host) osqueryPackages() ([]api.Package, error) {
	if !hasOsquery() || (h.family != "debian" && h.family != "fedora" && h.family != "suse") {
		return nil, errors.New("osquery packages unavailable") // pacman and apk lists come from the native collector
	}
	q := "SELECT name, version, arch, source FROM deb_packages WHERE status NOT LIKE '%not-installed' AND status NOT LIKE '%config-files'" // unpacked and half configured packages have files on disk too
	if h.family != "debian" {
		// with the epoch as rpm compares versions; gpg-pubkey entries are keys, not packages
		q = "SELECT name, CASE WHEN epoch NOT IN ('', '0') THEN epoch || ':' ELSE '' END || version || '-' || release AS version," +
			" CASE WHEN arch = '(none)' THEN '' ELSE arch END AS arch, source FROM rpm_packages WHERE name != 'gpg-pubkey'"
	}
	rows, err := osq(q)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("osquery returned no packages") // the native list is used instead
	}
	pkgs := make([]api.Package, 0, len(rows))
	for _, r := range rows {
		if h.family != "debian" { // the source rpm file name, as the native collector reads it
			pkgs = append(pkgs, api.Package{Name: r["name"], Version: r["version"], Arch: r["arch"], Source: sourceName(r["name"], srpmName(r["source"]))})
			continue
		}
		pkgs = append(pkgs, api.Package{Name: r["name"], Version: r["version"], Arch: r["arch"], Source: sourceName(r["name"], r["source"]),
			SourceVersion: sourceVersion(r["version"], r["source"], "")})
	}
	return pkgs, nil
}
