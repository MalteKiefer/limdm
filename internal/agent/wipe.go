package agent

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Wipe tiers (https://docs.limdm.com/security/wipe/). A device whose data file systems are all on
// LUKS is wiped by erasing the LUKS headers (protect.go). Any other device
// gets the best erase the disks behind its data support, read only probes
// decide:
//
//  1. NVMe: nvme sanitize (crypto erase, else block erase), else nvme format
//     (crypto erase, else user data erase). Forensic.
//  2. SATA with ATA security, not frozen, not enabled: ATA secure erase
//     (enhanced if supported) with a random temporary password. Forensic.
//  3. Best effort: erases every LUKS header, deletes btrfs snapshots, the
//     homes, network and VPN secrets, SSH keys and the LiMDM device key,
//     trims and powers off. Not forensic.
//
// Several disks (md RAID, LVM or btrfs over several disks) get a firmware
// erase only when every one of them supports one. The running system loses
// its own disk: the agent reports the method first, waits until the server
// has it (capped), erases, reports the end if it still can and powers off.

const (
	wipeLUKS          = "luks"
	wipeNVMeSanCrypto = "nvme-sanitize-crypto"
	wipeNVMeSanBlock  = "nvme-sanitize-block"
	wipeNVMeFmtCrypto = "nvme-format-crypto"
	wipeNVMeFmt       = "nvme-format"
	wipeATAEnhanced   = "ata-erase-enhanced"
	wipeATA           = "ata-erase"
	wipeBestEffort    = "best-effort"
)

// wipeRank orders the methods, best first.
var wipeRank = []string{wipeLUKS, wipeNVMeSanCrypto, wipeNVMeSanBlock, wipeNVMeFmtCrypto, wipeNVMeFmt, wipeATAEnhanced, wipeATA, wipeBestEffort}

// diskErase is the firmware erase of one disk.
type diskErase struct {
	Disk    string
	Method  string
	Minutes int    // ATA: the erase time the drive states, 0 unknown
	Pass    string // ATA: the temporary user password, set at wipe time
}

// What the wipe uses; tests replace them. wipeProbe runs the read only
// probes (findmnt, lsblk, nvme id-ctrl, hdparm -I).
var (
	wipeProbe   = func(name string, args ...string) (string, error) { return run(30*time.Second, name, args...) }
	wipeReadDir = os.ReadDir
	wipeGlob    = filepath.Glob
	wipeLock    = func() error { return syscall.Mlockall(syscall.MCL_CURRENT | syscall.MCL_FUTURE) }
	wipeVolumes = stackLUKS
)

// wipeReportWait caps how long the erase waits for the server to have the
// "wipe started" result; wipeEndWait how long it waits for "wipe finished".
const (
	wipeReportWait = 3 * time.Minute
	wipeEndWait    = time.Minute
)

// pairs parses one line of findmnt -P or lsblk -P output.
func pairs(line string) map[string]string {
	m := map[string]string{}
	for _, p := range lsblkPair.FindAllStringSubmatch(line, -1) {
		m[p[1]] = p[2]
	}
	return m
}

type blockDev struct {
	Path, FSType, Type, Rota, Tran string
	RM                             bool
}

// wipeStack is one file system (or swap) with the block devices it is
// built on.
type wipeStack struct {
	devs []blockDev
	luks []string // the LUKS devices, outermost first
	enc  bool     // every way down to a disk passes a LUKS device
	root bool     // behind /: its disks are erased last
}

// lsblkNode is a node of lsblk -sJ: children are the devices it is built on.
// Booleans are true/false, "1"/"0" in older util-linux.
type lsblkNode struct {
	Path     string          `json:"path"`
	FSType   string          `json:"fstype"`
	Type     string          `json:"type"`
	Rota     json.RawMessage `json:"rota"`
	RM       json.RawMessage `json:"rm"`
	Tran     string          `json:"tran"`
	Children []lsblkNode     `json:"children"`
}

func lsblkTrue(r json.RawMessage) bool {
	v := strings.Trim(string(r), `"`)
	return v == "true" || v == "1"
}

// parseStack reads lsblk -snJpo PATH,FSTYPE,TYPE,ROTA,RM,TRAN output.
func parseStack(out string) (wipeStack, error) {
	var tree struct {
		Devs []lsblkNode `json:"blockdevices"`
	}
	if err := json.Unmarshal([]byte(out), &tree); err != nil {
		return wipeStack{}, err
	}
	st := wipeStack{enc: len(tree.Devs) > 0}
	var walk func(n lsblkNode, enc bool)
	walk = func(n lsblkNode, enc bool) {
		rota := "0"
		if lsblkTrue(n.Rota) {
			rota = "1"
		}
		st.devs = append(st.devs, blockDev{n.Path, n.FSType, n.Type, rota, n.Tran, lsblkTrue(n.RM)})
		if n.FSType == "crypto_LUKS" {
			enc = true
			if !slices.Contains(st.luks, n.Path) {
				st.luks = append(st.luks, n.Path)
			}
		}
		if len(n.Children) == 0 {
			st.enc = st.enc && enc
		}
		for _, c := range n.Children {
			walk(c, enc)
		}
	}
	for _, n := range tree.Devs {
		walk(n, false)
	}
	return st, nil
}

// removable: the stack sits on a USB or removable disk, not on the device.
func (st wipeStack) removable() bool {
	return slices.ContainsFunc(st.devs, func(d blockDev) bool { return d.Type == "disk" && (d.RM || d.Tran == "usb") })
}

// wipeLocalFS are file systems that keep data on a local disk; any other
// type (network, FUSE, memory, pseudo, autofs) holds nothing to erase.
var wipeLocalFS = []string{"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "exfat", "ntfs", "ntfs3", "jfs", "reiserfs", "nilfs2", "zfs", "bcachefs", "hfsplus", "udf"}

// wipeFixed are the mounts every wipe must reach: the system and the usual
// places of user and service data. A path that is no mount of its own
// resolves to the file system that holds it (findmnt -T).
var wipeFixed = []string{"/", "/home", "/var", "/srv", "/opt"}

// fstabEntry is a data mount of /etc/fstab.
type fstabEntry struct{ Spec, Mount, Type string }

// unoctal decodes the \ooo escapes of fstab fields (\040 is a space).
func unoctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// fstabData lists the data mounts of an fstab (configured data disks, also
// when not mounted right now). The boot and recovery partitions hold no
// data and are never encrypted; swap (see /proc/swaps), bind mounts and
// file systems without local data are left out.
func fstabData(tab string) []fstabEntry {
	var es []fstabEntry
	for _, l := range strings.Split(tab, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		e := fstabEntry{unoctal(f[0]), filepath.Clean(unoctal(f[1])), f[2]}
		if !strings.HasPrefix(e.Mount, "/") || slices.Contains(wipeFixed, e.Mount) || e.Mount == "/boot" || e.Mount == "/efi" ||
			e.Mount == "/recovery" || strings.HasPrefix(e.Mount, "/boot/") || (e.Type != "auto" && !slices.Contains(wipeLocalFS, e.Type)) ||
			(len(f) > 3 && slices.Contains(strings.Split(f[3], ","), "bind")) {
			continue
		}
		es = append(es, e)
	}
	return es
}

// wipeFstab and wipeSwaps read the configured data mounts and the active
// swap; variables for tests.
var (
	wipeFstab = func() string { return readFile("/etc/fstab") }
	wipeSwaps = func() string { return readFile("/proc/swaps") }
)

// wipeTarget is one source to resolve: a mount, a configured data disk or a
// swap partition.
type wipeTarget struct {
	name string
	srcs []string // block devices, empty when unresolved
	fs   string
	root bool
}

// mounted resolves a mount point with findmnt: every device of a multi
// device btrfs on its own. ok is false when the path holds no local data.
func mounted(args ...string) (t wipeTarget, ok bool, err error) {
	out, err := wipeProbe("findmnt", append([]string{"-nvPo", "SOURCE,FSTYPE,UUID"}, args...)...)
	if err != nil {
		return t, false, err
	}
	m := pairs(out)
	t.fs = m["FSTYPE"]
	if !slices.Contains(wipeLocalFS, t.fs) {
		return t, false, nil
	}
	t.srcs = []string{m["SOURCE"]}
	if t.fs == "btrfs" && m["UUID"] != "" {
		if es, err := wipeReadDir("/sys/fs/btrfs/" + m["UUID"] + "/devices"); err == nil && len(es) > 0 {
			t.srcs = t.srcs[:0]
			for _, e := range es {
				t.srcs = append(t.srcs, "/dev/"+e.Name())
			}
		}
	}
	return t, true, nil
}

// wipeTargets lists what a wipe must reach: the fixed mounts, every data
// mount of /etc/fstab (mounted or not: an unmounted entry resolves through
// its source) and the active swap partitions (a hibernation image holds
// the volume keys). The root file system comes first.
func wipeTargets() ([]wipeTarget, error) {
	var ts []wipeTarget
	for _, mnt := range wipeFixed {
		t, ok, err := mounted("-T", mnt)
		if err != nil || !ok {
			if mnt == "/" {
				return nil, errors.Join(err, fmt.Errorf("/ is on %q, no local disk", t.fs))
			}
			continue // no such path, or network data (NFS homes)
		}
		t.name, t.root = mnt, mnt == "/"
		ts = append(ts, t)
	}
	for _, e := range fstabData(wipeFstab()) {
		t, ok, err := mounted("--mountpoint", e.Mount)
		if err != nil || !ok { // not mounted (noauto, nofail, automount): its configured source
			dev := specDevice(e.Spec)
			if dev == "" {
				continue // not attached (a docked backup disk): nothing of it is on the device
			}
			t = wipeTarget{srcs: []string{dev}, fs: e.Type}
		}
		t.name = e.Mount
		ts = append(ts, t)
	}
	for _, l := range strings.Split(wipeSwaps(), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[1] == "partition" && !strings.HasPrefix(f[0], "/dev/zram") {
			ts = append(ts, wipeTarget{name: "swap", srcs: []string{unoctal(f[0])}, fs: "swap"})
		}
	}
	return ts, nil
}

// wipeStacks lists, for every target, the block devices it is built on: the
// device itself, LVM, crypt, md, partition and disk. Stacks on USB or
// removable disks (not the device's own data) are left out, except the
// root's. A target the agent cannot map to disks (ZFS, a configured disk
// that is not there) is returned in unresolved, so the wipe cannot claim to
// have reached it.
func wipeStacks() (stacks []wipeStack, unresolved []string, err error) {
	ts, err := wipeTargets()
	if err != nil {
		return nil, nil, err
	}
	seen := map[string]bool{}
	for _, t := range ts {
		if len(t.srcs) == 0 {
			unresolved = append(unresolved, t.name+" ("+t.fs+")")
			continue
		}
		for _, src := range t.srcs {
			if seen[src] {
				continue
			}
			seen[src] = true
			out, err := wipeProbe("lsblk", "-snJpo", "PATH,FSTYPE,TYPE,ROTA,RM,TRAN", src)
			var st wipeStack
			if err == nil {
				st, err = parseStack(out)
			}
			if err != nil || len(st.devs) == 0 {
				if t.root {
					return nil, nil, errors.Join(err, errors.New(src+": no block device"))
				}
				unresolved = append(unresolved, t.name+" ("+t.fs+" on "+src+")")
				continue
			}
			st.root = t.root
			if !st.root && st.removable() {
				continue
			}
			stacks = append(stacks, st)
		}
	}
	return stacks, unresolved, nil
}

// wipeRemote are disk transports of storage elsewhere: no firmware erase is
// sent over the network.
var wipeRemote = []string{"iscsi", "fc", "tcp", "rdma", "nbd"}

var nvmeNS = regexp.MustCompile(`^(/dev/nvme\d+)n\d+$`)

// nvmeErase picks the NVMe erase from nvme id-ctrl -o json. nvme-cli 3
// prints a deprecation warning before the JSON and names the command
// "id ctrl"; the JSON is read from its first brace.
func nvmeErase(disk string) (diskErase, string) {
	out, err := wipeProbe("nvme", "id-ctrl", "-o", "json", disk)
	if err != nil {
		if out, err = wipeProbe("nvme", "id", "ctrl", "-o", "json", disk); err != nil {
			return diskErase{}, disk + ": nvme id-ctrl failed (nvme-cli installed?)"
		}
	}
	var c struct{ OACS, FNA, SANICAP int }
	i := strings.IndexByte(out, '{')
	if i < 0 || json.NewDecoder(strings.NewReader(out[i:])).Decode(&c) != nil {
		return diskErase{}, disk + ": nvme id-ctrl output unreadable"
	}
	d := diskErase{Disk: disk}
	switch {
	case c.SANICAP&1 != 0:
		d.Method = wipeNVMeSanCrypto
	case c.SANICAP&2 != 0:
		d.Method = wipeNVMeSanBlock
	case c.OACS&2 != 0 && c.FNA&4 != 0:
		d.Method = wipeNVMeFmtCrypto
	case c.OACS&2 != 0:
		d.Method = wipeNVMeFmt
	default:
		return diskErase{}, disk + ": the NVMe controller supports neither sanitize nor format"
	}
	return d, ""
}

var ataMinutes = regexp.MustCompile(`(\d+)min for (ENHANCED )?SECURITY ERASE UNIT`)

// ataErase picks the ATA secure erase from hdparm -I.
func ataErase(disk string) (diskErase, string) {
	out, err := wipeProbe("hdparm", "-I", disk)
	if err != nil {
		return diskErase{}, disk + ": hdparm -I failed (hdparm installed, SATA disk?)"
	}
	_, sec, ok := strings.Cut(out, "\nSecurity:")
	if !ok {
		return diskErase{}, disk + ": no ATA security"
	}
	var supported, enabled, locked, frozen, enhanced bool
	for _, l := range strings.Split(sec, "\n")[1:] {
		if l != "" && l[0] != ' ' && l[0] != '\t' {
			break // the next section
		}
		switch f := strings.Join(strings.Fields(l), " "); f {
		case "supported":
			supported = true
		case "enabled":
			enabled = true
		case "locked":
			locked = true
		case "frozen":
			frozen = true
		case "supported: enhanced erase":
			enhanced = true
		}
	}
	switch {
	case !supported:
		return diskErase{}, disk + ": ATA security erase not supported"
	case frozen:
		return diskErase{}, disk + ": ATA security frozen"
	case enabled || locked:
		return diskErase{}, disk + ": ATA security already enabled"
	}
	d := diskErase{Disk: disk, Method: wipeATA}
	if enhanced {
		d.Method = wipeATAEnhanced
	}
	for _, m := range ataMinutes.FindAllStringSubmatch(sec, -1) {
		if (m[2] != "") == enhanced {
			d.Minutes, _ = strconv.Atoi(m[1])
		}
	}
	return d, ""
}

// planWipe decides how a wipe erases the device, from read only probes.
func planWipe() (api.WipeInfo, []diskErase) {
	best := func(detail string) (api.WipeInfo, []diskErase) {
		return api.WipeInfo{Method: wipeBestEffort, Detail: detail}, nil
	}
	stacks, unresolved, err := wipeStacks()
	if err != nil {
		return best("the disk of the root file system was not found: " + lastLines(err.Error(), 1))
	}
	if len(stacks) == 0 {
		return best("the disk of the root file system was not found")
	}
	if len(unresolved) > 0 { // best effort, which also erases every LUKS header
		return best("not on a disk the agent can erase: " + strings.Join(unresolved, ", "))
	}
	// LUKS only when every file system with data is on it: erasing the root
	// headers leaves a plain /home or a plain btrfs mirror readable
	if !slices.ContainsFunc(stacks, func(st wipeStack) bool { return !st.enc }) {
		return api.WipeInfo{Method: wipeLUKS, Forensic: true, Disk: stacks[0].luks[0]}, nil
	}
	var disks, rootDisks []string
	tran := map[string]string{}
	hdd := false
	for _, st := range stacks {
		for _, d := range st.devs {
			if d.Type != "disk" {
				continue
			}
			if !slices.Contains(disks, d.Path) {
				disks = append(disks, d.Path)
				tran[d.Path] = d.Tran
				hdd = hdd || d.Rota == "1"
			}
			if st.root && !slices.Contains(rootDisks, d.Path) {
				rootDisks = append(rootDisks, d.Path)
			}
		}
	}
	if len(disks) == 0 {
		return best("the disk of the root file system was not found")
	}
	// the disks behind / last: later steps still load binaries from them
	disks = append(slices.DeleteFunc(disks, func(d string) bool { return slices.Contains(rootDisks, d) }), rootDisks...)
	var plan []diskErase
	var why []string
	for _, disk := range disks {
		var d diskErase
		var reason string
		switch {
		case slices.Contains(wipeRemote, tran[disk]):
			reason = disk + ": remote storage (" + tran[disk] + "), no firmware erase over the network"
		case nvmeNS.MatchString(disk):
			d, reason = nvmeErase(disk)
		default:
			d, reason = ataErase(disk)
		}
		if reason != "" {
			why = append(why, reason)
			continue
		}
		plan = append(plan, d)
	}
	info := api.WipeInfo{Disk: strings.Join(disks, ", ")}
	if len(why) > 0 { // best effort; the disks that can are still erased by firmware
		info.Method, info.Detail = wipeBestEffort, strings.Join(why, "; ")
		return info, plan
	}
	info.Forensic = true
	for _, d := range plan { // the weakest method of all disks names the wipe
		if slices.Index(wipeRank, d.Method) > slices.Index(wipeRank, info.Method) {
			info.Method = d.Method
		}
	}
	info.HDD = hdd && strings.HasPrefix(info.Method, "ata-")
	return info, plan
}

var wipeCache struct {
	sync.Mutex
	info api.WipeInfo
	at   time.Time
}

// wipeInventory is the wipe method for the inventory, probed at most every
// six hours (hdparm -I may wake a disk from standby), best effort every 15
// minutes (nvme-cli or hdparm installed meanwhile). A wipe probes again.
func wipeInventory() *api.WipeInfo {
	wipeCache.Lock()
	defer wipeCache.Unlock()
	maxAge := 6 * time.Hour
	if wipeCache.info.Method == wipeBestEffort {
		maxAge = 15 * time.Minute
	}
	if age := time.Since(wipeCache.at); wipeCache.at.IsZero() || age > maxAge || age < 0 { // < 0: the clock was set back
		wipeCache.info, _ = planWipe()
		wipeCache.at = time.Now().Round(0) // wall clock: suspend counts
	}
	info := wipeCache.info
	return &info
}

// forgetWipePlan makes the next inventory probe the wipe method again.
func forgetWipePlan() {
	wipeCache.Lock()
	wipeCache.at = time.Time{}
	wipeCache.Unlock()
}

// wipeTools installs nvme-cli and hdparm when missing: without them a disk
// that supports a firmware erase only gets best effort.
func (a *Agent) wipeTools() {
	for _, c := range []string{"nvme", "hdparm"} {
		if err := a.installFor(c); err != nil {
			a.event("installing missing tools %v failed: %v", []string{c}, err)
		}
	}
}

// eraseArgs are the commands of one firmware erase and how long each may take.
func eraseArgs(d diskErase) [][]string {
	ctrl := d.Disk
	if m := nvmeNS.FindStringSubmatch(d.Disk); m != nil {
		ctrl = m[1]
	}
	switch d.Method {
	case wipeNVMeSanCrypto:
		return [][]string{{"nvme", "sanitize", ctrl, "--sanact=4"}}
	case wipeNVMeSanBlock:
		return [][]string{{"nvme", "sanitize", ctrl, "--sanact=2"}}
	case wipeNVMeFmtCrypto:
		return [][]string{{"nvme", "format", d.Disk, "--ses=2", "--force"}}
	case wipeNVMeFmt:
		return [][]string{{"nvme", "format", d.Disk, "--ses=1", "--force"}}
	case wipeATAEnhanced, wipeATA:
		erase := "--security-erase"
		if d.Method == wipeATAEnhanced {
			erase = "--security-erase-enhanced"
		}
		return [][]string{
			{"hdparm", "--user-master", "u", "--security-set-pass", d.Pass, d.Disk},
			{"hdparm", "--user-master", "u", erase, d.Pass, d.Disk},
		}
	}
	return nil
}

// eraseTimeout: the ATA erase blocks until the drive is done, which takes
// hours on a large HDD.
func eraseTimeout(d diskErase, step int) time.Duration {
	switch {
	case strings.HasPrefix(d.Method, "nvme-format"):
		return time.Hour
	case !strings.HasPrefix(d.Method, "ata-") || step == 0:
		return 2 * time.Minute
	case d.Minutes > 0:
		return time.Duration(d.Minutes)*2*time.Minute + 10*time.Minute
	}
	return 24 * time.Hour
}

func eraseDisk(d diskErase) error {
	for i, args := range eraseArgs(d) {
		if _, err := wipeRun(eraseTimeout(d, i), args[0], args[1:]...); err != nil {
			if alt := nvmeAlt(args); alt != nil {
				if _, aerr := wipeRun(eraseTimeout(d, i), alt[0], alt[1:]...); aerr == nil {
					continue
				}
			}
			if i > 0 { // the password is set: take it off again, or the drive stays locked
				_, _ = wipeRun(2*time.Minute, "hdparm", "--user-master", "u", "--security-disable", d.Pass, d.Disk)
			}
			return err
		}
	}
	return nil
}

// nvmeAlt is an nvme-cli step with --force toggled: nvme-cli 1.x does not
// know it for format, newer versions may want it to skip a confirmation.
func nvmeAlt(args []string) []string {
	if len(args) == 0 || args[0] != "nvme" {
		return nil
	}
	if i := slices.Index(args, "--force"); i >= 0 {
		return slices.Delete(slices.Clone(args), i, i+1)
	}
	return append(slices.Clone(args), "--force")
}

// wipeSnapshotGlobs find btrfs snapshots: snapper below the mounts, timeshift
// in the top level subvolume (mounted at a temporary dir, see btrfsTop).
// They keep full copies of what best effort deletes.
var wipeSnapshotGlobs = []string{"/.snapshots/*/snapshot", "/home/.snapshots/*/snapshot", "%top%/timeshift-btrfs/snapshots/*/@*"}

// btrfsTop mounts the top level subvolume of a btrfs root, where timeshift
// keeps its snapshots, and returns the mount dir ("" when / is no btrfs or
// the mount failed, then with the error) and how to unmount it.
func btrfsTop() (string, func(), error) {
	none := func() {}
	out, err := wipeProbe("findmnt", "-nvPo", "SOURCE,FSTYPE,UUID", "-T", "/")
	m := pairs(out)
	if err != nil || m["FSTYPE"] != "btrfs" {
		return "", none, nil
	}
	dir := filepath.Join(filepath.Dir(wipedFile), "btrfs-top")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", none, err
	}
	if _, err := wipeRun(time.Minute, "mount", "-o", "subvolid=5", m["SOURCE"], dir); err != nil {
		return "", none, err
	}
	return dir, func() { _, _ = wipeRun(time.Minute, "umount", dir) }, nil
}

// ownFS drops paths that are mount points of another file system (an
// automounted NFS home): rm would delete them on the server.
func ownFS(paths []string) []string {
	return slices.DeleteFunc(paths, func(p string) bool {
		var a, b syscall.Stat_t
		return syscall.Lstat(p, &a) == nil && syscall.Stat(filepath.Dir(p), &b) == nil && a.Dev != b.Dev
	})
}

// stackLUKS are the LUKS devices of the device's own data and swap.
func stackLUKS() []string {
	stacks, _, _ := wipeStacks()
	var vols []string
	for _, st := range stacks {
		for _, l := range st.luks {
			if !slices.Contains(vols, l) {
				vols = append(vols, l)
			}
		}
	}
	return vols
}

// bestEffortPaths are what the best effort wipe deletes, without the device
// key, which goes last.
func bestEffortPaths() []string {
	var paths []string
	for _, g := range []string{"/home/*", "/home/.[^.]*", "/root/*", "/root/.[^.]*", "/etc/ssh/ssh_host_*"} {
		m, _ := wipeGlob(g)
		paths = append(paths, m...)
	}
	return append(paths,
		"/etc/NetworkManager/system-connections", "/etc/wireguard", "/etc/openvpn", "/etc/ipsec.secrets", "/etc/ipsec.d/private",
		"/etc/swanctl/private", "/etc/wpa_supplicant", "/var/lib/iwd", "/etc/krb5.keytab", "/timeshift/snapshots", loginFile, netDir)
}

// startWipe records the wipe and starts the erase in the background; the
// returned text is the command result the server gets before the erase.
func (a *Agent) startWipe(info api.WipeInfo, plan []diskErase) string {
	if info.Forensic && len(plan) == 0 { // nothing to erase by firmware (a resumed plan that found LUKS): best effort, which erases the LUKS headers
		info.Method, info.Forensic, info.Detail = wipeBestEffort, false, "resumed after an agent restart"
	}
	prev := readWipePasses() // a resumed wipe keeps the passwords the server already has
	now := wipeNow().UTC()
	lines := []string{fmt.Sprintf("wipe started: %s, forensic %s, at %s", info.Method, map[bool]string{true: "yes", false: "no"}[info.Forensic], now.Format(time.RFC3339))}
	if info.Disk != "" {
		lines = append(lines, "disks: "+info.Disk)
	}
	if info.Detail != "" {
		lines = append(lines, info.Detail)
	}
	for i := range plan {
		if strings.HasPrefix(plan[i].Method, "ata-") {
			if plan[i].Pass = prev[plan[i].Disk]; plan[i].Pass == "" {
				plan[i].Pass = strings.ToLower(rand.Text()[:20])
			}
			lines = append(lines, fmt.Sprintf("temporary ATA password of %s, needed only when the erase is interrupted: %s", plan[i].Disk, plan[i].Pass))
		}
	}
	if !info.Forensic {
		lines = append(lines, "best effort: homes, network secrets and keys are deleted, the rest of the disk stays readable with forensic tools")
	}
	marker := now.Format(time.RFC3339) + "\n" + info.Method
	for _, d := range plan {
		if d.Pass != "" {
			marker += "\npass " + d.Disk + " " + d.Pass
		}
	}
	if err := errors.Join(os.MkdirAll(filepath.Dir(wipedFile), 0o700), os.WriteFile(wipedFile, []byte(marker), 0o600)); err != nil {
		a.event("wipe restart failed: %s: %v", "recording the wipe time", err)
	}
	go a.wipeErase(info, plan)
	return strings.Join(lines, "\n")
}

// wipeErase runs the erase once the server has the result (capped), then
// powers off. Every step goes to the journal and, as an event, to the console.
func (a *Agent) wipeErase(info api.WipeInfo, plan []diskErase) {
	if _, err := wipeRun(20*time.Second, "systemctl", "mask", "--runtime", "sleep.target", "suspend.target", "hibernate.target", "hybrid-sleep.target", "suspend-then-hibernate.target"); err != nil {
		a.event("wipe restart failed: %s: %v", "masking sleep", err)
	}
	for deadline := wipeNow().Round(0).Add(wipeReportWait); !a.wipeSent.Load() && wipeNow().Round(0).Before(deadline); {
		wipeSleep(5 * time.Second)
	}
	// best effort first, while the system still runs from its disks; then
	// every disk that can is erased by firmware, the root disk last
	best := info.Method == wipeBestEffort
	if best {
		a.wipeBestEffort()
	}
	if len(plan) > 0 {
		// the binary and its libraries stay in memory once the disk is gone
		if err := wipeLock(); err != nil {
			a.log.Warn("locking the agent in memory", "err", err)
		}
	}
	for _, d := range plan {
		if err := eraseDisk(d); err != nil {
			a.event("wipe erase of %s failed, deleting what best effort reaches: %v", d.Disk, err)
			if !best {
				best = true
				a.wipeBestEffort()
			}
		}
	}
	method := info.Method
	if best {
		method = wipeBestEffort
	}
	a.event("wipe finished: %s", method)
	a.kickCheckin()
	for deadline := wipeNow().Round(0).Add(wipeEndWait); len(a.pendingEvents()) > 0 && wipeNow().Round(0).Before(deadline); {
		wipeSleep(5 * time.Second)
	}
	if best { // the device key last: without it the agent cannot report any more
		for _, args := range [][]string{{"rm", "-f", "--", identityFile, identityBackup}, {"fstrim", "-av"}, {"sync"}} {
			if _, err := wipeRun(30*time.Minute, args[0], args[1:]...); err != nil {
				a.log.Warn("wipe", "cmd", strings.Join(args, " "), "err", err)
			}
		}
		if err := removeTunnel(); err != nil { // the WireGuard key with the device key
			a.log.Warn("wipe", "cmd", "remove "+wgIface, "err", err)
		}
	}
	a.wipePowerOff()
}

// wipeBestEffort erases the LUKS key slots, the btrfs snapshots and the
// files best effort reaches; the device key goes later.
func (a *Agent) wipeBestEffort() {
	// the key slots first: a mixed device (LUKS root, plain data disk
	// without firmware erase) keeps nothing readable on the LUKS part; the
	// open mappings keep working for what follows
	var slots []string
	for _, v := range wipeVolumes() {
		if _, err := wipeRun(time.Minute, "cryptsetup", "luksErase", "--batch-mode", v); err != nil {
			slots = append(slots, v+": "+lastLines(err.Error(), 1))
		}
	}
	if len(slots) > 0 {
		a.event("wipe erase of %s failed, deleting what best effort reaches: %v", "LUKS key slots", errors.New(strings.Join(slots, "; ")))
	}
	var left []string
	top, umount, err := btrfsTop()
	if err != nil {
		left = append(left, "timeshift snapshots (top level subvolume not mounted: "+lastLines(err.Error(), 1)+")")
	}
	for _, g := range wipeSnapshotGlobs {
		if strings.HasPrefix(g, "%top%") {
			if top == "" {
				continue
			}
			g = top + strings.TrimPrefix(g, "%top%")
		}
		snaps, _ := wipeGlob(g)
		for _, snap := range snaps { // the running root (a snapper default subvolume) refuses, which is fine
			if _, err := wipeRun(10*time.Minute, "btrfs", "subvolume", "delete", snap); err != nil {
				left = append(left, snap)
			}
		}
	}
	umount()
	if len(left) > 0 {
		a.event("wipe erase of %s failed, deleting what best effort reaches: %v", "snapshots", fmt.Errorf("left: %s", strings.Join(left, ", ")))
	}
	if _, err := wipeRun(time.Hour, "rm", append([]string{"-rf", "--one-file-system", "--preserve-root", "--"}, ownFS(bestEffortPaths())...)...); err != nil {
		a.event("wipe erase of %s failed, deleting what best effort reaches: %v", "files", err)
	}
}

// wipeOffSteps are the ways to power off, gentlest first (see wipeSteps).
var wipeOffSteps = []struct {
	args []string
	wait time.Duration
}{
	{[]string{"systemctl", "poweroff", "--force"}, 30 * time.Second},
	{[]string{"systemctl", "poweroff", "--force", "--force"}, 15 * time.Second},
	{[]string{"poweroff", "-f"}, 15 * time.Second},
}

// wipePowerOff powers the device off, as wipeReboot restarts it: should
// systemd and poweroff refuse, the kernel is told to sync, remount read
// only and power off through sysrq.
func (a *Agent) wipePowerOff() {
	for _, st := range wipeOffSteps {
		cmd := strings.Join(st.args, " ")
		if _, err := wipeRun(time.Minute, st.args[0], st.args[1:]...); err != nil {
			a.event("wipe power off failed: %s: %v", cmd, err)
			continue
		}
		wipeSleep(st.wait) // still running afterwards: the next way
		a.event("wipe power off failed: %s: %v", cmd, fmt.Errorf("still running after %s", st.wait))
	}
	for _, c := range []string{"s", "u", "o"} {
		if err := wipeWrite("/proc/sysrq-trigger", c); err != nil {
			a.event("wipe power off failed: %s: %v", "sysrq "+c, err)
		}
		wipeSleep(2 * time.Second)
	}
	a.event("wipe restart failed: the device is still running, power it off")
	a.kickCheckin()
}
