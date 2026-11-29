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
	wipeVolumes = luksVolumes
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

type blockDev struct{ Path, FSType, Type, Rota string }

// wipeStack is one file system with the block devices it is built on.
type wipeStack struct {
	devs []blockDev
	luks string // the first LUKS device, "" when there is none
	enc  bool   // every way down to a disk passes a LUKS device
}

// lsblkNode is a node of lsblk -sJ: children are the devices it is built on.
type lsblkNode struct {
	Path     string          `json:"path"`
	FSType   string          `json:"fstype"`
	Type     string          `json:"type"`
	Rota     json.RawMessage `json:"rota"` // true/false, "1"/"0" in older util-linux
	Children []lsblkNode     `json:"children"`
}

// parseStack reads lsblk -snJpo PATH,FSTYPE,TYPE,ROTA output.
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
		if r := strings.Trim(string(n.Rota), `"`); r == "true" || r == "1" {
			rota = "1"
		}
		st.devs = append(st.devs, blockDev{n.Path, n.FSType, n.Type, rota})
		if n.FSType == "crypto_LUKS" {
			enc = true
			if st.luks == "" {
				st.luks = n.Path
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

// wipeMounts are the mounts whose data a wipe must reach: the system, the
// usual places of user and service data and every mount point of
// /etc/fstab (configured data disks; USB sticks are not there). A path that
// is no mount of its own resolves to the file system that holds it
// (findmnt -T), counted once.
func wipeMounts() []string { return fstabMounts(readFile("/etc/fstab")) }

// fstabMounts adds the data mount points of an fstab to the fixed ones. The
// boot partitions hold no data and are never encrypted; swap and bind
// mounts have no file system of their own.
func fstabMounts(tab string) []string {
	mnts := []string{"/", "/home", "/var", "/srv", "/opt"}
	for _, l := range strings.Split(tab, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || strings.HasPrefix(f[0], "#") || !strings.HasPrefix(f[1], "/") || slices.Contains(mnts, f[1]) ||
			f[1] == "/boot" || f[1] == "/efi" || strings.HasPrefix(f[1], "/boot/") || f[2] == "swap" || f[2] == "none" ||
			slices.Contains(strings.Split(f[3], ","), "bind") {
			continue
		}
		mnts = append(mnts, f[1])
	}
	return mnts
}

// wipeNoDisk are file systems without local data (network, memory).
var wipeNoDisk = []string{"nfs", "nfs4", "cifs", "smb3", "smbfs", "tmpfs", "ramfs", "9p", "virtiofs", "fuse.sshfs", "proc", "sysfs", "devtmpfs"}

// wipeStacks lists, for every local file system behind wipeMounts (every
// device of a multi device btrfs on its own), the block devices it is built
// on: the device itself, LVM, crypt, md, partition and disk. The root file
// system comes first. Network and memory file systems are skipped; a local
// one the agent cannot map to disks (ZFS, an automount not mounted yet) is
// returned in unresolved, so the wipe cannot claim to have reached it.
func wipeStacks() (stacks []wipeStack, unresolved []string, err error) {
	seen := map[string]bool{}
	for _, mnt := range wipeMounts() {
		out, err := wipeProbe("findmnt", "-nvPo", "SOURCE,FSTYPE,UUID", "-T", mnt)
		if err != nil {
			if mnt == "/" {
				return nil, nil, err
			}
			continue // no such path
		}
		m := pairs(out)
		if slices.Contains(wipeNoDisk, m["FSTYPE"]) {
			continue
		}
		srcs := []string{m["SOURCE"]}
		if m["FSTYPE"] == "btrfs" && m["UUID"] != "" {
			if es, err := wipeReadDir("/sys/fs/btrfs/" + m["UUID"] + "/devices"); err == nil && len(es) > 0 {
				srcs = srcs[:0]
				for _, e := range es {
					srcs = append(srcs, "/dev/"+e.Name())
				}
			}
		}
		for _, src := range srcs {
			if seen[src] {
				continue
			}
			seen[src] = true
			out, err := wipeProbe("lsblk", "-snJpo", "PATH,FSTYPE,TYPE,ROTA", src)
			var st wipeStack
			if err == nil {
				st, err = parseStack(out)
			}
			if err != nil || len(st.devs) == 0 {
				if mnt == "/" {
					return nil, nil, errors.Join(err, errors.New(src+": no block device"))
				}
				unresolved = append(unresolved, mnt+" ("+m["FSTYPE"]+" on "+src+")")
				continue
			}
			stacks = append(stacks, st)
		}
	}
	return stacks, unresolved, nil
}

var nvmeNS = regexp.MustCompile(`^(/dev/nvme\d+)n\d+$`)

// nvmeErase picks the NVMe erase from nvme id-ctrl -o json.
func nvmeErase(disk string) (diskErase, string) {
	out, err := wipeProbe("nvme", "id-ctrl", "-o", "json", disk)
	if err != nil {
		return diskErase{}, disk + ": nvme id-ctrl failed (nvme-cli installed?)"
	}
	var c struct{ OACS, FNA, SANICAP int }
	if err := json.Unmarshal([]byte(out), &c); err != nil {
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
	if len(stacks) > 0 && !slices.ContainsFunc(stacks, func(st wipeStack) bool { return !st.enc }) {
		return api.WipeInfo{Method: wipeLUKS, Forensic: true, Disk: stacks[0].luks}, nil
	}
	var disks []string
	hdd := false
	// the root disk last: later steps still load binaries from it
	for _, st := range append(slices.Clone(stacks[1:]), stacks[0]) {
		for _, d := range st.devs {
			if d.Type == "disk" && !slices.Contains(disks, d.Path) {
				disks = append(disks, d.Path)
				hdd = hdd || d.Rota == "1"
			}
		}
	}
	if len(disks) == 0 {
		return best("the disk of the root file system was not found")
	}
	var plan []diskErase
	var why []string
	for _, disk := range disks {
		var d diskErase
		var reason string
		if nvmeNS.MatchString(disk) {
			d, reason = nvmeErase(disk)
		} else {
			d, reason = ataErase(disk)
		}
		if reason != "" {
			why = append(why, reason)
			continue
		}
		plan = append(plan, d)
	}
	info := api.WipeInfo{Disk: strings.Join(disks, ", ")}
	if len(why) > 0 { // every disk or none: a half erased RAID keeps the data
		info.Method, info.Detail = wipeBestEffort, strings.Join(why, "; ")
		return info, nil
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
// six hours (hdparm -I may wake a disk from standby). A wipe probes again.
func wipeInventory() *api.WipeInfo {
	wipeCache.Lock()
	defer wipeCache.Unlock()
	if wipeCache.at.IsZero() || time.Since(wipeCache.at) > 6*time.Hour {
		wipeCache.info, _ = planWipe()
		wipeCache.at = time.Now().Round(0) // wall clock: suspend counts
	}
	info := wipeCache.info
	return &info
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
// the mount fails) and how to unmount it.
func btrfsTop() (string, func()) {
	none := func() {}
	out, err := wipeProbe("findmnt", "-nvPo", "SOURCE,FSTYPE,UUID", "-T", "/")
	m := pairs(out)
	if err != nil || m["FSTYPE"] != "btrfs" {
		return "", none
	}
	dir := filepath.Join(filepath.Dir(wipedFile), "btrfs-top")
	if os.MkdirAll(dir, 0o700) != nil {
		return "", none
	}
	if _, err := wipeRun(time.Minute, "mount", "-o", "subvolid=5", m["SOURCE"], dir); err != nil {
		return "", none
	}
	return dir, func() { _, _ = wipeRun(time.Minute, "umount", dir) }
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
		info.Method, info.Forensic, info.Detail = wipeBestEffort, false, "resumed: the LUKS key slots are erased"
	}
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
			plan[i].Pass = strings.ToLower(rand.Text()[:20])
			lines = append(lines, fmt.Sprintf("temporary ATA password of %s, needed only when the erase is interrupted: %s", plan[i].Disk, plan[i].Pass))
		}
	}
	if !info.Forensic {
		lines = append(lines, "best effort: homes, network secrets and keys are deleted, the rest of the disk stays readable with forensic tools")
	}
	if err := errors.Join(os.MkdirAll(filepath.Dir(wipedFile), 0o700), os.WriteFile(wipedFile, []byte(now.Format(time.RFC3339)+"\n"+info.Method), 0o600)); err != nil {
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
	method := info.Method
	if method != wipeBestEffort {
		// the binary and its libraries stay in memory once the disk is gone
		if err := wipeLock(); err != nil {
			a.log.Warn("locking the agent in memory", "err", err)
		}
		for _, d := range plan {
			if err := eraseDisk(d); err != nil {
				a.event("wipe erase of %s failed, deleting what best effort reaches: %v", d.Disk, err)
				method = wipeBestEffort
				break
			}
		}
	}
	best := method == wipeBestEffort
	if best {
		var left []string
		// the key slots first: a mixed device (LUKS root, plain data disk
		// without firmware erase) keeps nothing readable on the LUKS part;
		// the open mappings keep working for what follows
		for _, v := range wipeVolumes() {
			if _, err := wipeRun(time.Minute, "cryptsetup", "luksErase", "--batch-mode", v.Path); err != nil {
				left = append(left, v.Path+" (key slots)")
			}
		}
		top, umount := btrfsTop()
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
		if _, err := wipeRun(time.Hour, "rm", append([]string{"-rf", "--one-file-system", "--preserve-root", "--"}, bestEffortPaths()...)...); err != nil {
			a.event("wipe erase of %s failed, deleting what best effort reaches: %v", "files", err)
		}
	}
	a.event("wipe finished: %s", method)
	a.kickCheckin()
	for deadline := wipeNow().Round(0).Add(wipeEndWait); len(a.pendingEvents()) > 0 && wipeNow().Round(0).Before(deadline); {
		wipeSleep(5 * time.Second)
	}
	if best { // the device key last: without it the agent cannot report any more
		for _, args := range [][]string{{"rm", "-f", "--", identityFile}, {"fstrim", "-av"}, {"sync"}} {
			if _, err := wipeRun(30*time.Minute, args[0], args[1:]...); err != nil {
				a.log.Warn("wipe", "cmd", strings.Join(args, " "), "err", err)
			}
		}
	}
	a.wipePowerOff()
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
