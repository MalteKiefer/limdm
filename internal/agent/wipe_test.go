package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

const hdparmGood = `
/dev/sda:

ATA device, with non-removable media
	Model Number:       Samsung SSD 870
Commands/features:
	Enabled	Supported:
	   *	SMART feature set
Security:
	Master password revision code = 65534
		supported
	not	enabled
	not	locked
	not	frozen
	not	expired: security count
		supported: enhanced erase
	4min for SECURITY ERASE UNIT. 8min for ENHANCED SECURITY ERASE UNIT.
Logical Unit WWN Device Identifier: 5002538e40000000
`

var (
	hdparmFrozen      = strings.Replace(hdparmGood, "not\tfrozen", "\tfrozen", 1)
	hdparmUnsupported = strings.Replace(hdparmGood, "\t\tsupported\n", "\tnot\tsupported\n", 1)
)

type fakeDir string

func (f fakeDir) Name() string             { return string(f) }
func (fakeDir) IsDir() bool                { return false }
func (fakeDir) Type() fs.FileMode          { return 0 }
func (fakeDir) Info() (fs.FileInfo, error) { return nil, errors.New("fake") }
func lsblkLine(path, fstype, typ, rota string) string {
	return `PATH="` + path + `" FSTYPE="` + fstype + `" TYPE="` + typ + `" ROTA="` + rota + `"` + "\n"
}

// lsblkTree turns lsblkLine lines into lsblk -sJ output, each line built on
// the next (a chain; branches need explicit JSON).
func lsblkTree(lines string) string {
	var nodes []string
	for _, l := range strings.Split(strings.TrimSpace(lines), "\n") {
		p := pairs(l)
		nodes = append(nodes, fmt.Sprintf(`{"path":%q,"fstype":%q,"type":%q,"rota":%s`, p["PATH"], p["FSTYPE"], p["TYPE"], map[string]string{"1": "true", "0": "false"}[p["ROTA"]]))
	}
	out := ""
	for i := len(nodes) - 1; i >= 0; i-- {
		if out == "" {
			out = nodes[i] + "}"
		} else {
			out = nodes[i] + `,"children":[` + out + "]}"
		}
	}
	return `{"blockdevices":[` + out + "]}"
}

// TestPlanWipe picks the tier from the read only probes.
func TestPlanWipe(t *testing.T) {
	planFakes(t, "", "")
	oldProbe, oldDir := wipeProbe, wipeReadDir
	defer func() { wipeProbe, wipeReadDir = oldProbe, oldDir }()
	wipeReadDir = func(string) ([]os.DirEntry, error) { return []os.DirEntry{fakeDir("sda2"), fakeDir("sdb2")}, nil }
	root := func(src, fstype string) string { return `SOURCE="` + src + `" FSTYPE="` + fstype + `" UUID="u-1"` }
	nvmeStack := lsblkLine("/dev/nvme0n1p2", "ext4", "part", "0") + lsblkLine("/dev/nvme0n1", "", "disk", "0")
	sata := lsblkLine("/dev/sda2", "ext4", "part", "1") + lsblkLine("/dev/sda", "", "disk", "1")
	md := lsblkLine("/dev/md0", "ext4", "raid1", "0") + lsblkLine("/dev/sda1", "linux_raid_member", "part", "0") + lsblkLine("/dev/sda", "", "disk", "0") +
		lsblkLine("/dev/sdb1", "linux_raid_member", "part", "0") + lsblkLine("/dev/sdb", "", "disk", "0")
	for _, c := range []struct {
		name   string
		probes map[string]string // command -> output; missing: the command fails
		method string
		hdd    bool
	}{
		{"nvme sanitize crypto", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack,
			"nvme id-ctrl -o json /dev/nvme0n1": `{"oacs":23,"fna":4,"sanicap":3}`}, wipeNVMeSanCrypto, false},
		{"nvme sanitize block", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack,
			"nvme id-ctrl -o json /dev/nvme0n1": `{"oacs":23,"fna":0,"sanicap":2}`}, wipeNVMeSanBlock, false},
		{"nvme format crypto", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack,
			"nvme id-ctrl -o json /dev/nvme0n1": `{"oacs":2,"fna":4,"sanicap":0}`}, wipeNVMeFmtCrypto, false},
		{"nvme format", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack,
			"nvme id-ctrl -o json /dev/nvme0n1": `{"oacs":2,"fna":0,"sanicap":0}`}, wipeNVMeFmt, false},
		{"nvme-cli 3 warning before the json", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack,
			"nvme id-ctrl -o json /dev/nvme0n1": "WARNING: 'id-ctrl' is deprecated and will be removed in the next major version, use 'nvme id ctrl' instead\n" + `{"oacs":23,"fna":4,"sanicap":3}` + "\n"}, wipeNVMeSanCrypto, false},
		{"nvme-cli without id-ctrl", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack,
			"nvme id ctrl -o json /dev/nvme0n1": `{"oacs":2,"fna":0,"sanicap":0}`}, wipeNVMeFmt, false},
		{"nvme neither", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack,
			"nvme id-ctrl -o json /dev/nvme0n1": `{"oacs":0,"fna":0,"sanicap":0}`}, wipeBestEffort, false},
		{"lvm on nvme", map[string]string{"findmnt": root("/dev/mapper/vg-root", "xfs"),
			"lsblk /dev/mapper/vg-root":         lsblkLine("/dev/mapper/vg-root", "xfs", "lvm", "0") + lsblkLine("/dev/nvme0n1p3", "LVM2_member", "part", "0") + lsblkLine("/dev/nvme0n1", "", "disk", "0"),
			"nvme id-ctrl -o json /dev/nvme0n1": `{"oacs":23,"fna":4,"sanicap":1}`}, wipeNVMeSanCrypto, false},
		{"luks root", map[string]string{"findmnt": root("/dev/mapper/vg-root", "ext4"),
			"lsblk /dev/mapper/vg-root": lsblkLine("/dev/mapper/vg-root", "ext4", "lvm", "0") + lsblkLine("/dev/mapper/luks-1", "LVM2_member", "crypt", "0") +
				lsblkLine("/dev/nvme0n1p3", "crypto_LUKS", "part", "0") + lsblkLine("/dev/nvme0n1", "", "disk", "0")}, wipeLUKS, false},
		{"sata not frozen", map[string]string{"findmnt": root("/dev/sda2", "ext4"), "lsblk /dev/sda2": sata, "hdparm -I /dev/sda": hdparmGood}, wipeATAEnhanced, true},
		{"sata frozen", map[string]string{"findmnt": root("/dev/sda2", "ext4"), "lsblk /dev/sda2": sata, "hdparm -I /dev/sda": hdparmFrozen}, wipeBestEffort, false},
		{"sata unsupported", map[string]string{"findmnt": root("/dev/sda2", "ext4"), "lsblk /dev/sda2": sata, "hdparm -I /dev/sda": hdparmUnsupported}, wipeBestEffort, false},
		{"md raid mixed", map[string]string{"findmnt": root("/dev/md0", "ext4"), "lsblk /dev/md0": md,
			"hdparm -I /dev/sda": hdparmGood, "hdparm -I /dev/sdb": hdparmFrozen}, wipeBestEffort, false},
		{"md raid both", map[string]string{"findmnt": root("/dev/md0", "ext4"), "lsblk /dev/md0": md,
			"hdparm -I /dev/sda": hdparmGood, "hdparm -I /dev/sdb": strings.Replace(hdparmGood, "\t\tsupported: enhanced erase\n", "", 1)}, wipeATA, false},
		{"btrfs over two disks", map[string]string{"findmnt": root("/dev/sda2", "btrfs"), "lsblk /dev/sda2": sata,
			"lsblk /dev/sdb2":    lsblkLine("/dev/sdb2", "btrfs", "part", "0") + lsblkLine("/dev/sdb", "", "disk", "0"),
			"hdparm -I /dev/sda": hdparmGood, "hdparm -I /dev/sdb": hdparmFrozen}, wipeBestEffort, false},
		{"no tools", map[string]string{"findmnt": root("/dev/nvme0n1p2", "ext4"), "lsblk /dev/nvme0n1p2": nvmeStack}, wipeBestEffort, false},
		{"root disk not found", map[string]string{"findmnt": root("rpool/ROOT/ubuntu", "zfs")}, wipeBestEffort, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			wipeProbe = func(name string, args ...string) (string, error) {
				key := name
				switch name {
				case "lsblk":
					key += " " + args[len(args)-1]
				case "nvme", "hdparm":
					key = strings.Join(append([]string{name}, args...), " ")
				}
				if out, ok := c.probes[key]; ok {
					if name == "lsblk" && !strings.HasPrefix(out, "{") {
						out = lsblkTree(out)
					}
					return out, nil
				}
				return "", errors.New(key + ": not found")
			}
			info, plan := planWipe()
			if info.Method != c.method || info.HDD != c.hdd || info.Forensic != (c.method != wipeBestEffort) {
				t.Fatalf("got %+v, want %s hdd %v", info, c.method, c.hdd)
			}
			if c.method == wipeBestEffort && info.Detail == "" {
				t.Fatalf("best effort without a reason or with a plan: %+v %v", info, plan)
			}
		})
	}
}

// wipeFakes replaces every side effect of the erase: commands are recorded,
// the clock moves only in wipeSleep, and the goroutine ends when a power
// off command was accepted (the device went down while waiting).
func wipeFakes(t *testing.T, fail func(cmd string) bool) (a *Agent, calls func() []string, done chan struct{}) {
	oldRun, oldWrite, oldNow, oldSleep, oldFile, oldLock, oldGlob := wipeRun, wipeWrite, wipeNow, wipeSleep, wipedFile, wipeLock, wipeGlob
	oldVols, oldProbe := wipeVolumes, wipeProbe
	t.Cleanup(func() {
		wipeRun, wipeWrite, wipeNow, wipeSleep, wipedFile, wipeLock, wipeGlob = oldRun, oldWrite, oldNow, oldSleep, oldFile, oldLock, oldGlob
		wipeVolumes, wipeProbe = oldVols, oldProbe
	})
	wipeVolumes = func() []string { return nil }
	wipeProbe = func(string, ...string) (string, error) { return "", errors.New("no probes in erase tests") }
	wipedFile = filepath.Join(t.TempDir(), "wiped")
	a = &Agent{log: slog.New(slog.DiscardHandler)}
	var mu sync.Mutex
	var cmds []string
	clock := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	down := false
	done = make(chan struct{})
	wipeNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	wipeSleep = func(d time.Duration) {
		mu.Lock()
		clock = clock.Add(d)
		gone := down
		mu.Unlock()
		if clock.Sub(time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)) >= 30*time.Second {
			a.wipeSent.Store(true) // the check in delivered the result meanwhile
		}
		if gone {
			close(done)
			runtime.Goexit()
		}
	}
	wipeRun = func(_ time.Duration, name string, args ...string) (string, error) {
		cmd := strings.Join(append([]string{name}, args...), " ")
		mu.Lock()
		defer mu.Unlock()
		cmds = append(cmds, cmd)
		if (name == "nvme" || name == "hdparm") && !a.wipeSent.Load() {
			t.Errorf("%s before the server had the result", cmd)
		}
		if fail(cmd) {
			return "", errors.New("refused")
		}
		down = down || strings.HasPrefix(cmd, "systemctl poweroff")
		return "", nil
	}
	wipeWrite = func(string, string) error { return nil }
	wipeLock = func() error { return nil }
	wipeGlob = func(p string) ([]string, error) {
		return map[string][]string{"/home/*": {"/home/alice"}, "/root/.[^.]*": {"/root/.ssh"}, "/etc/ssh/ssh_host_*": {"/etc/ssh/ssh_host_ed25519_key"}}[p], nil
	}
	return a, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(cmds) }, done
}

// TestWipeEraseNVMe: report first, then the exact erase, then power off.
func TestWipeEraseNVMe(t *testing.T) {
	a, calls, done := wipeFakes(t, func(string) bool { return false })
	info := api.WipeInfo{Method: wipeNVMeSanCrypto, Forensic: true, Disk: "/dev/nvme0n1"}
	out := a.startWipe(info, []diskErase{{Disk: "/dev/nvme0n1", Method: wipeNVMeSanCrypto}})
	<-done
	if !strings.HasPrefix(out, "wipe started: nvme-sanitize-crypto, forensic yes, at 2026-11-29T10:00:00Z") {
		t.Fatalf("result %q", out)
	}
	if _, m := readWiped(); m != wipeNVMeSanCrypto {
		t.Fatalf("marker method %q", m)
	}
	want := []string{"systemctl mask --runtime sleep.target suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target",
		"nvme sanitize /dev/nvme0 --sanact=4", "systemctl poweroff --force"}
	if got := calls(); !slices.Equal(got, want) {
		t.Fatalf("calls\n%q\nwant\n%q", got, want)
	}
	if ev := strings.Join(a.pendingEvents(), "\n"); !strings.Contains(ev, "wipe finished: nvme-sanitize-crypto") {
		t.Fatalf("events %q", ev)
	}
}

// TestWipeEraseATAFallback: the ATA erase fails, the password comes off
// again, best effort deletes the files, the device key last, then trim,
// sync and every way to power off.
func TestWipeEraseATAFallback(t *testing.T) {
	a, calls, done := wipeFakes(t, func(cmd string) bool {
		return strings.Contains(cmd, "--security-erase-enhanced") || strings.HasPrefix(cmd, "systemctl poweroff") || cmd == "poweroff -f"
	})
	info := api.WipeInfo{Method: wipeATAEnhanced, Forensic: true, Disk: "/dev/sda", HDD: true}
	plan := []diskErase{{Disk: "/dev/sda", Method: wipeATAEnhanced, Minutes: 8}}
	out := a.startWipe(info, plan)
	for i := 0; i < 1000 && !strings.Contains(strings.Join(a.pendingEvents(), "\n"), "still running"); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("powered off although every command failed")
	default:
	}
	got := calls()
	pass := got[1][strings.Index(got[1], "--security-set-pass ")+len("--security-set-pass ") : strings.LastIndex(got[1], " ")]
	if len(pass) != 20 || !strings.Contains(out, "temporary ATA password of /dev/sda, needed only when the erase is interrupted: "+pass) {
		t.Fatalf("password %q not in the result %q", pass, out)
	}
	rm := "rm -rf --one-file-system --preserve-root -- /home/alice /root/.ssh /etc/ssh/ssh_host_ed25519_key " + strings.Join(bestEffortPaths()[3:], " ")
	want := []string{"systemctl mask --runtime sleep.target suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target",
		"hdparm --user-master u --security-set-pass " + pass + " /dev/sda",
		"hdparm --user-master u --security-erase-enhanced " + pass + " /dev/sda",
		"hdparm --user-master u --security-disable " + pass + " /dev/sda",
		rm, "rm -f -- " + identityFile + " " + identityBackup, "fstrim -av", "sync",
		"systemctl poweroff --force", "systemctl poweroff --force --force", "poweroff -f"}
	if !slices.Equal(got, want) {
		t.Fatalf("calls\n%q\nwant\n%q", got, want)
	}
	ev := strings.Join(a.pendingEvents(), "\n")
	for _, s := range []string{"wipe erase of /dev/sda failed", "wipe finished: best-effort", "wipe power off failed: poweroff -f: refused"} {
		if !strings.Contains(ev, s) {
			t.Errorf("event %q missing in\n%s", s, ev)
		}
	}
	if eraseTimeout(plan[0], 1) != 26*time.Minute || eraseTimeout(diskErase{Method: wipeATA}, 1) != 24*time.Hour {
		t.Fatal("ATA erase timeout")
	}
}

// TestBestEffortPaths: only homes, root's home, network and VPN secrets and
// keys; the device key is not among them (it goes last, on its own).
func TestBestEffortPaths(t *testing.T) {
	old := wipeGlob
	defer func() { wipeGlob = old }()
	wipeGlob = func(p string) ([]string, error) {
		return map[string][]string{"/home/*": {"/home/alice", "/home/bob"}, "/home/.[^.]*": {"/home/.ecryptfs"}, "/root/*": {"/root/x"},
			"/root/.[^.]*": {"/root/.bashrc"}, "/etc/ssh/ssh_host_*": {"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_rsa_key.pub"}}[p], nil
	}
	allowed := []string{"/home/", "/root/", "/etc/ssh/ssh_host_", "/etc/NetworkManager/system-connections", "/etc/wireguard", "/etc/openvpn",
		"/etc/ipsec.secrets", "/etc/ipsec.d/private", "/etc/swanctl/private", "/etc/wpa_supplicant", "/var/lib/iwd", "/etc/krb5.keytab", "/timeshift/snapshots", loginFile, netDir}
	paths := bestEffortPaths()
	if len(paths) != 7+12 {
		t.Fatalf("paths %q", paths)
	}
	for _, p := range paths {
		if p == identityFile || p == "/" || filepath.Clean(p) != p || !slices.ContainsFunc(allowed, func(a string) bool { return strings.HasPrefix(p, a) }) {
			t.Errorf("unexpected path %q", p)
		}
	}
}

// planFakes isolates planWipe from the host: no fstab, no swap.
func planFakes(t *testing.T, fstab, swaps string) {
	oldProbe, oldTab, oldSwaps := wipeProbe, wipeFstab, wipeSwaps
	t.Cleanup(func() { wipeProbe, wipeFstab, wipeSwaps = oldProbe, oldTab, oldSwaps })
	wipeFstab = func() string { return fstab }
	wipeSwaps = func() string { return swaps }
}

// TestPlanWipeDataMounts: every data file system, configured data disk and
// swap partition counts; LUKS only when all of them are on it; the root
// disk is erased last; a disk without firmware erase does not stop the
// others.
func TestPlanWipeDataMounts(t *testing.T) {
	luksRoot := lsblkLine("/dev/mapper/root", "ext4", "crypt", "0") + lsblkLine("/dev/nvme0n1p2", "crypto_LUKS", "part", "0") + lsblkLine("/dev/nvme0n1", "", "disk", "0")
	luksHome := lsblkLine("/dev/mapper/home", "ext4", "crypt", "1") + lsblkLine("/dev/sda1", "crypto_LUKS", "part", "1") + lsblkLine("/dev/sda", "", "disk", "1")
	plainSdc := lsblkLine("/dev/sdc1", "ext4", "part", "1") + lsblkLine("/dev/sdc", "", "disk", "1")
	// LVM of the home grown onto a plain disk: one way down passes LUKS, one
	// does not, in both orders (real lsblk lists parents in slaves order)
	luksBranch := `{"path":"/dev/mapper/luks-2","fstype":"LVM2_member","type":"crypt","rota":"1","children":[{"path":"/dev/sda1","fstype":"crypto_LUKS","type":"part","rota":"1","children":[{"path":"/dev/sda","fstype":null,"type":"disk","rota":"1","tran":"sata"}]}]}`
	plainBranch := `{"path":"/dev/sdb","fstype":"LVM2_member","type":"disk","rota":"1","tran":"sata"}`
	lvm := func(a, b string) string {
		return `{"blockdevices":[{"path":"/dev/mapper/vg-home","fstype":"ext4","type":"lvm","rota":"1","children":[` + a + "," + b + `]}]}`
	}
	usbSdc := `{"blockdevices":[{"path":"/dev/sdc1","fstype":"ext4","type":"part","rota":"0","rm":false,"children":[{"path":"/dev/sdc","fstype":null,"type":"disk","rota":"0","rm":false,"tran":"usb"}]}]}`
	for _, c := range []struct {
		name, home, srv, fstab, swaps string
		method                        string
		disks                         int
	}{
		{"plain home disk", lsblkLine("/dev/sda1", "ext4", "part", "1") + lsblkLine("/dev/sda", "", "disk", "1"), "", "", "", wipeATAEnhanced, 2},
		{"luks home disk", luksHome, "", "", "", wipeLUKS, 0},
		{"lvm half on luks", lvm(luksBranch, plainBranch), "", "", "", wipeBestEffort, 2}, // sdb has no hdparm answer: sda and the root still by firmware
		{"lvm half on luks, plain first", lvm(plainBranch, luksBranch), "", "", "", wipeBestEffort, 2},
		{"home on the root disk", lsblkLine("/dev/nvme0n1p3", "ext4", "part", "0") + lsblkLine("/dev/nvme0n1", "", "disk", "0"), `SOURCE="/dev/sdc1" FSTYPE="ext4" UUID="c"`, "", "", wipeATAEnhanced, 2},
		{"frozen home disk", lsblkLine("/dev/sdd1", "ext4", "part", "0") + lsblkLine("/dev/sdd", "", "disk", "0"), "", "", "", wipeBestEffort, 1},
		{"zfs srv", luksHome, `SOURCE="tank/srv" FSTYPE="zfs" UUID="z"`, "", "", wipeBestEffort, 0},
		{"nfs srv", luksHome, `SOURCE="nas:/srv" FSTYPE="nfs4" UUID=""`, "", "", wipeLUKS, 0},
		{"automount srv", luksHome, `SOURCE="systemd-1" FSTYPE="autofs" UUID=""`, "", "", wipeLUKS, 0},
		{"usb disk at srv", luksHome, `SOURCE="/dev/sdc1" FSTYPE="ext4" UUID="c"`, "", "", wipeLUKS, 0},
		{"configured disk not attached", luksHome, "", "/dev/nonexistent1 /data ext4 defaults,nofail 0 2\n", "", wipeLUKS, 0},
		{"plain swap", luksHome, "", "", "Filename Type Size Used Priority\n/dev/sdc2 partition 8388604 0 -2\n/dev/zram0 partition 4194300 0 100\n", wipeATAEnhanced, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			planFakes(t, c.fstab, c.swaps)
			wipeProbe = func(name string, args ...string) (string, error) {
				switch key := name + " " + args[len(args)-1]; key {
				case "findmnt /":
					return `SOURCE="/dev/mapper/root" FSTYPE="ext4" UUID="r"`, nil
				case "findmnt /home":
					return `SOURCE="/dev/mapper/home" FSTYPE="ext4" UUID="h"`, nil
				case "lsblk /dev/mapper/root":
					return lsblkTree(luksRoot), nil
				case "lsblk /dev/mapper/home":
					if strings.HasPrefix(c.home, "{") {
						return c.home, nil
					}
					return lsblkTree(c.home), nil
				case "findmnt /srv":
					if c.srv != "" {
						return c.srv, nil
					}
				case "lsblk /dev/sdc1":
					if c.name == "usb disk at srv" {
						return usbSdc, nil
					}
					return lsblkTree(plainSdc), nil
				case "lsblk /dev/sdc2":
					return lsblkTree(lsblkLine("/dev/sdc2", "swap", "part", "1") + lsblkLine("/dev/sdc", "", "disk", "1")), nil
				case "nvme /dev/nvme0n1":
					return `{"oacs":2,"fna":4,"sanicap":1}`, nil
				case "hdparm /dev/sda", "hdparm /dev/sdc":
					return hdparmGood, nil
				case "hdparm /dev/sdd":
					return hdparmFrozen, nil
				}
				return "", errors.New("no such mount")
			}
			info, plan := planWipe()
			if info.Method != c.method || len(plan) != c.disks {
				t.Fatalf("got %+v plan %v, want %s with %d disks", info, plan, c.method, c.disks)
			}
			if len(plan) > 0 && plan[len(plan)-1].Disk != "/dev/nvme0n1" { // later steps load binaries from the root disk
				t.Fatalf("root disk not last: %v", plan)
			}
		})
	}
}

// TestEraseDiskNVMeFlags: a step nvme-cli refuses is retried with --force
// toggled before the erase counts as failed.
func TestEraseDiskNVMeFlags(t *testing.T) {
	old := wipeRun
	defer func() { wipeRun = old }()
	var got []string
	wipeRun = func(_ time.Duration, name string, args ...string) (string, error) {
		cmd := strings.Join(append([]string{name}, args...), " ")
		got = append(got, cmd)
		if strings.HasSuffix(cmd, "--force") {
			return "", errors.New("unrecognized option '--force'")
		}
		return "", nil
	}
	if err := eraseDisk(diskErase{Disk: "/dev/nvme0n1", Method: wipeNVMeFmtCrypto}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"nvme format /dev/nvme0n1 --ses=2 --force", "nvme format /dev/nvme0n1 --ses=2"}) {
		t.Fatalf("calls %q", got)
	}
}

// TestWipeForensicWithoutPlan: a forensic method with no disk to erase (a
// resumed wipe that now finds LUKS) still deletes what best effort reaches
// and removes btrfs snapshots first.
func TestWipeForensicWithoutPlan(t *testing.T) {
	a, calls, done := wipeFakes(t, func(cmd string) bool { return cmd == "btrfs subvolume delete /.snapshots/1/snapshot" })
	top := filepath.Join(filepath.Dir(wipedFile), "btrfs-top")
	wipeGlob = func(p string) ([]string, error) {
		return map[string][]string{"/home/*": {"/home/alice"}, "/.snapshots/*/snapshot": {"/.snapshots/1/snapshot", "/.snapshots/2/snapshot"},
			top + "/timeshift-btrfs/snapshots/*/@*": {top + "/timeshift-btrfs/snapshots/2026/@home"}}[p], nil
	}
	wipeVolumes = func() []string { return []string{"/dev/nvme0n1p3"} }
	wipeProbe = func(name string, args ...string) (string, error) {
		return `SOURCE="/dev/mapper/root" FSTYPE="btrfs" UUID="r"`, nil
	}
	a.startWipe(api.WipeInfo{Method: wipeLUKS, Forensic: true}, nil)
	<-done
	if _, m := readWiped(); m != wipeBestEffort { // a later restart resumes instead of only rebooting
		t.Fatalf("marker method %q", m)
	}
	got := strings.Join(calls(), "\n")
	for _, want := range []string{"cryptsetup luksErase --batch-mode /dev/nvme0n1p3", "mount -o subvolid=5 /dev/mapper/root " + top,
		"btrfs subvolume delete " + top + "/timeshift-btrfs/snapshots/2026/@home", "umount " + top,
		"btrfs subvolume delete /.snapshots/2/snapshot", "rm -rf --one-file-system --preserve-root -- /home/alice", "rm -f -- " + identityFile} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing in\n%s", want, got)
		}
	}
	// key slots, the top level mount, the snapshots (snapper, then timeshift
	// in the top level), the unmount, the files and the device key
	at := -1
	for _, step := range []string{"cryptsetup luksErase", "mount -o subvolid=5", "btrfs subvolume delete /.snapshots/2/snapshot",
		"btrfs subvolume delete " + top, "umount " + top, "rm -rf", "rm -f -- " + identityFile} {
		i := strings.Index(got, step)
		if i < at {
			t.Errorf("%q out of order in\n%s", step, got)
		}
		at = i
	}
	ev := strings.Join(a.pendingEvents(), "\n")
	if !strings.Contains(ev, "wipe finished: best-effort") || !strings.Contains(ev, "left: /.snapshots/1/snapshot") {
		t.Fatalf("events %q", ev)
	}
}

// TestFstabData: data mounts count (escapes decoded, options optional),
// boot and recovery partitions, swap, binds and network or pseudo file
// systems do not.
func TestFstabData(t *testing.T) {
	tab := "# comment /x\nUUID=a / btrfs defaults 0 0\nUUID=b /boot ext4 defaults 0 2\nUUID=c /boot/efi vfat umask=0077 0 1\n" +
		"UUID=d none swap sw 0 0\nUUID=e /data ext4 defaults,nofail 0 2\n/data/x /srv/x none bind 0 0\n/srv/y /srv/y2 ext4 bind 0 0\n" +
		"nas:/v /mnt/nas nfs4 defaults 0 0\nLABEL=Backup\\040Disk /mnt/Backup\\040Disk ext4 noauto,nofail 0 2\nUUID=f /bulk xfs\n" +
		"UUID=g /recovery vfat defaults 0 0\ndevpts /dev/pts devpts gid=5 0 0\n/dev/sdb1 /media/usb0 auto rw,user,noauto 0 0\n"
	want := []fstabEntry{{"UUID=e", "/data", "ext4"}, {"LABEL=Backup Disk", "/mnt/Backup Disk", "ext4"}, {"UUID=f", "/bulk", "xfs"}, {"/dev/sdb1", "/media/usb0", "auto"}}
	if got := fstabData(tab); !slices.Equal(got, want) {
		t.Fatalf("entries %q", got)
	}
}

// TestSpecLink: crypttab and fstab sources map to the udev links, quoted or
// not, with udev's encoding of label characters.
func TestSpecLink(t *testing.T) {
	for spec, want := range map[string]string{
		"UUID=0F3C-AA":           "/dev/disk/by-uuid/0f3c-aa",
		`UUID="0f3c-aa"`:         "/dev/disk/by-uuid/0f3c-aa",
		"PARTUUID=AB-01":         "/dev/disk/by-partuuid/ab-01",
		"LABEL=vault(1)":         `/dev/disk/by-label/vault\x281\x29`,
		"LABEL=data/home":        `/dev/disk/by-label/data\x2fhome`,
		"PARTLABEL=My Disk":      `/dev/disk/by-partlabel/My\x20Disk`,
		"/dev/disk/by-id/dm-a=b": "/dev/disk/by-id/dm-a=b",
		"ID=x":                   "",
		"tank/home":              "",
	} {
		if got := specLink(spec); got != want {
			t.Errorf("specLink(%q) = %q, want %q", spec, got, want)
		}
	}
}

// TestWipeResumeKeepsPasswords: a resumed wipe sets the ATA passwords the
// server already got, not new ones.
func TestWipeResumeKeepsPasswords(t *testing.T) {
	a, _, done := wipeFakes(t, func(string) bool { return false })
	if err := os.WriteFile(wipedFile, []byte("2026-11-29T09:00:00Z\nata-erase\npass /dev/sda abcdefghij"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := a.startWipe(api.WipeInfo{Method: wipeATA, Forensic: true, Disk: "/dev/sda, /dev/sdb"}, []diskErase{{Disk: "/dev/sda", Method: wipeATA}, {Disk: "/dev/sdb", Method: wipeATA}})
	<-done
	if !strings.Contains(out, "of /dev/sda, needed only when the erase is interrupted: abcdefghij") || strings.Count(out, "temporary ATA password") != 2 {
		t.Fatalf("result %q", out)
	}
	if p := readWipePasses(); p["/dev/sda"] != "abcdefghij" || p["/dev/sdb"] == "" {
		t.Fatalf("marker passwords %v", p)
	}
	if _, m := readWiped(); m != wipeATA {
		t.Fatalf("marker method %q", m)
	}
}
