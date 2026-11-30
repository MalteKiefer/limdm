package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Protective actions for lost or stolen devices.
//
// lost: blocks every login, ends running sessions and shows a message. With an
// escrowed recovery key per LUKS volume the agent also removes every other key
// slot ("crypto lock"): after the next power off only IT, holding the recovery
// key, can open the disk. found lifts the login block; the user passphrase is
// set again with the recovery key (see https://docs.limdm.com/security/disk-encryption/).
//
// wipe: erases the LUKS headers (cryptsetup luksErase), which makes the data
// unrecoverable, and forces a restart two minutes later (see wipeReboot).
// Devices whose root file system is not on LUKS get a firmware erase of the
// root disk or a best effort deletion, then power off (wipe.go).

const lostPrefix = "This device was reported lost and is locked by IT (LiMDM).\n"

var (
	luks2Slot = regexp.MustCompile(`(?m)^\s+(\d+): luks2`)
	luks1Slot = regexp.MustCompile(`(?m)^Key Slot (\d+): ENABLED`)
	unlocked  = regexp.MustCompile(`Key slot (\d+) unlocked`)
)

func activeSlots(dev string) ([]int, error) {
	out, err := sh("cryptsetup", "luksDump", dev)
	if err != nil {
		return nil, err
	}
	return parseSlots(out)
}

// parseSlots reads the active key slots from luksDump output (LUKS1 or LUKS2).
func parseSlots(dump string) ([]int, error) {
	re := luks2Slot
	if luks1Slot.MatchString(dump) {
		re = luks1Slot
	}
	var slots []int
	for _, m := range re.FindAllStringSubmatch(dump, -1) {
		n, _ := strconv.Atoi(m[1])
		slots = append(slots, n)
	}
	if len(slots) == 0 {
		return nil, errors.New("no key slots found in the LUKS header")
	}
	return slots, nil
}

// keepOnlyKey removes every key slot except those the keys open. The first
// key (the escrowed recovery key) must open dev; the others are recovery keys
// waiting for escrow (a rotation in the same check in), whose slot must
// survive: once escrowed, escrowConfirmed removes the old key.
func keepOnlyKey(dev string, keys ...string) error {
	return withKeyFiles(keys, func(f []string) error {
		keep := map[int]bool{}
		for i := range f {
			out, err := sh("cryptsetup", "open", "--test-passphrase", "--verbose", "--key-file", f[i], dev)
			m := unlocked.FindStringSubmatch(out)
			if err != nil || m == nil {
				if i == 0 {
					return fmt.Errorf("recovery key does not open %s", dev)
				}
				continue
			}
			n, _ := strconv.Atoi(m[1])
			keep[n] = true
		}
		slots, err := activeSlots(dev)
		if err != nil {
			return err
		}
		var errs []error
		for _, n := range slots {
			if keep[n] {
				continue
			}
			if out, err := sh("cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", f[0], dev, strconv.Itoa(n)); err != nil {
				errs = append(errs, fmt.Errorf("slot %d: %s", n, lastLines(out, 1)))
			}
		}
		return errors.Join(errs...)
	})
}

// lostKeys are the keys whose slots lost mode keeps on the volume uuid: the
// escrowed recovery key first, then keys of that volume waiting for escrow.
func lostKeys(uuid, recovery string, pending []pendingKey) []string {
	keys := []string{recovery}
	for _, k := range pending {
		if k.UUID == uuid && k.Key != "" && k.Key != recovery {
			keys = append(keys, k.Key)
		}
	}
	return keys
}

func (a *Agent) lostMode(payload string, attached []api.RecoveryKey) (string, error) {
	var lm api.LostMode
	if err := json.Unmarshal([]byte(payload), &lm); err != nil {
		return "", err
	}
	lm.Keys = append(lm.Keys, attached...) // sent beside the signed payload
	text := lostPrefix
	if m := strings.TrimSpace(lm.Message); m != "" {
		text += m + "\n"
	}
	if readFile(nologinFile) == nologinText { // locked before: "found" ends lost mode into this lock
		if err := os.WriteFile(lockAfterLost, nil, 0o600); err != nil {
			return "", err
		}
	}
	if _, err := writeIfChanged(nologinFile, text, 0o644); err != nil {
		return "", err
	}
	var report []string
	if locked, err := lockPasswords(); err != nil {
		report = append(report, "locking local passwords: "+err.Error())
	} else if len(locked) > 0 {
		report = append(report, "local passwords of "+strings.Join(locked, ", ")+" locked")
	}
	// end running sessions of people; root, greeters and system users stay
	if !hasCmd("loginctl") { // without logind: end every process of people's accounts
		for _, u := range peopleAccounts() {
			if _, err := sh("pkill", "-KILL", "-u", u); err == nil {
				report = append(report, "processes of "+u+" ended")
			}
		}
	}
	for _, l := range loginSessions() {
		if l.person() {
			if _, err := sh("loginctl", "terminate-session", l.ID); err == nil {
				report = append(report, "session "+l.ID+" of "+l.User+" ended")
			}
		}
	}
	keys := map[string]string{}
	for _, k := range lm.Keys {
		if k.Valid() {
			keys[k.UUID] = k.Key
		}
	}
	var errs []error
	for _, v := range luksVolumes() {
		key, ok := keys[v.UUID]
		if !ok {
			report = append(report, v.Path+": no escrowed recovery key, key slots unchanged")
			continue
		}
		if err := keepOnlyKey(v.Path, lostKeys(v.UUID, key, a.state.PendingKeys)...); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", v.Path, err))
			continue
		}
		report = append(report, v.Path+": only the recovery key opens the disk now")
	}
	a.event("lost mode activated")
	return "logins blocked\n" + strings.Join(report, "\n"), errors.Join(errs...)
}

func (a *Agent) foundMode() (string, error) {
	if !strings.HasPrefix(readFile(nologinFile), lostPrefix) {
		return "lost mode was not active", nil
	}
	if err := os.Remove(nologinFile); err != nil {
		return "", err
	}
	a.event("lost mode ended")
	if exists(lockAfterLost) { // locked meanwhile (by IT or the compliance policy): stays locked
		_ = os.Remove(lockAfterLost)
		out, err := a.lockDevice()
		return "lost mode ended; the device stays locked as requested meanwhile: " + out, err
	}
	if _, err := a.releasePasswords(); err != nil {
		a.event("releasing local passwords: %v", err)
	}
	return "logins allowed again; set a new disk passphrase with the recovery key", nil
}

func (a *Agent) wipe() (string, error) {
	a.wipeTools()
	info, plan := planWipe()
	if info.Method != wipeLUKS { // the root disk itself is erased (wipe.go)
		out := a.startWipe(info, plan)
		a.syncNow = true
		select { // report the result before the erase starts
		case a.quick <- struct{}{}:
		default:
		}
		return out, nil
	}
	// erasing a USB stick or a second disk leaves an unencrypted system
	// readable: planWipe answers luks only when every data file system is on
	// LUKS
	vols, root := luksVolumes(), info.Disk
	var report []string
	var errs []error
	rootErased := false
	for _, v := range vols {
		if out, err := sh("cryptsetup", "luksErase", "--batch-mode", v.Path); err != nil {
			errs = append(errs, fmt.Errorf("%s: %s", v.Path, lastLines(out, 1)))
			continue
		}
		rootErased = rootErased || v.Path == root
		report = append(report, v.Path+": key slots erased, data unrecoverable")
	}
	if rootErased && len(errs) == 0 { // a failed volume: the command result names it
		a.event("device wiped")
	} else if !rootErased { // the command result tells the console
		errs = append(errs, fmt.Errorf("%s holds the root file system and was not erased: its data stays readable with a passphrase", root))
	}
	// Restart after the result was reported, also when an erase failed: the
	// disks then need their passphrase again. The marker lives on tmpfs, so
	// the restart clears it.
	now := wipeNow().UTC()
	if err := errors.Join(os.MkdirAll(filepath.Dir(wipedFile), 0o700), os.WriteFile(wipedFile, []byte(now.Format(time.RFC3339)), 0o600)); err != nil {
		a.event("wipe restart failed: %s: %v", "recording the wipe time", err) // the restart still follows, from now
	}
	report = append(report, "restart scheduled at "+now.Add(wipeRebootAfter).Format("15:04:05 MST"))
	go a.wipeReboot()
	a.syncNow = true
	select { // report the result with a quick check in, not after the next full cycle
	case a.quick <- struct{}{}:
	default:
	}
	return strings.Join(report, "\n"), errors.Join(errs...)
}

// luksBacking is the LUKS volume below the file system that holds path, ""
// when it is not encrypted. A variable for tests.
var luksBacking = func(path string) (string, error) {
	src, err := sh("findmnt", "-nvo", "SOURCE", "-T", path)
	if err != nil {
		return "", err
	}
	out, err := sh("lsblk", "-snrpo", "PATH,FSTYPE", strings.TrimSpace(src))
	if err != nil {
		return "", err
	}
	return luksIn(out), nil
}

// luksIn picks the LUKS volume from lsblk -s output: the device and every
// device it is built on (LVM, the crypt mapping, the partition).
func luksIn(lsblk string) string {
	for _, l := range strings.Split(lsblk, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == "crypto_LUKS" {
			return f[0]
		}
	}
	return ""
}

// wipedFile records when a wipe erased the disk; while it exists the agent
// forces a restart (also when it starts again before the restart happened)
// and asks nobody for a recovery key. It lives on tmpfs: a device whose
// root volume survived (an erase failed) must not restart forever. A
// variable for tests.
var wipedFile = "/run/limdm/wiped"

// readWiped returns the time and the method of the wipe that wipedFile
// records; the method is empty for a LUKS wipe of an agent before 0.26.
func readWiped() (time.Time, string) {
	b, err := os.ReadFile(wipedFile)
	if err != nil {
		return time.Time{}, ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(lines[0]))
	if len(lines) < 2 {
		return t, ""
	}
	return t, strings.TrimSpace(lines[1])
}

// readWipePasses are the temporary ATA passwords of a running wipe, by disk
// (lines "pass <disk> <password>" of wipedFile).
func readWipePasses() map[string]string {
	b, _ := os.ReadFile(wipedFile)
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "pass" {
			m[f[1]] = f[2]
		}
	}
	return m
}

// wipeRebootAfter leaves time to report the result.
const wipeRebootAfter = 2 * time.Minute

// What wipeReboot uses; tests replace them.
var (
	wipeRun   = run
	wipeWrite = func(path, data string) error { return os.WriteFile(path, []byte(data), 0o200) }
	wipeNow   = time.Now
	wipeSleep = time.Sleep
)

// wipeSteps are the ways to restart, gentlest first, each with the time it
// gets before the next one is tried. Each runs in its own process: should
// systemd kill the agent while it hangs in shutdown, the kernel steps never
// run, so the waits are short.
var wipeSteps = []struct {
	args []string
	wait time.Duration
}{
	{[]string{"systemctl", "reboot", "--force"}, 30 * time.Second},
	{[]string{"systemctl", "reboot", "--force", "--force"}, 15 * time.Second},
	{[]string{"reboot", "-f"}, 15 * time.Second},
}

// wipeReboot restarts the device wipeRebootAfter after the wipe, whatever
// blocks it: sleep is masked so the device cannot suspend meanwhile, the
// deadline is checked against the wall clock (a device that slept through it
// restarts right after waking up), inhibitors are ignored and, should systemd
// and reboot refuse, the kernel is told to sync, remount read only and
// reboot through sysrq. The disk is unreadable after luksErase, so nothing
// worth a clean shutdown is lost. Every attempt and its error goes to the
// journal and, as an event, to the console.
func (a *Agent) wipeReboot() {
	// bounded: a hanging daemon reload must not hold back the restart
	if _, err := wipeRun(20*time.Second, "systemctl", "mask", "--runtime", "sleep.target", "suspend.target", "hibernate.target", "hybrid-sleep.target", "suspend-then-hibernate.target"); err != nil {
		a.event("wipe restart failed: %s: %v", "masking sleep", err)
	}
	at := wipeNow()
	if t, _ := readWiped(); !t.IsZero() {
		at = t
	}
	deadline := at.Add(wipeRebootAfter)
	a.event("wipe restart scheduled at %s", deadline.UTC().Format(time.RFC3339))
	// Round(0) drops the monotonic reading, which stands still during suspend.
	// The result should reach the console first: up to a minute longer.
	for now := wipeNow().Round(0); now.Before(deadline) || !a.wipeSent.Load() && now.Before(deadline.Add(time.Minute)); now = wipeNow().Round(0) {
		wipeSleep(5 * time.Second)
	}
	for _, st := range wipeSteps {
		cmd := strings.Join(st.args, " ")
		if _, err := wipeRun(time.Minute, st.args[0], st.args[1:]...); err != nil {
			a.event("wipe restart failed: %s: %v", cmd, err)
			a.kickCheckin() // the console learns of it if the device stays up
			continue
		}
		a.event("wipe restart: %s accepted, waiting %s", cmd, st.wait)
		wipeSleep(st.wait) // still running afterwards: the next way
		a.event("wipe restart failed: %s: %v", cmd, fmt.Errorf("still running after %s", st.wait))
		a.kickCheckin()
	}
	// sync, remount read only, reboot: straight to the kernel
	for _, c := range []string{"s", "u", "b"} {
		if err := wipeWrite("/proc/sysrq-trigger", c); err != nil {
			a.event("wipe restart failed: %s: %v", "sysrq "+c, err)
		}
		wipeSleep(2 * time.Second)
	}
	a.event("wipe restart failed: the device is still running, power it off")
	a.kickCheckin()
}
