package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Tumbleweed: the pending list is the dry run of the distribution upgrade
// (list-updates has no --dup).
func TestParseZypperDup(t *testing.T) {
	if strings.Join(zypperDupPreviewArgs, " ") != "dup --dry-run --auto-agree-with-licenses" {
		t.Fatal(zypperDupPreviewArgs)
	}
	l, err := parseZypperDup(`<?xml version='1.0'?>
<stream>
<message type="info">Computing distribution upgrade...</message>
<install-summary download-size="1000" space-usage-diff="10" packages-to-change="4">
<to-upgrade>
<solvable type="package" name="MozillaFirefox" edition="160.0-1.1" arch="x86_64" edition-old="159.0.1-1.1" arch-old="x86_64" summary="Firefox"/>
<solvable type="patch" name="ignored" edition="1" arch="noarch"/>
</to-upgrade>
<to-change-vendor>
<solvable type="package" name="MozillaFirefox" edition="160.0-1.1" arch="x86_64"/>
<solvable type="package" name="libopenh264-7" edition="2.5-1" arch="x86_64" edition-old="2.4-1"><description>x</description></solvable>
</to-change-vendor>
<to-install>
<solvable type="package" name="kernel-default" edition="7.3.6-1.1" arch="x86_64"/>
</to-install>
<to-remove>
<solvable type="package" name="oldlib" edition="1-1" arch="x86_64"/>
</to-remove>
</install-summary>
</stream>`)
	names := []string{}
	for _, p := range l {
		names = append(names, p.Name)
	}
	if err != nil || !slices.Equal(names, []string{"MozillaFirefox", "libopenh264-7", "kernel-default"}) ||
		l[0].Current != "159.0.1-1.1" || l[0].Candidate != "160.0-1.1" || l[0].Source != api.SourceOSAll {
		t.Fatalf("%+v %v", l, err)
	}
	if l, err := parseZypperDup("<stream><message type=\"info\">Nothing to do.</message></stream>"); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
}

// zypper exit 107: installed, with the failed script named and the
// automatic reboot held until a clean run.
func TestZypperScriptFailed(t *testing.T) {
	out := "(1/2) Installing: kernel-default-7.3.6\nwarning: %posttrans(kernel-default-7.3.6-1.1.x86_64) scriptlet failed, exit status 1\nRunning post-transaction scripts ...done\n"
	note := zypperScriptNote(out)
	if !strings.HasPrefix(note, scriptWarnPrefix) || !strings.Contains(note, "%posttrans(kernel-default") {
		t.Fatal(note)
	}
	if got := scriptNote(out + "\n" + note); got != note || scriptNote(out) != "" {
		t.Fatal(got)
	}
	if !rebootHeld(map[string]api.UpdateRun{"os_all": {Detail: note}}) || rebootHeld(map[string]api.UpdateRun{"os_all": {Detail: "done"}}) {
		t.Fatal("rebootHeld")
	}
}

func TestRootMountTransactional(t *testing.T) {
	mi := "22 1 0:31 /@/.snapshots/1/snapshot / ro,relatime shared:1 - btrfs /dev/mapper/system-root rw,subvol=/@/.snapshots/1/snapshot\n" +
		"40 22 0:31 /@/var /var rw,relatime shared:2 - btrfs /dev/mapper/system-root rw\n"
	if root, fs, ro := rootMount(mi); root != "/@/.snapshots/1/snapshot" || fs != "btrfs" || !ro {
		t.Fatal(root, fs, ro)
	}
	if _, _, ro := rootMount(strings.Replace(mi, " ro,relatime", " rw,relatime", 1)); ro {
		t.Fatal("rw root")
	}
	if !errors.Is(errTransactional, errUnsupported) {
		t.Fatal("errTransactional")
	}
}

func TestSysfsOnBattery(t *testing.T) {
	supply := func(files map[string]map[string]string) string {
		dir := t.TempDir()
		for name, f := range files {
			_ = os.MkdirAll(filepath.Join(dir, name), 0o755)
			for k, v := range f {
				_ = os.WriteFile(filepath.Join(dir, name, k), []byte(v+"\n"), 0o644)
			}
		}
		return dir
	}
	for _, c := range []struct {
		name    string
		files   map[string]map[string]string
		bat, ok bool
	}{
		{"on AC", map[string]map[string]string{"AC": {"type": "Mains", "online": "1"}, "BAT0": {"type": "Battery", "status": "Full"}}, false, true},
		{"on battery", map[string]map[string]string{"AC": {"type": "Mains", "online": "0"}, "BAT0": {"type": "Battery", "status": "Unknown"}}, true, true},
		{"USB-C charger", map[string]map[string]string{"ucsi": {"type": "USB", "online": "1"}, "BAT0": {"type": "Battery", "status": "Discharging"}}, false, true},
		{"no mains entry", map[string]map[string]string{"BAT0": {"type": "Battery", "status": "Discharging"}}, true, true},
		{"mouse battery only", map[string]map[string]string{"hid": {"type": "Battery", "scope": "Device", "status": "Discharging"}}, false, false},
		{"server", nil, false, false},
	} {
		if bat, ok := sysfsOnBattery(supply(c.files)); bat != c.bat || ok != c.ok {
			t.Errorf("%s: %v %v", c.name, bat, ok)
		}
	}
}

func TestSUSECatalogNames(t *testing.T) {
	src := api.AppSource{Kind: "package", Debian: "firefox-esr", Fedora: "firefox"}
	if p := familyPackages(src, "suse"); !slices.Equal(p, []string{"MozillaFirefox"}) {
		t.Fatal(p)
	}
	if p := familyPackages(src, "fedora"); !slices.Equal(p, []string{"firefox"}) {
		t.Fatal(p)
	}
	if p := familyPackages(api.AppSource{Fedora: "nextcloud-client gimp"}, "suse"); !slices.Equal(p, []string{"nextcloud-desktop", "gimp"}) {
		t.Fatal(p)
	}
}

func testIdentity(t *testing.T, cn string, notBefore time.Time) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(notBefore.Unix()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notBefore.Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A snapper rollback restores an older /etc/limdm/device.pem; the newer
// copy in /var/lib/limdm (outside the root snapshot) comes back.
func TestSyncIdentityBackup(t *testing.T) {
	dir := t.TempDir()
	id, bak := filepath.Join(dir, "device.pem"), filepath.Join(dir, "device.pem.bak")
	old, renewed := testIdentity(t, "dev1", time.Now().Add(-60*24*time.Hour)), testIdentity(t, "dev1", time.Now())
	if r, err := syncIdentityBackup(id, bak); r || err != nil || exists(bak) {
		t.Fatal("not enrolled", r, err)
	}
	_ = os.WriteFile(id, []byte(renewed), 0o600)
	if r, err := syncIdentityBackup(id, bak); r || err != nil || readFile(bak) != renewed {
		t.Fatal("backup", r, err)
	}
	_ = os.WriteFile(id, []byte(old), 0o600) // rolled back
	if r, err := syncIdentityBackup(id, bak); !r || err != nil || readFile(id) != renewed {
		t.Fatal("restore", r, err)
	}
	other := testIdentity(t, "dev2", time.Now().Add(-time.Hour)) // enrolled again as another device
	_ = os.WriteFile(id, []byte(other), 0o600)
	if r, err := syncIdentityBackup(id, bak); r || err != nil || readFile(id) != other || readFile(bak) != other {
		t.Fatal("new enrollment", r, err)
	}
}

func TestBootSnapshots(t *testing.T) {
	dir := t.TempDir()
	oldSnap, oldEntries, oldMI, oldDef := snapshotsDir, sdbootEntryDirs, mountInfo, btrfsDefault
	t.Cleanup(func() { snapshotsDir, sdbootEntryDirs, mountInfo, btrfsDefault = oldSnap, oldEntries, oldMI, oldDef })
	snapshotsDir, sdbootEntryDirs, mountInfo = filepath.Join(dir, "snapshots"), []string{filepath.Join(dir, "entries")}, filepath.Join(dir, "mountinfo")
	btrfsDefault = func() string { return "@/.snapshots/1/snapshot" }
	write := func(p, s string) {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(s), 0o644)
	}
	write(mountInfo, "22 1 0:31 /@/.snapshots/1/snapshot / rw,relatime - btrfs /dev/mapper/system-root rw\n")
	for _, n := range []string{"1", "2", "3"} {
		write(filepath.Join(dir, "entries", "opensuse-tumbleweed-7.3.5-"+n+".conf"), "title Snapper\noptions root=UUID=x rootflags=subvol=@/.snapshots/"+n+"/snapshot quiet\n")
	}
	write(filepath.Join(snapshotsDir, "1", "snapshot", agentInSnapshot), "")
	write(filepath.Join(snapshotsDir, "4", "grub-snapshot.cfg"), "")
	write(filepath.Join(snapshotsDir, "4", "snapshot", agentInSnapshot), "")
	if ids := bootableSnapshots(); !slices.Equal(ids, []int{1, 2, 3, 4}) {
		t.Fatal(ids)
	}
	if st, d := runBootSnapshots(nil); st != fail || !strings.Contains(d, "without the LiMDM agent: 2, 3 ") {
		t.Fatal(st, d)
	}
	write(filepath.Join(snapshotsDir, "2", "snapshot", agentInSnapshot), "")
	write(filepath.Join(snapshotsDir, "3", "snapshot", agentInSnapshot), "")
	if st, d := runBootSnapshots(nil); st != pass {
		t.Fatal(st, d)
	}
	write(mountInfo, "22 1 0:31 /@/.snapshots/3/snapshot / ro,relatime - btrfs /dev/mapper/system-root ro\n")
	if st, d := runBootSnapshots(nil); st != fail || !strings.Contains(d, "booted from /@/.snapshots/3/snapshot (read only)") {
		t.Fatal(st, d)
	}
	write(mountInfo, "22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n")
	if st, _ := runBootSnapshots(nil); st != na {
		t.Fatal(st)
	}
}

func TestDiagnosticsSUSE(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "memory.current"), []byte("40136704\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "memory.events"), []byte("low 0\nhigh 3\n"), 0o644)
	if s := cgroupMemory(dir); !strings.Contains(s, "memory.current: 40136704") || !strings.Contains(s, "memory.events: low 0, high 3") {
		t.Fatal(s)
	}
	log := "2026-12-01 14:16:36 <1> tw(1) [zypp] milestone\n2026-12-01 14:16:36 <2> tw(1) [zypp] routine\n2026-12-01 14:16:37 <3> tw(1) [zypp] Signature verification failed\n"
	if s := zypperLogErrors(log); s != "2026-12-01 14:16:37 <3> tw(1) [zypp] Signature verification failed" {
		t.Fatal(s)
	}
}
