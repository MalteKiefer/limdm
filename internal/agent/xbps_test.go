package agent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Outputs recorded on Void Linux (glibc, x86_64, XBPS 0.60.7).
const (
	voidOSRelease = "NAME=\"Void\"\nID=\"void\"\nPRETTY_NAME=\"Void Linux\"\nHOME_URL=\"https://voidlinux.org/\"\n"
	voidQueryL    = `ii AppStream-1.1.2_1                         Tools and libraries to work with AppStream metadata
ii NetworkManager-1.58.1_2                   Network Management daemon
ii linux-firmware-amd-20260810_1             Binary firmware blobs for the Linux kernel - AMD CPU/GPU microcode
ii linux6.18-6.18.66_1                       Linux kernel and modules (6.18 series)
ii aalib-1.4rc5_3                            Portable ASCII art GFX library
`
	voidArchs = "AppStream-1.1.2_1: x86_64\nNetworkManager-1.58.1_2: x86_64\nlinux-firmware-amd-20260810_1: noarch\n"
	// xbps-install -Mun lists updates; -Mn of new packages lists installs
	voidPending = `Package 'xbps' is up to date.
nano-9.2_1 install x86_64 https://repo-fi.voidlinux.org/current 3050574 743717
firefox-162.0_1 update x86_64 https://repo-fi.voidlinux.org/current 260000000 70000000
mullvad-vpn-2026.7_1 update x86_64 https://void.creations.works 400152968 126032980
`
	voidRemove      = "mullvad-vpn-2026.6_1 remove x86_64 https://void.creations.works 400152968 126032980\n"
	voidRemoveBreak = "NetworkManager-1.58.1_2 in transaction breaks installed pkg `libnma-1.10.6_1'\nERROR: Transaction aborted due to unresolved dependencies.\n"
	voidNotInstall  = "Package `vlock' is not currently installed.\n"
)

func TestVoidDetection(t *testing.T) {
	old := unameMachine
	unameMachine = func() string { return "armv7l" }
	t.Cleanup(func() { unameMachine = old })
	for osr, want := range map[string]string{
		voidOSRelease:                     "void",
		"ID=void\nPRETTY_NAME=Void Linux": "void", // musl images have the same os-release
		"ID=voidish":                      "",
	} {
		if got := familyOf(parseOSRelease(osr)); got != want {
			t.Errorf("%q: %q", osr, got)
		}
	}
	if v := osVersion(parseOSRelease(voidOSRelease), "DISTRIB_ID=void\n"); v != "" {
		t.Fatalf("void has no version of its own: %q", v)
	}
	for _, c := range []struct {
		goarch string
		musl   bool
		want   string
	}{{"amd64", false, "x86_64"}, {"amd64", true, "x86_64-musl"}, {"arm64", false, "aarch64"}, {"arm64", true, "aarch64-musl"},
		{"386", false, "i686"}, {"arm", false, "armv7l"}, {"arm", true, "armv7l-musl"}} {
		if got := xbpsArchOf(c.goarch, c.musl); got != c.want {
			t.Errorf("%s %v: %s", c.goarch, c.musl, got)
		}
	}
}

func TestXbpsInventory(t *testing.T) {
	pkgs, err := parseXbpsList(voidQueryL, nil)
	if err != nil || len(pkgs) != 5 {
		t.Fatalf("%v %+v", err, pkgs)
	}
	want := []api.Package{{Name: "AppStream", Version: "1.1.2_1"}, {Name: "NetworkManager", Version: "1.58.1_2"},
		{Name: "linux-firmware-amd", Version: "20260810_1"}, {Name: "linux6.18", Version: "6.18.66_1"}, {Name: "aalib", Version: "1.4rc5_3"}}
	if !slices.Equal(pkgs, want) {
		t.Fatalf("%+v", pkgs)
	}
	archs := parseXbpsArchs(voidArchs)
	if archs["NetworkManager-1.58.1_2"] != "x86_64" || archs["linux-firmware-amd-20260810_1"] != "noarch" {
		t.Fatalf("%v", archs)
	}
	if _, err := parseXbpsList("", errors.New("exit 1")); err == nil {
		t.Fatal("error lost")
	}
	if n, v := splitPkgver("vim"); n != "vim" || v != "" {
		t.Fatalf("bare name: %s %s", n, v)
	}
}

func TestXbpsPendingAndRemovals(t *testing.T) {
	list := parseXbpsPending(voidPending)
	if len(list) != 2 || list[0].Name != "firefox" || list[0].Candidate != "162.0_1" || list[0].Source != api.SourceOSAll ||
		list[1].Origin != "https://void.creations.works" {
		t.Fatalf("%+v", list)
	}
	h := &host{family: "void"}
	h.markRolling(list)
	if !list[0].Security || !list[1].Security {
		t.Fatal("rolling: every update counts as a security update")
	}
	if got := simRemovals("void", voidRemove); !slices.Equal(got, []string{"mullvad-vpn"}) {
		t.Fatalf("%v", got)
	}
	for _, out := range []string{voidRemoveBreak, voidNotInstall} {
		if got := simRemovals("void", out); len(got) != 0 {
			t.Fatalf("%q: %v", out, got)
		}
	}
	// xbps-remove refuses dependents instead of taking them: the failed simulation refuses
	fakeRemoveSim(t, map[string]string{"void": voidRemoveBreak}, errors.New("exit 1"))
	if _, err := h.removeGuard([]string{"NetworkManager"}, nil); err == nil || !strings.Contains(err.Error(), "breaks installed pkg") {
		t.Fatalf("%v", err)
	}
	fakeRemoveSim(t, map[string]string{"void": voidRemove + "libfoo-1.0_1 remove x86_64 https://repo-fi.voidlinux.org/current 1 1\n"}, nil)
	var ar *alsoRemoves
	if _, err := h.removeGuard([]string{"mullvad-vpn"}, nil); !errors.As(err, &ar) || strings.Join(ar.More, " ") != "libfoo" {
		t.Fatalf("%v", err)
	}
	if more, err := h.removeGuard([]string{"mullvad-vpn"}, []string{"libfoo"}); err != nil || strings.Join(more, " ") != "libfoo" {
		t.Fatalf("%v %v", more, err)
	}
}

func TestXbpsTransactionAndProtection(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want bool
	}{
		{"xbps-install", []string{"-Sy", "--", "chrony"}, true},
		{"xbps-install", []string{"-yu"}, true},
		{"xbps-install", []string{"-Mun"}, false},
		{"xbps-remove", []string{"-y", "--", "nano"}, true},
		{"xbps-remove", []string{"-n", "--", "nano"}, false},
		{"xbps-remove", []string{"-yOo"}, true},
		{"xbps-query", []string{"-l"}, false},
	} {
		if got := pkgTransaction(c.name, c.args); got != c.want {
			t.Errorf("%s %v: %v", c.name, c.args, got)
		}
	}
	for _, n := range []string{"xbps", "base-system", "runit-void", "socklog-void", "linux6.18", "linux",
		"musl", "busybox", "apk-tools", "alpine-base", "zypper", "libzypp", "kernel-default", "kernel-default-base", "kernel-longterm",
		"grub2", "grub2-x86_64-efi", "shim", "linux-image-6.8.0-45-generic", "linux-image-amd64", "systemd-sysv", "init", "base-files", "libc-bin", "filesystem", "base"} {
		if !protectedPackage(n) {
			t.Errorf("%s not protected", n)
		}
	}
	for _, n := range []string{"linux6.18-headers", "linux-firmware-amd", "nano", "grub2theme", "kernel-firmware", "base-devel", "initscripts"} {
		if protectedPackage(n) {
			t.Errorf("%s protected", n)
		}
	}
}

func TestXbpsLock(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "lock")
	if err := waitXbpsLock(lock, 0); err != nil {
		t.Fatalf("no lock file: %v", err)
	}
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, held := xbpsLockHeld(lock); held {
		t.Fatal("free lock reported held")
	}
	f, err := os.Open(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	old := xbpsLockSleep
	xbpsLockSleep = time.Millisecond
	defer func() { xbpsLockSleep = old }()
	if err := waitXbpsLock(lock, 5*time.Millisecond); err == nil || !strings.Contains(err.Error(), "locked by") {
		t.Fatalf("held lock: %v", err)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if err := waitXbpsLock(lock, 0); err != nil {
		t.Fatalf("released lock: %v", err)
	}
	locks := "1: FLOCK  ADVISORY  WRITE 4321 00:1f:777 0 EOF\n1: -> FLOCK  ADVISORY  WRITE 999 00:1f:5678 0 EOF\n2: FLOCK  ADVISORY  WRITE 1234 00:1f:5678 0 EOF\n"
	if got := flockHolder(locks, 5678); got != "1234" {
		t.Fatalf("holder %q", got)
	}
}

// voidRepoDown is xbps-install -S and -un without DNS: both exit 0.
const voidRepoDown = `[*] Updating repository ` + "`" + `https://void.creations.works/x86_64-repodata' ...
ERROR: [reposync] failed to fetch file ` + "`" + `https://void.creations.works/x86_64-repodata': Transient resolver failure
[*] Updating repository ` + "`" + `https://repo-fi.voidlinux.org/current/x86_64-repodata' ...
ERROR: [reposync] failed to fetch file ` + "`" + `https://repo-fi.voidlinux.org/current/x86_64-repodata': Transient resolver failure
ERROR: failed to open repository: https://void.creations.works: Input/output error
ERROR: failed to open repository: https://repo-fi.voidlinux.org/current: Input/output error
`

func TestXbpsRepoCheck(t *testing.T) {
	repos := []api.Repo{
		{URL: "https://void.creations.works/", Enabled: true},
		{URL: "https://repo-fi.voidlinux.org/current", Enabled: true},
		{URL: "https://repo-fi.voidlinux.org/current/nonfree", Enabled: false},
	}
	if w, err := xbpsRepoCheck(voidRepoDown, repos); err == nil || w != "" || !strings.Contains(err.Error(), "Input/output error") {
		t.Fatalf("no repository usable: %q %v", w, err)
	}
	if len(parseXbpsPending(voidRepoDown)) != 0 {
		t.Fatal("error lines are no updates")
	}
	one := "ERROR: failed to open repository: https://void.creations.works: Input/output error\n" + voidPending
	if w, err := xbpsRepoCheck(one, repos); err != nil || !strings.Contains(w, "void.creations.works") {
		t.Fatalf("one of two down: %q %v", w, err)
	}
	if w, err := xbpsRepoCheck(voidPending, repos); err != nil || w != "" {
		t.Fatalf("all fine: %q %v", w, err)
	}
	if _, err := xbpsRepoCheck("", repos[2:]); err == nil {
		t.Fatal("every repository switched off")
	}
}

func TestVkpurgeVictims(t *testing.T) {
	for in, want := range map[string][]string{
		"":                                  nil,
		"6.18.60_1\n":                       nil,
		"6.18.58_1\n6.18.60_1\n6.18.62_1\n": {"6.18.58_1", "6.18.60_1"},
	} {
		if got := vkpurgeVictims(in); !slices.Equal(got, want) {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestXbpsRepos(t *testing.T) {
	dir := t.TempDir()
	etc, share := filepath.Join(dir, "etc"), filepath.Join(dir, "share")
	for _, f := range []struct{ path, content string }{
		{filepath.Join(share, "00-repository-main.conf"), "repository=https://repo-default.voidlinux.org/current\n"},
		{filepath.Join(share, "xbps.conf"), "# Configuration file for XBPS.\n#repository=http://foo.example.org/dir\n"},
		{filepath.Join(etc, "00-repository-main.conf"), "repository=https://repo-fi.voidlinux.org/current\n"},
		{filepath.Join(etc, "00-creations.conf"), "repository=https://void.creations.works\n"},
		{filepath.Join(etc, "10-local.conf"), "repository=/hostdir/binpkgs\n" + disabledLine + "repository=https://old.example.org\n"},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, []byte(f.content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := xbpsConfFiles(etc, share)
	want := []string{filepath.Join(etc, "00-creations.conf"), filepath.Join(etc, "00-repository-main.conf"), filepath.Join(etc, "10-local.conf"), filepath.Join(share, "xbps.conf")}
	if !slices.Equal(files, want) {
		t.Fatalf("an /etc file masks /usr/share: %v", files)
	}
	var repos []api.Repo
	for _, f := range files {
		repos = append(repos, parseXbpsRepos(readFile(f), f)...)
	}
	if len(repos) != 4 {
		t.Fatalf("%+v", repos)
	}
	if r := repos[1]; r.URL != "https://repo-fi.voidlinux.org/current" || r.Check != "global" || !r.Enabled || r.Type != "xbps" {
		t.Fatalf("%+v", r)
	}
	if r := repos[2]; r.URL != "/hostdir/binpkgs" || r.Check != "none" || r.Signed {
		t.Fatalf("local repositories are unsigned: %+v", r)
	}
	if r := repos[3]; r.Enabled || r.URL != "https://old.example.org" {
		t.Fatalf("switched off by LiMDM: %+v", r)
	}
	if got := parseXbpsHolds("vim-9.2.1031_1\nfirefox-161.0_1\n"); !slices.Equal(got, []string{"vim", "firefox"}) {
		t.Fatalf("%v", got)
	}
}

func TestXbpsRebootRequired(t *testing.T) {
	dir := t.TempDir()
	mods, db := filepath.Join(dir, "modules"), filepath.Join(dir, "db")
	mk := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk(filepath.Join(mods, "6.18.66_1", "modules.dep"))
	mk(filepath.Join(db, ".glibc-files.plist"))
	boot := time.Now().Add(time.Hour)
	upd := func(string) bool { return true }
	if xbpsRebootRequired(mods, db, "6.18.66_1", boot, upd) {
		t.Fatal("nothing new since boot")
	}
	mk(filepath.Join(mods, "6.12.40_1", "modules.dep")) // an older series stays installed
	if xbpsRebootRequired(mods, db, "6.18.66_1", boot, upd) {
		t.Fatal("an older kernel needs no reboot")
	}
	if err := os.MkdirAll(filepath.Join(mods, "6.19.2_1"), 0o755); err != nil { // leftovers without modules
		t.Fatal(err)
	}
	if xbpsRebootRequired(mods, db, "6.18.66_1", boot, upd) {
		t.Fatal("a module directory without modules.dep is no kernel")
	}
	mk(filepath.Join(mods, "6.18.67_1", "modules.dep"))
	if !xbpsRebootRequired(mods, db, "6.18.66_1", boot, upd) {
		t.Fatal("a newer kernel was installed")
	}
	if !xbpsRebootRequired(filepath.Join(dir, "none"), db, "6.18.66_1", time.Now().Add(-time.Hour), upd) {
		t.Fatal("glibc upgraded after boot")
	}
	mk(filepath.Join(db, ".dbus-files.plist"))
	if xbpsRebootRequired(filepath.Join(dir, "none"), db, "6.18.66_1", time.Now().Add(-time.Hour), func(p string) bool { return p != "dbus" && p != "glibc" }) {
		t.Fatal("dbus first installed after boot replaced nothing running")
	}
}

func TestXbpsSigners(t *testing.T) {
	out := `   60 https://void.creations.works (RSA signed)
      Signed-by: Creations Void Repo
      4096 43:ed:c6:1d:23:20:2b:75:11:24:2e:cf:1a:0b:25:f8
14793 https://repo-fi.voidlinux.org/current (RSA signed)
      Signed-by: Void Linux
      4096 60:ae:0c:d6:f0:95:17:80:bc:93:46:7a:89:af:a3:2d
   -1 https://old.example.org/ (RSA maybe-signed)
`
	m := parseXbpsSigners(out)
	if len(m) != 2 || m["https://void.creations.works"] != "43:ed:c6:1d:23:20:2b:75:11:24:2e:cf:1a:0b:25:f8" || m["https://repo-fi.voidlinux.org/current"] != "60:ae:0c:d6:f0:95:17:80:bc:93:46:7a:89:af:a3:2d" {
		t.Fatalf("%v", m)
	}
	dir := t.TempDir()
	for _, fp := range []string{"43:ed:c6:1d:23:20:2b:75:11:24:2e:cf:1a:0b:25:f8", "60:ae:0c:d6:f0:95:17:80:bc:93:46:7a:89:af:a3:2d", "3d:b9:c0:50:41:a7:68:4c:2e:2c:a9:a2:5a:04:b7:3f"} {
		if err := os.WriteFile(filepath.Join(dir, fp+".plist"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := xbpsUnusedKeys(dir, m); !slices.Equal(got, []string{"3d:b9:c0:50:41:a7:68:4c:2e:2c:a9:a2:5a:04:b7:3f"}) {
		t.Fatalf("%v", got)
	}
}

func TestVoidCatalogNames(t *testing.T) {
	for _, c := range []struct {
		src  api.AppSource
		want []string
	}{
		{api.AppSource{Debian: "obs-studio", Fedora: "obs-studio"}, []string{"obs"}},
		{api.AppSource{Debian: "wireshark", Fedora: "wireshark"}, []string{"wireshark-qt"}},
		{api.AppSource{Debian: "telegram-desktop"}, []string{"telegram-desktop"}},
		{api.AppSource{Debian: "some-debian-only"}, nil},
		{api.AppSource{Debian: "netbird netbird-ui", Fedora: "netbird netbird-ui", Repos: []api.Repository{{Family: "fedora"}}}, nil},
		{api.AppSource{Fedora: "tailscale"}, []string{"tailscale"}},
	} {
		if got := familyPackages(c.src, "void"); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v", c.src, got)
		}
	}
}

func TestXbpsRepoDisable(t *testing.T) {
	in := "# main\nrepository=https://repo-default.voidlinux.org/current\narchitecture=x86_64\nignorepkg=sudo\n"
	got := disableRepoContent("00-repository-main.conf", in)
	want := disabledMark + "# main\n" + disabledLine + "repository=https://repo-default.voidlinux.org/current\narchitecture=x86_64\nignorepkg=sudo\n"
	if got != want {
		t.Fatalf("only repository lines go:\n%s", got)
	}
	if r := parseXbpsRepos(got, "f"); len(r) != 1 || r[0].Enabled {
		t.Fatalf("%+v", r)
	}
}

func TestVoidFamilyTables(t *testing.T) {
	for cmd, want := range map[string]string{"ip": "iproute2", "gpg": "gnupg", "sysctl": "procps-ng", "auditctl": "audit", "nft": "nftables",
		"/usr/share/gnome-shell/extensions/*appindicator*/metadata.json": ""} {
		for _, d := range dependencies {
			if d.cmd == cmd && d.pkg("void") != want {
				t.Errorf("%s: %q", cmd, d.pkg("void"))
			}
		}
	}
	if pwqualityStack["void"] != "/etc/pam.d/system-auth" || pwqualityPkg["void"] != "libpwquality" {
		t.Fatal("pwquality")
	}
	if !(&host{family: "void"}).noOsquery() || (&host{family: "debian"}).noOsquery() {
		t.Fatal("osquery")
	}
	if artifactFits("rpm", "void") || artifactFits("deb", "void") {
		t.Fatal("no foreign packages on Void")
	}
}
