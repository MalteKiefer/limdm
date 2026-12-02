package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestGDMProfileTarget(t *testing.T) {
	fedora := "user-db:user\nsystem-db:gdm\nsystem-db:local\nsystem-db:site\nsystem-db:distro\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n"
	noGDM := "user-db:user\nsystem-db:local\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n"
	for _, tc := range []struct {
		etc, vendor, want string
		remove            bool
	}{
		{"", fedora, "", false},                           // the vendor profile already reads system-db:gdm
		{gdmProfileMinimal, fedora, "", true},             // the old minimal copy shadowed it
		{"", "", gdmProfileMinimal, false},                // nothing shipped
		{gdmProfileMinimal, "", "", false},                // no vendor profile: keep it
		{gdmProfileMinimal, gdmProfileMinimal, "", false}, // same file: keep it
		{"", noGDM, "user-db:user\nsystem-db:gdm\nsystem-db:local\nfile-db:/usr/share/gdm/greeter-dconf-defaults\n", false},
		{"system-db:site\n", fedora, "system-db:gdm\nsystem-db:site\n", false},
	} {
		want, remove := gdmProfileTarget(tc.etc, tc.vendor)
		if want != tc.want || remove != tc.remove {
			t.Errorf("%q %q: %q %v", tc.etc, tc.vendor, want, remove)
		}
	}
}

func TestWeakSessionUmasks(t *testing.T) {
	proc := t.TempDir()
	for pid, p := range map[string][2]string{
		"10": {"Name:\tsystemd\nUmask:\t0022\nUid:\t1000\t1000\t1000\t1000\n", "/usr/lib/systemd/systemd\x00--user\x00"},
		"11": {"Name:\tbash\nUmask:\t0027\nUid:\t1001\t1001\t1001\t1001\n", "-bash\x00"},
		"12": {"Name:\tbash\nUmask:\t0022\nUid:\t1003\t1003\t1003\t1003\n", "-bash\x00"},      // login shell
		"13": {"Name:\tsystemd\nUmask:\t0022\nUid:\t42\t42\t42\t42\n", "systemd\x00"},         // gdm greeter account
		"14": {"Name:\tvim\nUmask:\t0002\nUid:\t1000\t1000\t1000\t1000\n", "vim\x00"},         // no session process
		"15": {"Name:\tsystemd\nUmask:\t0002\nUid:\t1002\t1002\t1002\t1002\n", "systemd\x00"}, // usergroups
	} {
		d := filepath.Join(proc, pid)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "status"), []byte(p[0]), 0o644)
		_ = os.WriteFile(filepath.Join(d, "cmdline"), []byte(p[1]), 0o644)
	}
	got := weakSessionUmasks(proc, 1000)
	if want := []string{"uid 1000 systemd 0022", "uid 1002 systemd 0002", "uid 1003 bash 0022"}; !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestSuExposure(t *testing.T) {
	if d := suExposure("!"); !strings.Contains(d, "root is locked") {
		t.Fatal(d)
	}
	if d := suExposure("$y$abc"); !strings.Contains(d, "root password") {
		t.Fatal(d)
	}
}

func TestWeakHashAccounts(t *testing.T) {
	shadow := [][]string{{"a", "$6$x"}, {"b", "$y$x"}, {"c", "$1$x"}, {"d", "$5$x"}, {"e", "!$1$x"}, {"f", "*"}, {"g", "$gy$x"}}
	if got := weakHashAccounts(shadow); !slices.Equal(got, []string{"c", "d"}) {
		t.Fatal(got)
	}
}

func TestNullokResult(t *testing.T) {
	sssd := "/etc/pam.d/sssd-shadowutils"
	for _, tc := range []struct {
		files        []string
		empty, asel  bool
		status, want string
	}{
		{[]string{sssd}, false, true, pass, "ignored"},
		{[]string{sssd}, true, false, fail, "pam_unix nullok in " + sssd},
		{[]string{"/etc/pam.d/system-auth", sssd}, false, true, fail, "(authselect enable-feature without-nullok); nullok in " + sssd + " ignored"},
		{nil, false, false, pass, ""},
	} {
		st, d := nullokResult(tc.files, tc.empty, tc.asel)
		if st != tc.status || !strings.Contains(d, tc.want) {
			t.Errorf("%v: %s %s", tc.files, st, d)
		}
	}
}

func TestPolkitGaps(t *testing.T) {
	rules := map[string]string{
		"/etc/polkit-1/rules.d/10-all.rules":    `polkit.addRule(function(action, subject) { if (subject.isInGroup("wheel")) return polkit.Result.YES; });`,
		"/etc/polkit-1/rules.d/20-units.rules":  `polkit.addRule(function(a, s) { if (a.id == "org.freedesktop.systemd1.manage-units") return polkit.Result.YES; });`,
		"/etc/polkit-1/rules.d/30-mount.rules":  `polkit.addRule(function(action, s) { if (action.id == "org.freedesktop.udisks2.filesystem-mount") return polkit.Result.YES; });`,
		"/etc/polkit-1/rules.d/49-compat.rules": `polkit.addRule(function(action, subject) { return polkit.spawn(["/usr/bin/pkla-check-authorization", action.id]); });`,
	}
	pkla := map[string]string{
		"/etc/polkit-1/localauthority/50-local.d/a.pkla": "[x]\nIdentity=unix-group:wheel\nAction=org.freedesktop.systemd1.*\nResultActive=yes\n",
		"/etc/polkit-1/localauthority/50-local.d/b.pkla": "[store]\nIdentity=unix-user:*\nAction=org.freedesktop.packagekit.package-remove\nResultAny=no\n[y]\nAction=*\nResultAny=auth_admin\n",
	}
	g := polkitGaps(rules, pkla, []string{"bob"})
	if len(g) != 4 || !strings.Contains(g[0], "10-all") || !strings.Contains(g[1], "20-units") || !strings.Contains(g[2], "a.pkla") || !strings.Contains(g[3], "bob") {
		t.Fatal(g)
	}
	if g := polkitGaps(nil, nil, nil); len(g) != 0 {
		t.Fatal(g)
	}
}

func TestBannerGaps(t *testing.T) {
	fedora := map[string]string{"/etc/issue": "\\S\nKernel \\r on \\m (\\l)\n", "/etc/issue.net": "\\S\nKernel \\r on \\m\n", "/etc/motd": ""}
	if g := bannerGaps(fedora, "fedora"); len(g) != 2 {
		t.Fatal(g)
	}
	ok := map[string]string{"/etc/issue": "Authorised use only.\n", "/etc/issue.net": "Authorised use only.\n"}
	if g := bannerGaps(ok, "fedora"); len(g) != 0 {
		t.Fatal(g)
	}
	if g := bannerGaps(map[string]string{"/etc/issue": "Welcome to Fedora\n"}, "fedora"); len(g) != 1 {
		t.Fatal(g)
	}
	if g := bannerGaps(map[string]string{}, "arch"); len(g) != 1 || g[0] != "/etc/issue is empty" {
		t.Fatal(g)
	}
	if sshBannerGap("none") == "" || sshBannerGap("/nonexistent/issue.net") != "" {
		t.Fatal("ssh banner")
	}
}

func TestIntegrityGaps(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nalias:x:0:0::/root:/bin/bash\nold:$1$abc:1001:1001::/home/old:/bin/sh\nlost:x:1002:4242::/home/lost:/bin/sh\nshd:x:1003:42::/:/sbin/nologin\n+@nis::::::\n"
	group := "root:x:0:\nold:x:1001:\nshadow:x:42:bob\nwheel:x:10:\nwheel:x:11:\nother:x:10:\n"
	got := integrityGaps(passwd, group)
	want := []string{"group shadow has members: bob", "old has no shadowed password", "lost has primary GID 4242, which is not in /etc/group",
		"shd has the shadow group as primary group", "duplicate UID 0 (root, alias)", "duplicate GID 10 (wheel, other)", "duplicate group name wheel (wheel, wheel)"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	if g := integrityGaps("root:x:0:0::/root:/bin/bash\n", "root:x:0:\n"); len(g) != 0 {
		t.Fatal(g)
	}
}

func TestHomeGaps(t *testing.T) {
	d := t.TempDir()
	good, open := filepath.Join(d, "good"), filepath.Join(d, "open")
	_ = os.Mkdir(good, 0o700)
	_ = os.Mkdir(open, 0o755)
	_ = os.Chmod(open, 0o755)
	uid := strconv.Itoa(os.Getuid())
	passwd := "a:x:" + uid + ":0::" + good + ":/bin/bash\nb:x:" + uid + ":0::" + open + ":/bin/bash\nc:x:" + uid + ":0::" + filepath.Join(d, "gone") +
		":/bin/bash\nsvc:x:" + uid + ":0::/nonexistent:/usr/sbin/nologin\n"
	shells := loginShells("# shells\n/bin/sh\n/bin/bash\n/usr/sbin/nologin\n")
	g := homeGaps(passwd, shells)
	if len(g) != 2 || !strings.Contains(g[0], "0755") || !strings.Contains(g[1], "home of c") {
		t.Fatal(g)
	}
}

func TestPwqualityGaps(t *testing.T) {
	limdm := "minlen = 14\nminclass = 3\nmaxrepeat = 3\ndictcheck = 1\nenforce_for_root\n"
	for _, tc := range []struct {
		conf []string
		pam  []string
		gaps int
	}{
		{[]string{limdm}, []string{"password requisite pam_pwquality.so"}, 0},
		{[]string{limdm}, []string{"password requisite pam_pwquality.so minlen=8 local_users_only"}, 1}, // the argument wins
		{[]string{limdm, "minclass = 1\ndictcheck = 0\n"}, nil, 2},                                      // the main file is read last
		{[]string{"minlen = 14\ndcredit=-1\nucredit=-1\nlcredit=-1\nmaxrepeat=2\nenforce_for_root\n"}, nil, 0},
		{[]string{"minlen = 14\n"}, nil, 3},
		{nil, nil, 4},
	} {
		if g := pwqualityGaps(pwqualitySettings(tc.conf, tc.pam)); len(g) != tc.gaps {
			t.Errorf("%q %q: %v", tc.conf, tc.pam, g)
		}
	}
}
