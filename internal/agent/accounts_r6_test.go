package agent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestChpasswdVerified(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changes []bool // whether each run changes the hash
		runs    int
		err     bool
	}{
		{"pam sets it", []bool{true}, 1, false},
		{"void pam_permit", []bool{false, true}, 2, false},
		{"nothing changes", []bool{false, false}, 2, true},
	} {
		hash, runs := "!", 0
		var args [][]string
		err := chpasswdVerified("u", func(string) string { return hash }, func(a ...string) (string, error) {
			args = append(args, a)
			if tc.changes[runs] {
				hash = "$6$x"
			}
			runs++
			return "", nil
		})
		if runs != tc.runs || (err != nil) != tc.err {
			t.Errorf("%s: runs %d err %v", tc.name, runs, err)
		}
		if runs == 2 && strings.Join(args[1], " ") != "-c SHA512" {
			t.Errorf("%s: fallback args %v", tc.name, args[1])
		}
	}
	err := chpasswdVerified("u", func(string) string { return "!" }, func(...string) (string, error) {
		return "bad\n", errors.New("exit 1")
	})
	if err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatal(err)
	}
}

// pamDir writes PAM service files into a temp dir used as pamStackDirs.
func pamDir(t *testing.T, files map[string]string) string {
	d := t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := pamStackDirs
	pamStackDirs = []string{d}
	t.Cleanup(func() { pamStackDirs = old })
	return d
}

const voidSystemAuth = `auth      required  pam_unix.so     try_first_pass nullok
account   required  pam_unix.so
password   required   pam_pwquality.so retry=3
password  required  pam_unix.so     try_first_pass nullok sha512 shadow
session   optional  pam_umask.so    usergroups
`

func TestPamExpand(t *testing.T) {
	files := map[string]string{
		"system-auth":  voidSystemAuth,
		"system-login": "auth required pam_shells.so\nauth include system-auth\n# auth include nothing\npassword include system-auth\n",
		"login":        "auth requisite pam_nologin.so\nauth include system-login\naccount include system-auth\n",
		"loop":         "auth include loop\n",
		"debian":       "@include system-auth\n",
	}
	read := func(n string) string { return files[n] }
	got := strings.Join(pamExpand(read, "login", "", 0), "|")
	want := "auth requisite pam_nologin.so|auth required pam_shells.so|auth      required  pam_unix.so     try_first_pass nullok|account   required  pam_unix.so"
	if got != want {
		t.Fatalf("got %q", got)
	}
	if n := len(pamExpand(read, "loop", "", 0)); n != 0 {
		t.Fatal(n)
	}
	if n := len(pamExpand(read, "debian", "", 0)); n != 5 {
		t.Fatal(n)
	}
}

func TestRunSuRestrictedSuL(t *testing.T) {
	wheel := "auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid\nauth required pam_unix.so\n"
	open := "auth sufficient pam_rootok.so\nauth required pam_unix.so\n"
	for _, tc := range []struct {
		files  map[string]string
		status string
	}{
		{map[string]string{"su": wheel, "su-l": open}, fail},
		{map[string]string{"su": wheel, "su-l": wheel}, pass},
		{map[string]string{"su": wheel, "su-l": "auth include su\n"}, pass}, // Debian style
		{map[string]string{"su": wheel}, pass},
		{map[string]string{"other": open}, na},
	} {
		d := pamDir(t, tc.files)
		st, detail := runSuRestricted(nil)
		if st != tc.status || st == fail && !strings.Contains(detail, filepath.Join(d, "su-l")) {
			t.Errorf("%v: %s %s", tc.files, st, detail)
		}
	}
}

func TestPasswdHasPWQuality(t *testing.T) {
	pamDir(t, map[string]string{"system-auth": voidSystemAuth, "passwd": "password required pam_unix.so sha512 shadow nullok\n"})
	if passwdHasPWQuality() {
		t.Fatal("void passwd has no pwquality")
	}
	pamDir(t, map[string]string{"system-auth": voidSystemAuth, "passwd": "password include system-auth\n"})
	if !passwdHasPWQuality() {
		t.Fatal("included")
	}
}

func TestFaillockStackGap(t *testing.T) {
	ok := "auth required pam_faillock.so preauth\nauth [success=1 default=bad] pam_unix.so\nauth [default=die] pam_faillock.so authfail\naccount required pam_faillock.so\n"
	for in, want := range map[string]string{
		ok:                              "",
		"auth required pam_rootok.so\n": "",
		"auth required pam_unix.so\n":   "auth pam_faillock.so preauth before pam_unix, auth pam_faillock.so authfail after pam_unix, account pam_faillock.so",
		"account required pam_faillock.so\nauth required pam_unix.so\n":                                                                                "auth pam_faillock.so preauth before pam_unix, auth pam_faillock.so authfail after pam_unix",
		"auth required pam_unix.so\nauth required pam_faillock.so preauth\nauth required pam_faillock.so authfail\naccount required pam_faillock.so\n": "auth pam_faillock.so preauth before pam_unix",
	} {
		if got := faillockStackGap(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestPamUmaskGaps(t *testing.T) {
	for _, tc := range []struct {
		defs, pam string
		gaps      int
	}{
		{"UMASK 027\nUSERGROUPS_ENAB no", "session optional pam_umask.so", 0},
		{"UMASK 027\nUSERGROUPS_ENAB yes", "session optional pam_umask.so silent", 0},     // pam_umask ignores USERGROUPS_ENAB (Fedora 45)
		{"UMASK 027\nUSERGROUPS_ENAB no", "session optional pam_umask.so usergroups", 1},  // 007
		{"UMASK 027\nUSERGROUPS_ENAB yes", "session optional pam_umask.so umask=077", 0},  // explicit umask turns off login.defs usergroups
		{"UMASK 077", "session optional pam_umask.so usergroups umask=022", 1},            // su on Void
		{"UMASK 077\nUSERGROUPS_ENAB yes", "session optional pam_umask.so usergroups", 1}, // 077 becomes 007
		{"UMASK 027", "# session optional pam_umask.so umask=000\nauth optional pam_umask.so umask=000", 0},
	} {
		if g := pamUmaskGaps(loginDefs(tc.defs), map[string]string{"/etc/pam.d/x": tc.pam}); len(g) != tc.gaps {
			t.Errorf("%q %q: %v", tc.defs, tc.pam, g)
		}
	}
}

func TestAccountAgingGaps(t *testing.T) {
	shadow := [][]string{
		strings.Split("root:$6$a:20000:0:99999:7:::", ":"),
		strings.Split("ok:$6$b:20000:1:365:7:30::", ":"),
		strings.Split("locked:!:20000:0:99999:7:::", ":"),
		strings.Split("nopw:*:20000:0:99999:7:::", ":"),
		strings.Split("short:$6$c", ":"),
		strings.Split("anaconda:$y$d::1:365:7:30::", ":"), // Fedora installer: aging off
		strings.Split("future:$y$e:30000:1:365:7:30::", ":"),
	}
	g := accountAgingGaps(shadow, 20500)
	want := []string{"root (max 99999, min 0, inactive unset)", "anaconda (last change never set, aging off)", "future (last change 30000 in the future)"}
	if !slices.Equal(g, want) {
		t.Fatal(g)
	}
	if v := useraddInactive("GROUP=100\nINACTIVE=-1\n"); v != "-1" {
		t.Fatal(v)
	}
}

func TestHashGaps(t *testing.T) {
	pam := map[string]string{"/etc/pam.d/a": "password required pam_unix.so sha512\n", "/etc/pam.d/b": "password sufficient pam_unix.so md5 shadow\nauth required pam_unix.so md5\n"}
	if g := hashGaps(loginDefs("ENCRYPT_METHOD YESCRYPT"), nil, pam); len(g) != 1 || g[0] != "pam_unix md5 in /etc/pam.d/b" {
		t.Fatal(g)
	}
	pam = map[string]string{"/etc/pam.d/c": "password sufficient pam_unix.so sha256 shadow\npassword sufficient pam_unix.so gost_yescrypt\n"}
	if g := hashGaps(loginDefs("ENCRYPT_METHOD YESCRYPT"), nil, pam); len(g) != 1 || g[0] != "pam_unix sha256 in /etc/pam.d/c" {
		t.Fatal(g)
	}
	if g := hashGaps(loginDefs("ENCRYPT_METHOD SHA512"), nil, map[string]string{}); len(g) != 0 {
		t.Fatal(g)
	}
	if g := hashGaps(loginDefs(""), []string{"/etc/login.defs"}, nil); len(g) != 1 || !strings.Contains(g[0], "unset in /etc/login.defs") {
		t.Fatal(g)
	}
}

func TestShellProfilesBashrcD(t *testing.T) {
	root := t.TempDir()
	old := confRoot
	confRoot = root
	t.Cleanup(func() { confRoot = old })
	writeConf(t, root, map[string]string{"/etc/bash/bashrc": "x", "/etc/bash/bashrc.d/a.sh": "umask 002\n", "/etc/bash/bashrc.d/b.txt": ""})
	got := strings.Join(shellProfiles(), " ")
	if !strings.Contains(got, root+"/etc/bash/bashrc ") || !strings.Contains(got, "bashrc.d/a.sh") || strings.Contains(got, "b.txt") {
		t.Fatal(got)
	}
	if g := tmoutGaps(map[string]string{"x": bashrcTmout}); len(g) != 1 {
		t.Fatal("the guarded bashrc drop-in must not count as a TMOUT setting on its own", g)
	}
}
