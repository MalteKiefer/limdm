package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Interfaces that existed before the hardening keep their own redirect
// values; the kernel ORs them with "all", so they count.
func TestSysctlPerIface(t *testing.T) {
	old := procSys
	defer func() { procSys = old }()
	procSys = t.TempDir()
	set := func(iface, v string) {
		d := filepath.Join(procSys, "net/ipv4/conf", iface)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "accept_redirects"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []string{"all", "default", "lo", "eth0.10"} {
		set(i, "0")
	}
	set("wlan0", "1")
	kv := map[string]string{"net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.default.accept_redirects": "0"}
	st, detail := runSysctl(kv)
	if st != fail || !strings.Contains(detail, "net.ipv4.conf.wlan0.accept_redirects=1") {
		t.Fatalf("%s %s", st, detail)
	}
	if s := ifaceSettings("net.ipv4.conf.all.accept_redirects"); !slices.ContainsFunc(s, func(x ifaceSetting) bool { return x.key == "net.ipv4.conf.eth0/10.accept_redirects" }) {
		t.Fatalf("VLAN interface key: %v", s)
	}
	set("wlan0", "0")
	if st, detail := runSysctl(kv); st != pass {
		t.Fatalf("%s %s", st, detail)
	}
	// log_martians is not a per interface key: all=1 is enough
	if sysctlPerIface["net.ipv4.conf.all.log_martians"] {
		t.Fatal("log_martians is ORed, the interface value does not lower it")
	}
}

func TestSSHValueOKBounds(t *testing.T) {
	for _, c := range []struct {
		got, want string
		ok        bool
	}{
		{"10:30:60", "<=10:30:60", true},
		{"10:30:100", "<=10:30:60", false},
		{"5:20:30", "<=10:30:60", true},
		{"10", "<=10:30:60", false},
		{"10", "<=10", true},
		{"0", "<=10", false},
	} {
		if sshValueOK(c.got, c.want) != c.ok {
			t.Errorf("%s against %s", c.got, c.want)
		}
	}
	if sshWanted("<=10:30:60") != "10:30:60" {
		t.Fatal(sshWanted("<=10:30:60"))
	}
}

func TestCoreHardLimit(t *testing.T) {
	for _, c := range []struct {
		confs []string
		want  string
	}{
		{nil, ""},
		{[]string{"# * hard core 0\n"}, ""},
		{[]string{"*  hard  core  0\n"}, "0"},
		{[]string{"* - core 0\n"}, "0"},
		{[]string{"* hard core 0\n", "* hard core unlimited\n"}, "unlimited"},
		{[]string{"anna hard core unlimited\n", "* hard core 0\n"}, "0"},
	} {
		if got := coreHardLimit(c.confs); got != c.want {
			t.Errorf("%q: got %q", c.confs, got)
		}
	}
}

func TestSudoAuthIssues(t *testing.T) {
	for _, c := range []struct {
		files map[string]string
		bad   int
	}{
		{map[string]string{"/etc/sudoers": "Defaults env_reset\n"}, 0},
		{map[string]string{"/etc/sudoers": "Defaults !authenticate\n"}, 1},
		{map[string]string{"/etc/sudoers": "# Defaults !authenticate\n"}, 0},
		{map[string]string{"/etc/sudoers": "Defaults timestamp_timeout=30\n"}, 1},
		{map[string]string{"/etc/sudoers": "Defaults timestamp_timeout=30\n", "/etc/sudoers.d/x": "Defaults timestamp_timeout=5\n"}, 0},
		{map[string]string{"/etc/sudoers": "Defaults timestamp_timeout=-1\n"}, 1},
	} {
		if got := sudoAuthIssues(c.files); len(got) != c.bad {
			t.Errorf("%v: %v", c.files, got)
		}
	}
	for s, want := range map[string]bool{
		"p37 ALL=(ALL) NOPASSWD: ALL\n":     true,
		"%wheel ALL=(ALL:ALL) NOPASSWD:ALL": true,
		"# %wheel ALL=(ALL) NOPASSWD: ALL":  false,
		"%wheel ALL=(ALL:ALL) ALL\n":        false,
	} {
		if sudoNopasswd.MatchString(s) != want {
			t.Errorf("%q", s)
		}
	}
}

// A commented pam_pwquality line neither passes the check nor blocks the insert.
func TestPamLinesIgnoreComments(t *testing.T) {
	stack := "#password required pam_pwquality.so\npassword required pam_unix.so try_first_pass nullok shadow\n"
	if len(pamLines(stack, "pam_pwquality.so")) != 0 {
		t.Fatal("comment counted")
	}
	if got, err := insertPWQuality(stack); err != nil || len(pamLines(got, "pam_pwquality.so")) != 1 {
		t.Fatalf("%v %q", err, got)
	}
	if l := pamLines("auth [success=1 default=ignore] /usr/lib/security/pam_unix.so nullok\n", "pam_unix.so"); len(l) != 1 {
		t.Fatal(l)
	}
}

func TestTmpMountGaps(t *testing.T) {
	good := "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n"
	if g := tmpMountGaps(good); len(g) != 0 {
		t.Fatal(g)
	}
	pine := "tmpfs /tmp tmpfs rw,noatime,inode64,huge=advise 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64 0 0\n"
	if g := tmpMountGaps(pine); len(g) != 2 || !strings.Contains(g[0], "nodev, nosuid, noexec") || !strings.Contains(g[1], "/dev/shm without noexec") {
		t.Fatal(g)
	}
	if g := tmpMountGaps("tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n"); len(g) != 1 || !strings.Contains(g[0], "/tmp is not a separate mount") {
		t.Fatal(g)
	}
}

func TestWeakKDF(t *testing.T) {
	for dump, want := range map[string]string{
		"LUKS header information for /dev/nvme0n1p2\n\nVersion:       \t1\nCipher name:   \taes\n":              "LUKS1 (PBKDF2)",
		"Version:       \t2\nKeyslots:\n  0: luks2\n\tPBKDF:      argon2id\n":                                   "",
		"Version:       \t2\nKeyslots:\n  0: luks2\n\tPBKDF:      argon2id\n  1: luks2\n\tPBKDF:      pbkdf2\n": "PBKDF2 key slot",
		// a TPM2 token slot is random, its PBKDF2 is no gap; the digest is not a key slot
		"Version:       \t2\nKeyslots:\n  0: luks2\n\tPBKDF:      argon2id\n  1: luks2\n\tPBKDF:      pbkdf2\nTokens:\n  0: systemd-tpm2\n\ttpm2-pcrs:  7\n\tKeyslot:    1\nDigests:\n  0: pbkdf2\n\tHash:       sha256\n": "",
		"Version:       \t2\nKeyslots:\n  1: luks2\n\tPBKDF:      pbkdf2\n  2: luks2\n\tPBKDF:      pbkdf2\nTokens:\n  0: systemd-fido2\n\tKeyslot:    1\n":                                                                "PBKDF2 key slot",
		"Version:       \t2\nKeyslots:\n  1: luks2\n\tPBKDF:      pbkdf2\nTokens:\n  0: luks2-keyring\n\tKeyslot:    1\n":                                                                                                  "PBKDF2 key slot",
	} {
		if got := weakKDF(dump); got != want {
			t.Errorf("%q: got %q", dump, got)
		}
	}
}

func TestRenderAuditRules(t *testing.T) {
	none := func(string) bool { return false }
	amd, keys := renderAuditRules("amd64", none)
	arm, _ := renderAuditRules("arm64", none)
	if !strings.HasPrefix(amd, managedHeader+"-b 8192\n") || strings.Contains(amd, "-e 2") {
		t.Fatal("backlog first, immutable mode in its own last file")
	}
	if !strings.Contains(amd, "arch=b32") || strings.Contains(arm, "arch=b32") || strings.Contains(arm, "-S creat,open ") {
		t.Fatal("32 bit ABI and legacy syscalls belong to x86_64 only")
	}
	for _, k := range []string{"scope", "identity", "user_emulation", "access", "perm_mod", "mounts", "delete", "time-change", "kernel_modules"} {
		if !slices.Contains(keys, k) {
			t.Errorf("key %s missing", k)
		}
	}
	if strings.Contains(amd, "/etc/netplan") {
		t.Fatal("a path rule without the path")
	}
	loaded := "-w /etc/passwd -p wa -k identity\n-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=-1 -F key=mounts\n"
	if miss := auditKeysMissing(loaded, []string{"identity", "mounts", "delete", "access"}); !slices.Equal(miss, []string{"delete", "access"}) {
		t.Fatal(miss)
	}
	if !strings.HasSuffix(auditFinal, "-e 2\n") || filepath.Base(auditFinalFile) < filepath.Base(auditRulesFile) {
		t.Fatal("immutable mode has to load last")
	}
}

func TestSSHModeOK(t *testing.T) {
	for _, c := range []struct {
		mode    os.FileMode
		key, ok bool
	}{
		{0o600, false, true}, {0o644, false, false}, {0o600, true, true}, {0o640, true, true}, {0o644, true, false}, {0o660, true, false},
	} {
		if sshModeOK(c.mode, c.key) != c.ok {
			t.Errorf("%o key=%v", c.mode, c.key)
		}
	}
}

// The pacman hook restores --unrestricted before 98-install-grub.hook
// regenerates grub.cfg.
func TestGrubPacmanHook(t *testing.T) {
	if filepath.Base(grubPacmanHook) >= "98-install-grub.hook" {
		t.Fatal("hook runs after the regeneration")
	}
	for _, s := range []string{"Target = grub", "Operation = Upgrade", "When = PostTransaction", "--unrestricted", grubLinuxScript} {
		if !strings.Contains(grubHookBody, s) {
			t.Fatalf("%q missing", s)
		}
	}
	if strings.Contains(grubHookBody, `\`) {
		t.Fatal("alpm splits Exec itself: no backslashes")
	}
}

func TestDconfMediaKeysLocked(t *testing.T) {
	set, locks := dconfLockFiles(300)
	for _, k := range []string{"media-handling/automount", "media-handling/automount-open", "media-handling/autorun-never", "notifications/show-in-lock-screen"} {
		if !strings.Contains(locks, "/org/gnome/desktop/"+k+"\n") {
			t.Errorf("%s not locked", k)
		}
	}
	if !strings.Contains(set, "automount=false") || !strings.Contains(set, "autorun-never=true") || !strings.Contains(set, "show-in-lock-screen=false") {
		t.Fatal(set)
	}
}
