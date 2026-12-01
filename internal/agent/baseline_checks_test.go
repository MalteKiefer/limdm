package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHostSecurityID(t *testing.T) {
	ok := []string{"success"}
	for _, tc := range []struct {
		name    string
		attrs   []hsiAttr
		level   int
		runtime []string
		found   bool
	}{
		{"vm", []hsiAttr{{AppstreamID: "org.fwupd.hsi.Kernel.Tainted", Flags: ok}}, 0, nil, false},
		{"level 1 with runtime issues (Pine)", []hsiAttr{
			{AppstreamID: "a", HsiLevel: 1, Flags: ok},
			{AppstreamID: "b", HsiLevel: 2, Flags: ok},
			{AppstreamID: "org.fwupd.hsi.Mtd.Locked", HsiLevel: 2, Flags: []string{"missing-data"}},
			{AppstreamID: "c", HsiLevel: 3, Flags: ok},
			{AppstreamID: "org.fwupd.hsi.Kernel.Lockdown", Flags: []string{"runtime-issue", "action-config-os"}},
			{AppstreamID: "org.fwupd.hsi.Kernel.Swap", Flags: []string{"success", "runtime-issue"}},
		}, 1, []string{"org.fwupd.hsi.Kernel.Lockdown"}, true},
		{"level 0", []hsiAttr{{HsiLevel: 1, Flags: nil}, {HsiLevel: 2, Flags: ok}}, 0, nil, true},
		{"obsoleted ignored", []hsiAttr{{HsiLevel: 1, Flags: ok}, {HsiLevel: 2, Flags: []string{"obsoleted"}}, {HsiLevel: 2, Flags: ok}}, 2, nil, true},
	} {
		level, runtime, found := hostSecurityID(tc.attrs)
		if level != tc.level || !slices.Equal(runtime, tc.runtime) || found != tc.found {
			t.Errorf("%s: got %d %v %v", tc.name, level, runtime, found)
		}
	}
	var r struct{ SecurityAttributes []hsiAttr }
	out := "WARNING: x\n{\"SecurityAttributes\":[{\"AppstreamId\":\"x\",\"HsiLevel\":1,\"Flags\":[\"success\"]}]}\n"
	if err := json.Unmarshal(jsonPart(out), &r); err != nil || len(r.SecurityAttributes) != 1 || r.SecurityAttributes[0].AppstreamID != "x" {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestPendingFirmware(t *testing.T) {
	var r fwupdUpdates
	if err := json.Unmarshal([]byte(`{"Devices":[{"Name":"UEFI dbx","Releases":[{"Version":"371"}]},{"Name":"TPM","Releases":[]}]}`), &r); err != nil {
		t.Fatal(err)
	}
	if got := pendingFirmware(r); !slices.Equal(got, []string{"UEFI dbx 371"}) {
		t.Fatal(got)
	}
}

func TestPamStackFiles(t *testing.T) {
	etc, usr := t.TempDir(), t.TempDir()
	for d, names := range map[string][]string{etc: {"sudo", "system-auth", "sudo.pacnew"}, usr: {"sudo", "polkit-1"}} {
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(d, n), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	got := pamStackFiles([]string{etc, usr})
	want := []string{filepath.Join(etc, "sudo"), filepath.Join(etc, "system-auth"), filepath.Join(usr, "polkit-1")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestLockdownMode(t *testing.T) {
	for in, want := range map[string]string{"[none] integrity confidentiality\n": "none", "none [integrity] confidentiality": "integrity", "": ""} {
		if got := lockdownMode(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestSysrqSyncOnly(t *testing.T) {
	for got, want := range map[string]bool{"0": true, "16": true, "1": false, "176": false} {
		if sysctlOK("kernel.sysrq", got, "0") != want {
			t.Errorf("kernel.sysrq=%s", got)
		}
	}
	if sysctlOK("kernel.dmesg_restrict", "", "1") {
		t.Error("an empty value passes")
	}
}

func TestEffectiveRPFilterAndRA(t *testing.T) {
	old := procSys
	defer func() { procSys = old }()
	procSys = t.TempDir()
	set := func(rel, v string) {
		p := filepath.Join(procSys, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// systemd 50-default.conf: all=0, every interface 2 (Pine)
	for _, i := range []string{"all", "default", "lo", "wlan0"} {
		set("net/ipv4/conf/"+i+"/rp_filter", "2")
	}
	set("net/ipv4/conf/all/rp_filter", "0")
	if st, d := runRPFilter(nil); st != pass || !strings.Contains(d, "literal CIS") {
		t.Fatalf("%s %s", st, d)
	}
	set("net/ipv4/conf/wlan0/rp_filter", "0")
	if st, d := runRPFilter(nil); st != fail || !strings.Contains(d, "wlan0") {
		t.Fatalf("%s %s", st, d)
	}
	set("net/ipv4/conf/all/rp_filter", "1")
	if st, d := runRPFilter(nil); st != pass || d != "" {
		t.Fatalf("%s %s", st, d)
	}

	// NetworkManager: interface 0, all and default 1
	for _, i := range []string{"all", "default", "lo"} {
		set("net/ipv6/conf/"+i+"/accept_ra", "1")
	}
	set("net/ipv6/conf/wlan0/accept_ra", "0")
	set("net/ipv6/conf/docker0/accept_ra", "1")
	set("net/ipv6/conf/docker0/forwarding", "1")
	set("net/ipv6/conf/off0/accept_ra", "2")
	set("net/ipv6/conf/off0/disable_ipv6", "1")
	if st, d := runIPv6RA(nil); st != pass || !strings.Contains(d, "default.accept_ra=1") {
		t.Fatalf("%s %s", st, d)
	}
	set("net/ipv6/conf/eth0/accept_ra", "1")
	if st, d := runIPv6RA(nil); st != fail || !strings.Contains(d, "eth0.accept_ra=1") {
		t.Fatalf("%s %s", st, d)
	}
}

func TestAgingGaps(t *testing.T) {
	if g := agingGaps(loginDefs("PASS_MAX_DAYS 365\nPASS_MIN_DAYS 1\n# PASS_WARN_AGE 1\nPASS_WARN_AGE 7\n")); len(g) != 0 {
		t.Fatal(g)
	}
	g := agingGaps(loginDefs("PASS_MAX_DAYS 99999\nUMASK 022\n"))
	if len(g) != 3 || !strings.Contains(g[0], "99999") || !strings.Contains(g[1], "unset") {
		t.Fatal(g)
	}
}

func TestUmaskGaps(t *testing.T) {
	for _, tc := range []struct {
		defs, profile string
		gaps          int
		found         bool
	}{
		{"UMASK 027", "", 0, true},
		{"UMASK 022", "if true; then\n  umask 077\nfi\n", 1, true},
		{"", "# umask 022\numask 0027\n", 0, true},
		{"", "", 0, false},
		{"UMASK 077", "umask 002\n", 1, true},
	} {
		gaps, found := umaskGaps(loginDefs(tc.defs), []string{"/etc/login.defs"}, map[string]string{"/etc/profile": tc.profile})
		if len(gaps) != tc.gaps || found != tc.found {
			t.Errorf("%q %q: %v %v", tc.defs, tc.profile, gaps, found)
		}
	}
}

func TestTmoutGaps(t *testing.T) {
	for in, want := range map[string]int{
		"TMOUT=900\nreadonly TMOUT\nexport TMOUT\n": 0,
		"readonly TMOUT=600":                        0,
		"declare -r -x TMOUT=3600":                  1,
		"export TMOUT=0":                            1,
		"# TMOUT=900":                               1, // nothing set
	} {
		if g := tmoutGaps(map[string]string{"/etc/profile.d/x.sh": in}); len(g) != want {
			t.Errorf("%q: %v", in, g)
		}
	}
}

func TestFaillockGaps(t *testing.T) {
	stack := "auth required pam_faillock.so preauth\nauth [default=die] pam_faillock.so authfail\n"
	for _, tc := range []struct {
		stack, conf string
		gaps        int
	}{
		{"auth required pam_unix.so", "", 1},
		{stack, "", 1}, // unlock_time 600 by default
		{stack, "deny = 5\nunlock_time = 900\n", 0},
		{stack, "# unlock_time = 900\n", 1},
		{stack + "auth required pam_faillock.so preauth deny=10 unlock_time=0\n", "", 1},
		{stack, "deny=0\nunlock_time=0\n", 1},
	} {
		if g := faillockGaps(tc.stack, tc.conf); len(g) != tc.gaps {
			t.Errorf("%q %q: %v", tc.stack, tc.conf, g)
		}
	}
}

func TestPermGap(t *testing.T) {
	shadow := permSpec{"/etc/shadow", 0o640, true}
	cron := permSpec{"/etc/cron.d", 0o700, false}
	for _, tc := range []struct {
		s        permSpec
		uid, gid int
		mode     os.FileMode
		bad      bool
	}{
		{shadow, 0, 42, 0o640, false},
		{shadow, 0, 0, 0o000, false},
		{shadow, 0, 7, 0o640, true},
		{shadow, 0, 42, 0o644, true},
		{cron, 0, 0, 0o755, true},
		{cron, 0, 0, 0o700, false},
		{cron, 0, 42, 0o700, true},
		{cron, 1000, 0, 0o700, true},
	} {
		if g := permGap(tc.s, tc.uid, tc.gid, tc.mode, 42); (g != "") != tc.bad {
			t.Errorf("%+v: %q", tc, g)
		}
	}
	if (permSpec{"/etc/shadow", 0o640, true}).group(7, 42) != 0 {
		t.Error("a foreign group of /etc/shadow is replaced by root")
	}
}

func TestGrubPasswordSet(t *testing.T) {
	set := "set superusers=\"root\"\npassword_pbkdf2 root grub.pbkdf2.sha512.10000.AB\n"
	if !grubPasswordSet(set) {
		t.Fatal("active lines")
	}
	if grubPasswordSet("# set superusers=\"root\"\n#password_pbkdf2 root grub.pbkdf2.x\n") {
		t.Fatal("commented lines count")
	}
}

func TestGDMBannerFile(t *testing.T) {
	got := gdmBannerFile("Authorized use only.\nIt's 'logged'.\n")
	if !strings.Contains(got, "banner-message-enable=true\n") ||
		!strings.Contains(got, `banner-message-text="Authorized use only.\nIt's 'logged'."`+"\n") {
		t.Fatal(got)
	}
}

func TestManjaroKernel(t *testing.T) {
	for name, want := range map[string]bool{"linux73": true, "linux612-rt": true, "linux": false, "linux-lts": false, "linux-xanmod": false, "linux73-headers": false} {
		if manjaroKernel.MatchString(name) != want {
			t.Errorf("%s", name)
		}
	}
}
