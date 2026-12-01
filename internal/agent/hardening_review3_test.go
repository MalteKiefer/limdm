package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSudoLogMissingRS(t *testing.T) {
	stock := "Defaults env_reset\n"
	for _, c := range []struct {
		name, s, own string
		rs           bool
		want         []string
	}{
		{"sudo-rs stock", stock, "", true, nil},
		{"sudo-rs own file", stock + sudoLimdmFor(true), sudoLimdmFor(true), true, nil},
		{"sudo-rs !use_pty", stock + "Defaults !use_pty\n", "", true, []string{"use_pty"}},
		{"sudo-rs old file", stock + sudoLimdmFor(false), sudoLimdmFor(false), true, []string{"sudo-rs compatible " + sudoLimdm}},
		{"sudo stock", stock, "", false, []string{"use_pty", "logfile"}},
		{"sudo own file", stock + sudoLimdmFor(false), sudoLimdmFor(false), false, nil},
	} {
		if got := sudoLogMissing(c.s, c.own, c.rs, true); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// sudo-rs visudo rejects "unknown setting: 'logfile'" and 'loglinelen'
	if rs := sudoLimdmFor(true); strings.Contains(rs, "logfile") || strings.Contains(rs, "loglinelen") || !sudoUsePTY.MatchString(rs) {
		t.Fatalf("sudo-rs drop-in: %q", rs)
	}
}

// Without logrotate (Void) sudo logs through syslog only: a LiMDM logfile
// nothing rotates fails, the syslog only drop-in passes.
func TestSudoLogMissingUnrotated(t *testing.T) {
	stock := "Defaults env_reset\n"
	for _, c := range []struct {
		name, s, own string
		want         []string
	}{
		{"stock", stock, "", []string{"use_pty"}},
		{"own syslog file", stock + sudoLimdmFor(true), sudoLimdmFor(true), nil},
		{"own logfile", stock + sudoLimdmFor(false), sudoLimdmFor(false), []string{sudoLimdm + " without an unrotated logfile"}},
		{"admin logfile", stock + "Defaults use_pty\nDefaults logfile=/x\n", "", nil},
		{"!syslog", stock + "Defaults use_pty\nDefaults !syslog\n", "", []string{"syslog"}},
	} {
		if got := sudoLogMissing(c.s, c.own, false, false); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSudoersIncludesDir(t *testing.T) {
	d := t.TempDir()
	inc := filepath.Join(d, "inc")
	write := func(name, s string) string {
		p := filepath.Join(d, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.Mkdir(inc, 0o700); err != nil {
		t.Fatal(err)
	}
	nested := write("nested", "@includedir "+inc+"\n")
	main := write("sudoers-rs", "root ALL=(ALL) ALL\n@include nested\n")
	write("inc/50-x", "Defaults use_pty\n")
	if !sudoersIncludesDir(main, inc) {
		t.Fatal("nested @includedir not followed")
	}
	if got := sudoersWalk(main); !slices.Equal(got, []string{main, nested, filepath.Join(inc, "50-x")}) {
		t.Fatalf("walk: %v", got)
	}
	bare := write("bare", "root ALL=(ALL) ALL\n")
	if sudoersIncludesDir(bare, inc) {
		t.Fatal("file without include counted")
	}
}

func TestCorePatternGap(t *testing.T) {
	for in, want := range map[string]string{
		"core": "",
		"|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h":                 "",
		"|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E": "core_pattern pipes core dumps to apport",
		"|/usr/libexec/abrt-hook-ccpp %s %c %p %u %g %t e":                        "core_pattern pipes core dumps to abrt-hook-ccpp",
	} {
		if got := corePatternGap(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := apportDisabled("# comment\nenabled=1\n"); got != "# comment\nenabled=0\n" {
		t.Fatalf("apport default: %q", got)
	}
	if got := apportDisabled("# comment\n"); got != "# comment\nenabled=0\n" {
		t.Fatalf("apport default appended: %q", got)
	}
}

func TestRunSecureBootShim(t *testing.T) {
	d := t.TempDir()
	vars := filepath.Join(d, "efivars")
	if err := os.Mkdir(vars, 0o700); err != nil {
		t.Fatal(err)
	}
	old := efivarsDir
	efivarsDir = vars
	defer func() { efivarsDir = old }()
	set := func(name string, v byte) {
		if err := os.WriteFile(filepath.Join(vars, name), []byte{6, 0, 0, 0, v}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", 0)
	set("SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c", 1)
	if st, detail := runSecureBoot(nil); st != fail || !strings.Contains(detail, "setup mode") {
		t.Fatalf("setup mode: %s %s", st, detail)
	}
	set("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", 1)
	set("SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c", 0)
	if st, _ := runSecureBoot(nil); st != pass {
		t.Fatal("enabled Secure Boot failed")
	}
	set("MokSBStateRT-605dab50-e046-4300-abb6-3dd810dd8b23", 1)
	if st, detail := runSecureBoot(nil); st != fail || !strings.Contains(detail, "shim validation") {
		t.Fatalf("shim insecure mode passed: %s %s", st, detail)
	}
}

func TestAppArmorProfiles(t *testing.T) {
	profiles := "snap.firefox.firefox (enforce)\nXorg (complain)\n/usr/sbin/sssd (complain)\nchrome (unconfined)\nXorg_wrap (complain)\n"
	st, detail := appArmorEnforcing(profiles)
	if st != fail || detail != "3 AppArmor profiles in complain mode: /usr/sbin/sssd, Xorg, Xorg_wrap (aa-enforce)" {
		t.Fatalf("complain: %s %q", st, detail)
	}
	if st, _ := appArmorEnforcing("a (enforce)\nb (unconfined)\n"); st != pass {
		t.Fatal("enforcing profiles failed")
	}
	if st, _ := appArmorEnforcing(""); st != fail {
		t.Fatal("no loaded profile passed")
	}
	if m := appArmorModes("name with space (enforce)\n"); m["name with space"] != "enforce" {
		t.Fatalf("modes: %v", m)
	}
}

func TestReleaseEOL(t *testing.T) {
	ubuntu := "version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy\n" +
		"25.10,Questing Quokka,questing,2025-04-17,2025-10-09,2026-07-09\n" +
		"26.04 LTS,Resolute Raccoon,resolute,2025-10-09,2026-04-23,2031-05-29,2031-05-29,2036-04-23,2041-04-30\n"
	debian := "version,codename,series,created,release,eol,eol-lts,eol-elts\n12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-06-10,2028-06-30,2033-06-30\n,Sid,sid,1993-08-16\n"
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	for _, c := range []struct {
		csv, version string
		esm          bool
		want         string
	}{
		{ubuntu, "25.10", false, "2026-07-09"},
		{ubuntu, "26.04", false, "2031-05-29"},
		{ubuntu, "26.04", true, "2036-04-23"},
		{debian, "12", false, "2028-06-30"},
		{ubuntu, "26.10", false, ""},
		{debian, "", false, ""},
	} {
		end, ok := releaseEOL(c.csv, c.version, c.esm)
		if c.want == "" {
			if ok {
				t.Errorf("%s: unexpected %v", c.version, end)
			}
			continue
		}
		if !ok || !end.Equal(day(c.want)) {
			t.Errorf("%s esm=%v: %v, want %s", c.version, c.esm, end, c.want)
		}
	}

	d := t.TempDir()
	old := distroInfoDir
	distroInfoDir = d
	defer func() { distroInfoDir = old }()
	if err := os.WriteFile(filepath.Join(d, "ubuntu.csv"), []byte(ubuntu), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &host{ID: "ubuntu", Version: "25.10", Name: "Ubuntu 25.10"}
	if st, detail := h.osEOL(day("2026-12-01")); st != fail || !strings.Contains(detail, "2026-07-09") {
		t.Fatalf("EOL release: %s %s", st, detail)
	}
	if st, detail := h.osEOL(day("2026-06-20")); st != pass || !strings.Contains(detail, "end of life on 2026-07-09") {
		t.Fatalf("warning: %s %s", st, detail)
	}
	if st, _ := h.osEOL(day("2026-01-01")); st != pass {
		t.Fatal("supported release failed")
	}
}

func TestAptUnverified(t *testing.T) {
	dump := "APT::Get::AllowUnauthenticated \"true\";\nAcquire::AllowInsecureRepositories \"0\";\nacquire::AllowWeakRepositories \"yes\";\nAPT::Architecture \"amd64\";\n"
	if got := aptUnverifiedConfig(dump); !slices.Equal(got, []string{"APT::Get::AllowUnauthenticated", "Acquire::AllowWeakRepositories"}) {
		t.Fatalf("apt-config: %v", got)
	}
	r := parseAptList("deb [allow-insecure=yes] https://a/ x main\ndeb [signed-by=/k.gpg allow-weak=no] https://b/ x main\n", "l")
	if len(r) != 2 || r[0].Check != "none" || r[1].Check != "pinned" {
		t.Fatalf("one line: %+v", r)
	}
	r = parseDeb822("Types: deb\nURIs: https://a/\nSuites: x\nSigned-By: /k.gpg\nAllow-Insecure: yes\n", "d")
	if len(r) != 1 || r[0].Check != "none" {
		t.Fatalf("deb822: %+v", r)
	}
}

func TestFwupdMetadataGap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	remotes := func(kind string, enabled bool, mtime int64) fwupdRemotes {
		var r fwupdRemotes
		r.Remotes = append(r.Remotes, struct {
			ID            string `json:"Id"`
			Kind          string
			Enabled       bool
			Mtime         int64
			FilenameCache string
		}{"lvfs", kind, enabled, mtime, ""})
		return r
	}
	for _, c := range []struct {
		r    fwupdRemotes
		want string
	}{
		{remotes("download", true, now.Unix()-3600), ""},
		{remotes("download", true, -1), "never downloaded"},
		{remotes("download", true, now.Unix()-30*86400), "older than 14 days"},
		{remotes("download", false, now.Unix()), "no firmware download remote"},
		{remotes("directory", true, now.Unix()), "no firmware download remote"},
	} {
		got := fwupdMetadataGap(c.r, now)
		if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}
