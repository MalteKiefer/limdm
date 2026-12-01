package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Shipped log lines get the same masking as the diagnostics bundle:
// secrets as separate CLI arguments and the user fields of failed logins.
// sudo's PWD= stays readable.
func TestLogKeepMasksLikeDiagnostics(t *testing.T) {
	c := newLogCollector(t.TempDir())
	if err := c.configure(api.Logging{LinesPerSecond: 1000, MinPriority: "debug"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ in, leak, keep string }{
		{"p37 : TTY=pts/1 ; PWD=/home/p37 ; USER=root ; COMMAND=/usr/bin/true --password AuditDummy4711 password=AuditDummy4713", "AuditDummy47", "PWD=/home/p37"},
		{"anna : COMMAND=/usr/bin/mysql -u root -pAuditDummy4712 shop", "AuditDummy4712", "-u root"},
		{"bob : COMMAND=/usr/bin/curl -u deploy:S3cretPass https://x", "S3cretPass", "deploy:"},
		{"sshd[811]: Failed password for invalid user Winter2026!x from 203.0.113.7 port 52144 ssh2", "Winter2026", "203.0.113.7"},
		{"pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=203.0.113.7 user=Kennwort9", "Kennwort9", "rhost=203.0.113.7"},
		{"cd /srv && pwd=geheim ./run", "geheim", "cd /srv"},
		{"mkdir -p /var/lib/x && ssh -p 2222 host", "", "-p /var/lib/x"},
	} {
		l := api.LogLine{Message: tc.in, Priority: 6, Fields: map[string]string{"SYSLOG_IDENTIFIER": "sudo"}}
		if !c.keep(&l) {
			t.Fatalf("dropped %q", tc.in)
		}
		if (tc.leak != "" && strings.Contains(l.Message, tc.leak)) || !strings.Contains(l.Message, tc.keep) {
			t.Errorf("%q -> %q", tc.in, l.Message)
		}
	}
	off := false
	c2 := newLogCollector(t.TempDir())
	if err := c2.configure(api.Logging{LinesPerSecond: 1000, MaskBuiltin: &off}); err != nil {
		t.Fatal(err)
	}
	l := api.LogLine{Message: "x --password Visible1", Priority: 6}
	if c2.keep(&l); l.Message != "x --password Visible1" {
		t.Errorf("builtin masks off still masked: %q", l.Message)
	}
}

// A journal line counts as LiMDM's own only when the agent binary wrote it
// as root: any user can tag a line limdm-agent with logger, and scripts
// and support shells run in limdm units but must ship.
func TestOwnLineTrustsUID(t *testing.T) {
	j := func(unit, ident, uid, exe string) api.LogLine {
		return api.LogLine{Source: api.LogSourceJournald, Unit: unit, Fields: map[string]string{"SYSLOG_IDENTIFIER": ident, "_UID": uid, "_EXE": exe}}
	}
	for _, tc := range []struct {
		l    api.LogLine
		want bool
	}{
		{j("limdm-agent.service", "limdm-agent", "0", "/usr/bin/limdm-agent"), true},
		{j("limdm-agent.service", "limdm-agent", "0", "/usr/bin/limdm-agent (deleted)"), true}, // after an update
		{j("limdm-agent", "limdm-agent", "1000", "/usr/bin/logger"), false},                    // logger -t limdm-agent as a user
		{j("session-3.scope", "limdm-agent", "1000", "/usr/bin/logger"), false},                // same, inside a login session
		{j("limdm-agent.service", "useradd", "0", "/usr/sbin/useradd"), false},                 // a remote script
		{j("limdm-agent.service", "limdm-agent", "0", "/usr/bin/systemd-cat"), false},          // a script tagging its output
		{j("limdm-shell-ab12.scope", "runuser", "0", "/usr/sbin/runuser"), false},              // the support shell
		{j("sshd.service", "sshd", "0", "/usr/sbin/sshd"), false},
		{api.LogLine{Source: api.LogSourceFile, Unit: "/var/log/limdm/agent.log"}, true},
	} {
		if got := ownLine(tc.l); got != tc.want {
			t.Errorf("ownLine(%v) = %v", tc.l, got)
		}
	}
	lines, _ := parseJournal([]byte(`{"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1","MESSAGE":"x","SYSLOG_IDENTIFIER":"sshd","_UID":"1000","_EXE":"/usr/bin/logger"}` + "\n"))
	if len(lines) != 1 || lines[0].Fields["_UID"] != "1000" || lines[0].Fields["_EXE"] != "/usr/bin/logger" {
		t.Fatalf("trusted fields not kept: %+v", lines)
	}
}

// A cursor journalctl rejects restarts collection at the newest entry
// instead of stalling journald shipping for good.
func TestCollectResetsRejectedCursor(t *testing.T) {
	stubLogCmd(t, func(name string, args []string) (string, string, error) {
		return "", "Failed to seek to cursor: Invalid argument", errors.New("journalctl: exit status 1: Failed to seek to cursor: Invalid argument")
	})
	c := newLogCollector(t.TempDir())
	c.st.Journal = "garbage"
	if err := c.configure(api.Logging{Journald: true}); err != nil {
		t.Fatal(err)
	}
	if err := c.collect(); err == nil || c.st.Journal != "" {
		t.Fatalf("err %v, cursor %q", err, c.st.Journal)
	}
	stubLogCmd(t, func(name string, args []string) (string, string, error) {
		return "", "", errors.New("journalctl: timed out")
	})
	c.st.Journal = "s=1;i=2"
	if err := c.collect(); err != nil || c.st.Journal != "s=1;i=2" {
		t.Fatalf("transient error reset the cursor: %v %q", err, c.st.Journal)
	}
}

func TestLineTime(t *testing.T) {
	now := time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)
	local := func(y int, mo time.Month, d, h, mi, s int) time.Time {
		return time.Date(y, mo, d, h, mi, s, 0, time.Local).UTC()
	}
	for _, tc := range []struct {
		msg  string
		want time.Time
	}{
		{"[2026-12-01T06:08:45+0100] [ALPM] upgraded linux", time.Date(2026, 12, 1, 5, 8, 45, 0, time.UTC)},
		{"2026-12-01T06:08:45.123Z app started", time.Date(2026, 12, 1, 6, 8, 45, 123e6, time.UTC)},
		{"2026-12-01T06:08:45+01:00 INFO x", time.Date(2026, 12, 1, 5, 8, 45, 0, time.UTC)},
		{"2026-12-01 06:08:45 status installed bash:amd64", local(2026, 12, 1, 6, 8, 45)},
		{"2026-12-01 06:08:45|install|vim|9.1", local(2026, 12, 1, 6, 8, 45)},
		{"Dec  1 06:08:45 host sudo: anna : COMMAND=/bin/true", local(2026, 12, 1, 6, 8, 45)},
		{"type=AVC msg=audit(1796097600.250:4): avc:  denied  { read }", time.Date(2026, 12, 1, 4, 0, 0, 250e6, time.UTC)},
		{"type=USER_START msg=audit(1796097600:8403): pid=1", time.Date(2026, 12, 1, 4, 0, 0, 0, time.UTC)},
		{"type=AVC msg=audit(garbage:4): x", now},
		{"Tue Dec  1 06:08:45 2026 <1> snapper", local(2026, 12, 1, 6, 8, 45)},
		{"    --password continuation", now},
		{"2030-01-01T00:00:00Z far ahead", now},
		{"plain text", now},
	} {
		if got := lineTime(tc.msg, now); !got.Equal(tc.want) {
			t.Errorf("%q: %v, want %v", tc.msg, got, tc.want)
		}
	}
	jan := time.Date(2027, 1, 1, 0, 30, 0, 0, time.Local)
	if got := lineTime("Dec 31 23:59:00 host x", jan); got.Year() != 2026 {
		t.Errorf("December line read in January: %v", got)
	}
}

func TestJournaldStorageAllDirs(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) {
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/systemd/journald.conf", "[Journal]\n#Storage=auto\n")
	write("etc/systemd/journald.conf.d/60-limdm.conf", "[Journal]\nStorage=persistent\n")
	if got := journaldStorageIn(root); got != "persistent" {
		t.Fatalf("etc only: %q", got)
	}
	write("run/systemd/journald.conf.d/99-test.conf", "[Journal]\nStorage=volatile\n")
	if got := journaldStorageIn(root); got != "volatile" {
		t.Fatalf("a later /run drop-in wins: %q", got)
	}
	write("etc/systemd/journald.conf.d/99-test.conf", "[Journal]\nStorage=persistent\n")
	if got := journaldStorageIn(root); got != "persistent" {
		t.Fatalf("/etc masks the same name in /run: %q", got)
	}
	write("usr/lib/systemd/journald.conf.d/zz-vendor.conf", "[Journal]\nStorage=none\n")
	if got := journaldStorageIn(root); got != "none" {
		t.Fatalf("/usr/lib drop-in ignored: %q", got)
	}
}

func TestSudoLimdmContentNoWrap(t *testing.T) {
	if !sudoNoWrap.MatchString(sudoLimdmFor(false)) || !sudoUsePTY.MatchString(sudoLimdmFor(false)) || !sudoLogfile.MatchString(sudoLimdmFor(false)) {
		t.Fatal("managed sudoers file incomplete")
	}
	if sudoNoWrap.MatchString(managedHeader + "Defaults use_pty\nDefaults logfile=\"/var/log/sudo.log\"\n") {
		t.Fatal("old file counted as unwrapped")
	}
}

func TestOSVersionFallback(t *testing.T) {
	for _, tc := range []struct {
		osr  map[string]string
		lsb  string
		want string
	}{
		{map[string]string{"VERSION_ID": "24.04", "BUILD_ID": "x"}, "DISTRIB_RELEASE=24.04\n", "24.04"},
		{map[string]string{"BUILD_ID": "rolling"}, "DISTRIB_ID=\"ManjaroLinux\"\nDISTRIB_RELEASE=\"27.0\"\nDISTRIB_CODENAME=\"Caldonia\"\n", "27.0"},
		{map[string]string{"BUILD_ID": "rolling"}, "", "rolling"},
		{map[string]string{}, "", ""},
	} {
		if got := osVersion(tc.osr, tc.lsb); got != tc.want {
			t.Errorf("%v %q: %q", tc.osr, tc.lsb, got)
		}
	}
}

func TestCPUCounts(t *testing.T) {
	x86 := ""
	for i := range 4 { // 2 cores with 2 threads each
		x86 += "processor\t: " + string(rune('0'+i)) + "\nphysical id\t: 0\ncore id\t\t: " + string(rune('0'+i/2)) + "\n\n"
	}
	arm := "processor\t: 0\nBogoMIPS\t: 48\n\nprocessor\t: 1\nBogoMIPS\t: 48\n"
	for _, tc := range []struct {
		in             string
		cores, threads int
	}{{x86, 2, 4}, {arm, 2, 2}, {"", 0, 0}} {
		if c, th := cpuCounts(tc.in); c != tc.cores || th != tc.threads {
			t.Errorf("%d/%d, want %d/%d", c, th, tc.cores, tc.threads)
		}
	}
}

func TestReadTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pacman.log")
	if err := os.WriteFile(p, []byte("first line\nsecond\nthird\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTail(p, 1<<10); got != "first line\nsecond\nthird\n" {
		t.Errorf("small file %q", got)
	}
	if got := readTail(p, 10); got != "[earlier lines cut]\nthird\n" {
		t.Errorf("cut %q", got)
	}
	if readTail(filepath.Join(t.TempDir(), "missing"), 10) != "" || readTail(t.TempDir(), 10) != "" {
		t.Error("missing file or directory")
	}
}

func TestPacmanArch(t *testing.T) {
	desc := "%NAME%\nlib32-glibc\n\n%VERSION%\n2.40-1\n\n%BASE%\nlib32-glibc\n\n%ARCH%\nx86_64\n\n"
	if pacmanField(desc, "ARCH") != "x86_64" || pacmanBase(desc) != "lib32-glibc" || pacmanField("%NAME%\nx\n", "ARCH") != "" {
		t.Fatal("pacman desc fields")
	}
}

func TestDiskTypeAndSizes(t *testing.T) {
	sys := t.TempDir()
	old := sysBlock
	sysBlock = sys
	t.Cleanup(func() { sysBlock = old })
	dev := func(name, target string, files map[string]string) {
		real := filepath.Join(sys, "devices", target, name)
		for f, v := range files {
			os.MkdirAll(filepath.Dir(filepath.Join(real, f)), 0o755)
			os.WriteFile(filepath.Join(real, f), []byte(v+"\n"), 0o644)
		}
		if err := os.Symlink(real, filepath.Join(sys, name)); err != nil {
			t.Fatal(err)
		}
	}
	dev("sda", "pci0000:00/0000:00:14.0/usb2/2-1/host0", map[string]string{"queue/rotational": "1", "removable": "1"})
	dev("sdb", "pci0000:00/ata1/host1", map[string]string{"queue/rotational": "1", "removable": "0"})
	dev("sdc", "pci0000:00/ata2/host2", map[string]string{"queue/rotational": "0", "removable": "0"})
	dev("sr0", "pci0000:00/ata3/host3", map[string]string{"queue/rotational": "1", "removable": "1"})
	for name, want := range map[string]string{"/dev/sda": "usb", "/dev/sdb": "hdd", "/dev/sdc": "ssd", "/dev/sr0": "removable", "/dev/nvme0n1": "nvme"} {
		if got := diskType(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	for _, tc := range []struct{ size, avail, sizeGB, freeGB uint64 }{
		{313942016, 312823808, 1, 1},           // 300 MiB ESP: not 0 GB
		{500 << 30, 100 << 20, 500, 0},         // full disk: no 1 GB free invented
		{476 << 30, 238 << 30, 476, 238},       // exact
		{(476 << 30) + (900 << 20), 0, 477, 0}, // rounded, not cut
		{0, 0, 0, 0},
	} {
		if s, f := volumeGB(tc.size, tc.avail); s != tc.sizeGB || f != tc.freeGB {
			t.Errorf("volumeGB(%d, %d) = %d, %d", tc.size, tc.avail, s, f)
		}
	}
}
