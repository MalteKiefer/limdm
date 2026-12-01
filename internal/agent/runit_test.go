package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/packaging"
)

// Outputs recorded on a Void Linux host (runit, elogind, xbps 0.60).

func TestParseSvStatus(t *testing.T) {
	for _, c := range []struct {
		out  string
		want svState
	}{
		{"run: sshd: (pid 697) 2031s; run: log: (pid 695) 2031s\n", svState{up: true, pid: 697, seconds: 2031}},
		{"run: /var/service/agetty-tty1: (pid 7891) 1480s\n", svState{up: true, pid: 7891, seconds: 1480}},
		{"run: limdm-agent: (pid 4242) 12s, want down; run: log: (pid 40) 900s\n", svState{up: true, pid: 4242, seconds: 12}},
		{"down: /var/service/iptables: 0s, normally up, want up; run: log: (pid 692) 2031s\n", svState{}},
		{"down: limdm-agent: 3s, normally up; run: log: (pid 40) 900s\n", svState{}},
		{"fail: nonexist: unable to change to service directory: file does not exist\n", svState{}},
		{"warning: /etc/sv/uuidd: unable to open supervise/ok: file does not exist\n", svState{}},
		{"warning: sshd: unable to open supervise/ok: access denied\n", svState{}},
		{"", svState{}},
	} {
		if got := parseSvStatus(c.out); got != c.want {
			t.Errorf("parseSvStatus(%q) = %+v, want %+v", c.out, got, c.want)
		}
	}
}

func TestRunitName(t *testing.T) {
	for in, want := range map[string]string{
		"limdm-agent.service": "limdm-agent", "limdm-watchdog.timer": "limdm-watchdog", "sshd": "sshd",
		"agetty-tty1": "agetty-tty1", "../../tmp/x": "", "a/b": "", ".hidden": "", "": "", "x y": "",
	} {
		if got := runitName(in); got != want {
			t.Errorf("runitName(%q) = %q, want %q", in, got, want)
		}
	}
}

// runitDirs points svDir and runitDir at temporary directories.
func runitDirs(t *testing.T) {
	t.Helper()
	oldSv, oldRun := svDir, runitDir
	t.Cleanup(func() { svDir, runitDir = oldSv, oldRun })
	svDir, runitDir = t.TempDir(), t.TempDir()
}

func TestRunitEnabled(t *testing.T) {
	runitDirs(t)
	_ = os.MkdirAll(filepath.Join(svDir, "sshd"), 0o755)
	_ = os.MkdirAll(filepath.Join(svDir, "chronyd"), 0o755)
	if runitEnabled("sshd") {
		t.Fatal("not linked: enabled")
	}
	_ = os.Symlink(filepath.Join(svDir, "sshd"), filepath.Join(runitDir, "sshd"))
	if !runitEnabled("sshd") {
		t.Fatal("linked: not enabled")
	}
	_ = os.WriteFile(filepath.Join(svDir, "sshd", "down"), nil, 0o644)
	if runitEnabled("sshd") {
		t.Fatal("down file: enabled")
	}
	// a link to another directory is not the packaged service
	_ = os.Symlink(filepath.Join(svDir, "sshd"), filepath.Join(runitDir, "chronyd"))
	if runitLinked("chronyd") {
		t.Fatal("link elsewhere counts as linked")
	}
}

func TestHeartbeatStale(t *testing.T) {
	m := time.Minute
	for _, c := range []struct {
		uptime, age time.Duration
		missing     bool
		want        bool
	}{
		{10 * m, 1 * m, false, false}, // healthy
		{10 * m, 4 * m, false, true},  // hung
		{10 * m, 0, true, true},       // never wrote one
		{2 * m, 0, true, false},       // just started
		{2 * m, 60 * m, false, false}, // a stale file of the previous run
	} {
		if got := heartbeatStale(c.uptime, c.age, c.missing); got != c.want {
			t.Errorf("heartbeatStale(%v, %v, %v) = %v, want %v", c.uptime, c.age, c.missing, got, c.want)
		}
	}
}

func TestXbpsVerifyIssues(t *testing.T) {
	out := "ERROR: limdm-agent: hash mismatch for /usr/bin/limdm-agent.\n" +
		"ERROR: limdm-agent: unexistent file /usr/lib/limdm/limdm-watchdog.sh.\n" +
		"ERROR: limdm-agent: modified symlink /usr/bin/limdm points to /tmp/x (shall be /usr/bin/limdm-real)\n" +
		"some other line\n"
	want := []string{
		"/usr/bin/limdm-agent differs from the packaged file",
		"/usr/lib/limdm/limdm-watchdog.sh differs from the packaged file",
		"/usr/bin/limdm differs from the packaged file",
	}
	if got := xbpsVerifyIssues(out); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := xbpsVerifyIssues(""); got != nil {
		t.Fatalf("clean: %q", got)
	}
}

func TestRunitPackagingFiles(t *testing.T) {
	runitDirs(t)
	files := runitFiles()
	if len(files) != 7 { // agent run, log, finish, control d and x; watchdog run and log
		t.Fatalf("files: %v", files)
	}
	for p, c := range files {
		if !strings.HasPrefix(c, "#!/bin/sh\n") || !strings.HasPrefix(p, svDir+"/limdm-") {
			t.Errorf("%s: %.40q", p, c)
		}
	}
	if !strings.Contains(packaging.RunitAgentRun, "exec chpst -n 10 $io /usr/bin/limdm-agent run") ||
		!strings.Contains(packaging.RunitAgentLogRun, "exec svlogd -tt /var/log/limdm-agent") ||
		!strings.Contains(packaging.RunitWatchdogRun, "exec /usr/lib/limdm/limdm-watchdog.sh") ||
		!strings.Contains(packaging.RunitAgentLogRun, agentLogFile[:len(agentLogFile)-len("/current")]) {
		t.Fatal("runit service files do not run what the agent expects")
	}
}

func TestSvlogdLines(t *testing.T) {
	text := "[earlier lines cut]\n" +
		`2026-12-01_15:47:03.98232 {"time":"2026-12-01T15:47:03Z","level":"INFO","msg":"check in","n":3}` + "\n" +
		`2026-12-01_15:48:00.00001 {"time":"2026-12-01T15:48:00Z","level":"WARN","msg":"slow","took":"5m"}` + "\n" +
		"2026-12-01_15:49:10.5 panic: runtime error\n" +
		`2026-12-01_15:50:00.12345 {"level":"ERROR","msg":"boom"}` + "\n"
	lines := svlogdLines(text, 10)
	if len(lines) != 4 {
		t.Fatalf("lines: %+v", lines)
	}
	if l := lines[0]; l.Level != "info" || l.Text != "check in n=3" || !l.Time.Equal(time.Date(2026, 12, 1, 15, 47, 3, 982320000, time.UTC)) {
		t.Errorf("first: %+v", l)
	}
	if lines[1].Level != "warning" || lines[2].Level != "info" || lines[2].Text != "panic: runtime error" || lines[3].Level != "error" {
		t.Errorf("levels: %+v", lines)
	}
	if got := svlogdLines(text, 2); len(got) != 2 || got[1].Text != "boom" {
		t.Errorf("last 2: %+v", got)
	}
	want := []string{"2026-12-01T15:48:00Z slow took=5m", "2026-12-01T15:50:00Z boom"}
	if got := svlogdWarnings(svlogdLines(text, 1<<30)); !slices.Equal(got, want) {
		t.Errorf("warnings %q, want %q", got, want)
	}
	// the watchdog's lines merge in time order and count as warnings
	wd := "2026-12-01_15:48:30.0 install: cannot create regular file\n"
	merged := runitLogLines(text, wd, 3)
	if len(merged) != 3 || merged[0].Text != "limdm-watchdog: install: cannot create regular file" || merged[0].Level != "warning" || merged[2].Text != "boom" {
		t.Errorf("merged: %+v", merged)
	}
	want = []string{"2026-12-01T15:48:00Z slow took=5m", "2026-12-01T15:48:30Z limdm-watchdog: install: cannot create regular file", "2026-12-01T15:50:00Z boom"}
	if got := svlogdWarnings(runitLogLines(text, wd, 1<<30)); !slices.Equal(got, want) {
		t.Errorf("merged warnings %q, want %q", got, want)
	}
}

// elogind (Void): no session-N.scope cgroups and no ssh.service; the audit
// session ID after the NUL byte names the session record.
func TestElogindAuditSession(t *testing.T) {
	sessionsDir = t.TempDir()
	defer func() { sessionsDir = "/run/systemd/sessions" }()
	_ = os.WriteFile(sessionsDir+"/12", []byte("# This is private data. Do not parse.\nUID=1000\nUSER=p37\nACTIVE=1\nIS_DISPLAY=1\nSTATE=active\nREMOTE=0\nTYPE=x11\nCLASS=user\nSEAT=seat0\nTTY=tty8\nSERVICE=gdm-password\nVTNR=8\nLEADER=19757\nAUDIT=12\n"), 0o644)
	_ = os.WriteFile(sessionsDir+"/31", []byte("# This is private data. Do not parse.\nUID=1000\nUSER=p37\nACTIVE=1\nIS_DISPLAY=0\nSTATE=active\nREMOTE=1\nTYPE=tty\nCLASS=user\nREMOTE_HOST=10.1.35.140\nSERVICE=sshd\nPOSITION=0\nLEADER=2493\nAUDIT=31\n"), 0o644)
	_ = os.WriteFile(sessionsDir+"/40", []byte("UID=1000\nREMOTE=0\nSEAT=seat0\nAUDIT=41\n"), 0o644)
	const seat, ssh = "2:net_cls:/\n1:name=elogind:/\n0::/12\n", "2:net_cls:/\n1:name=elogind:/\n0::/31\n"
	if remotePeer(seat+"\x0012", true) {
		t.Error("process of the seat session counts as remote")
	}
	if !remotePeer(ssh+"\x0031", false) || !remoteCgroup(ssh+"\x0031") {
		t.Error("process of the SSH session counts as local")
	}
	if !localService("gdm-password", "", "", seat+"\x0012") {
		t.Error("seat session refused")
	}
	if localService("sudo", "", "", ssh+"\x0031") || localService("gdm-password", "", "", ssh+"\x0031") {
		t.Error("SSH session allowed")
	}
	// a record whose AUDIT differs, a forged or missing ID: no session
	for _, text := range []string{seat + "\x0040", seat + "\x00../12", seat + "\x0099", seat} {
		if s := logindSession(text); s != nil {
			t.Errorf("%q: session %v", text, s)
		}
	}
	// without a session the old rules hold
	if !remotePeer(seat, true) || remotePeer(seat, false) {
		t.Error("outside a session")
	}
}

func TestEnsureNftRunit(t *testing.T) {
	runitDirs(t)
	oldFile := nftFile
	t.Cleanup(func() { nftFile = oldFile })
	nftFile = filepath.Join(t.TempDir(), "limdm.nft")
	if err := ensureNftRunit("/usr/bin/nft"); err != nil {
		t.Fatal(err)
	}
	run := readFile(filepath.Join(svDir, "limdm-firewall", "run"))
	if !strings.Contains(run, "/usr/bin/nft -f "+nftFile+" ||") || !strings.HasSuffix(run, "exec pause\n") {
		t.Fatalf("run script:\n%s", run)
	}
	if !runitLinked("limdm-firewall") {
		t.Fatal("not linked")
	}
	if err := ensureNftRunit("/usr/bin/nft"); err != nil { // idempotent
		t.Fatal(err)
	}
}
