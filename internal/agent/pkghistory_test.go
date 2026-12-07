package agent

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func lt(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.Local)
	if err != nil {
		panic(err)
	}
	return t
}

func TestParseDNFInfo(t *testing.T) {
	dnf4 := `Transaction ID : 12
Begin time     : Wed May  1 10:00:01 2024
Begin rpmdb    : abc
End time       : Wed May  1 10:00:04 2024 (3 seconds)
User           : Malte Kiefer <malte>
Return-Code    : Success
Command Line   : install htop
Comment        :
Packages Altered:
    Install   htop-3.3.0-1.fc40.x86_64     @fedora
    Upgrade   curl-8.6.0-2.fc40.x86_64     @updates
    Upgraded  curl-8.6.0-1.fc40.x86_64     @@System
Scriptlet output:
   1 warning: some-thing-here
`
	tx, ok := parseDNFInfo(dnf4)
	if !ok || tx.User != "malte" || !tx.At.Equal(lt("2024-05-01 10:00:01")) || tx.Action != "install,upgrade" ||
		!slices.Equal(tx.Pkgs, []string{"htop-3.3.0-1.fc40.x86_64", "curl-8.6.0-2.fc40.x86_64"}) {
		t.Fatalf("dnf4: %+v %v", tx, ok)
	}
	dnf5 := `Transaction ID : 5
Begin time     : 2024-11-05 10:13:41
End time       : 2024-11-05 10:13:44
User           : 1000 anna
Status         : Ok
Packages altered:
  Action    Package                          Reason  Repository
  Install   htop-0:3.3.0-1.fc41.x86_64       User    fedora
  Remove    nano-0:8.0-1.fc41.x86_64         User    @System
`
	tx, ok = parseDNFInfo(dnf5)
	if !ok || tx.User != "anna" || !tx.At.Equal(lt("2024-11-05 10:13:41")) || tx.Action != "install,remove" || len(tx.Pkgs) != 2 {
		t.Fatalf("dnf5: %+v %v", tx, ok)
	}
	for _, u := range []string{"System <unset>", "4294967295 <unset>", "4294967295", ""} {
		if got := dnfUser(u); got != "" {
			t.Errorf("dnfUser(%q) = %q, want unset", u, got)
		}
	}
}

func TestParseAptHistoryAndDpkg(t *testing.T) {
	hist := `
Start-Date: 2024-05-01  10:00:01
Commandline: apt install htop
Requested-By: malte (1000)
Install: htop:amd64 (3.0.5-7build2), libnl-3-200:amd64 (3.5.0-0.1, automatic)
End-Date: 2024-05-01  10:00:05

Start-Date: 2024-05-02  09:00:00
Commandline: apt-get -y upgrade
Upgrade: curl:amd64 (8.5.0-2, 8.5.0-3)
End-Date: 2024-05-02  09:01:00
`
	txs := parseAptHistory(hist)
	if len(txs) != 2 || txs[0].User != "malte" || txs[0].Action != "install" || !slices.Equal(txs[0].Pkgs, []string{"htop", "libnl-3-200"}) ||
		txs[1].User != "" || !txs[1].End.Equal(lt("2024-05-02 09:01:00")) {
		t.Fatalf("%+v", txs)
	}

	dir := t.TempDir()
	defer func(h, d string) { aptHistoryLog, dpkgLog = h, d }(aptHistoryLog, dpkgLog)
	aptHistoryLog, dpkgLog = filepath.Join(dir, "history.log"), filepath.Join(dir, "dpkg.log")
	// the first apt block in the rotated, compressed log
	first, second, _ := strings.Cut(hist[1:], "\n\n")
	writeGz(t, aptHistoryLog+".1.gz", first+"\n")
	os.WriteFile(aptHistoryLog, []byte(second), 0o600)
	dpkg := `2024-05-01 10:00:03 install htop:amd64 <none> 3.0.5-7build2
2024-05-01 10:00:03 status installed htop:amd64 3.0.5-7build2
2024-05-03 12:00:00 install foo:amd64 <none> 1.0
2024-05-03 12:00:10 remove bar:amd64 2.0 <none>
2024-05-03 13:00:00 configure baz:amd64 1 <none>
2024-05-04 08:00:00 install young:amd64 <none> 1.0
`
	os.WriteFile(dpkgLog, []byte(dpkg), 0o600)
	apt, dp, pending := aptDpkgTxs(lt("2024-05-04 08:10:00"))
	if len(apt) != 2 || len(dp) != 1 || dp[0].Tool != "dpkg" ||
		dp[0].Action != "install,remove" || !slices.Equal(dp[0].Pkgs, []string{"foo", "bar"}) {
		t.Fatalf("dpkg run directly only: %+v %+v", apt, dp)
	}
	if len(pending) != 1 || pending[0].Pkgs[0] != "young" {
		t.Fatalf("the young line waits: %+v", pending)
	}
}

func writeGz(t *testing.T, p, s string) {
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	io.WriteString(z, s)
	z.Close()
	f.Close()
}

func TestParsePacmanLog(t *testing.T) {
	log := `[2024-05-01T10:00:00+0000] [PACMAN] Running 'pacman -S htop'
[2024-05-01T10:00:01+0000] [ALPM] transaction started
[2024-05-01T10:00:02+0000] [ALPM] installed htop (3.3.0-1)
[2024-05-01T10:00:02+0000] [ALPM] upgraded linux (6.1-1 -> 6.2-1)
[2024-05-01T10:00:03+0000] [ALPM] transaction completed
[2024-05-01T11:00:01+0000] [ALPM] transaction started
[2024-05-01T11:00:02+0000] [ALPM] removed nano (8.0-1)
[2024-05-01T11:00:03+0000] [ALPM] transaction failed
[2024-05-01T12:00:01+0000] [ALPM] transaction started
[2024-05-01T12:00:02+0000] [ALPM] installed vim (9.1-1)
`
	txs := parsePacmanLog(log)
	if len(txs) != 1 || txs[0].Action != "install,upgrade" || !slices.Equal(txs[0].Pkgs, []string{"htop", "linux"}) ||
		!txs[0].At.Equal(time.Date(2024, 5, 1, 10, 0, 1, 0, time.UTC)) {
		t.Fatalf("only the completed transaction: %+v", txs)
	}
}

func TestParseZyppHistory(t *testing.T) {
	h := `# 2024-05-01 10:00:00 htop-3.3.0-1.1.x86_64.rpm installed ok
2024-05-01 10:00:00|command|root@pc|'zypper' 'install' 'htop'|
2024-05-01 10:00:01|install|htop|3.3.0-1.1|x86_64|root@pc|repo-oss|abc|
2024-05-01 10:00:02|remove |nano|8.0-1.1|x86_64|root@pc|
2024-05-01 10:05:00|radd   |repo|http://x|
2024-05-01 10:10:00|command|root@pc|'zypper' 'in' 'vim'|
2024-05-01 10:10:01|install|vim|9.1|x86_64|root@pc|repo-oss|abc|
`
	txs := parseZyppHistory(h)
	if len(txs) != 2 || txs[0].User != "root" || txs[0].Action != "install,remove" || !slices.Equal(txs[0].Pkgs, []string{"htop", "nano"}) ||
		!slices.Equal(txs[1].Pkgs, []string{"vim"}) {
		t.Fatalf("%+v", txs)
	}
}

func TestParseXbpsSocklog(t *testing.T) {
	l := "2024-05-01_10:00:01.12345 user.notice: xbps-install: Installed `htop-3.3.0_1' successfully (rootdir: /).\n" +
		"2024-05-01_10:00:02.1 user.notice: xbps-install: Updated `curl-8.6.0_1' successfully (rootdir: /).\n" +
		"2024-05-01_11:00:00.1 user.notice: xbps-remove: Removed `nano-8.0_1' successfully (rootdir: /).\n" +
		"2024-05-01_11:00:01.1 daemon.info: something else\n"
	txs := parseXbpsSocklog(l)
	if len(txs) != 2 || txs[0].Action != "install,upgrade" || !slices.Equal(txs[0].Pkgs, []string{"htop-3.3.0_1", "curl-8.6.0_1"}) ||
		txs[1].Action != "remove" || !txs[0].At.Equal(time.Date(2024, 5, 1, 10, 0, 1, 0, time.UTC)) {
		t.Fatalf("%+v", txs)
	}
}

func TestSudoUser(t *testing.T) {
	log := parseSudoLog(`2024-05-01T09:59:50+0000 pc sudo[812]:    malte : TTY=pts/0 ; PWD=/home/malte ; USER=root ; COMMAND=/usr/bin/pacman -S htop
2024-05-01T09:59:55+0000 pc sudo[813]:    anna : TTY=pts/1 ; PWD=/home/anna ; USER=root ; COMMAND=/usr/bin/ls
2024-05-01T10:30:00+0000 pc sudo[814]:    eve : TTY=pts/1 ; PWD=/home/eve ; USER=root ; COMMAND=/usr/bin/pacman -S vim
`)
	tx := pkgTx{Tool: "pacman", At: time.Date(2024, 5, 1, 10, 0, 1, 0, time.UTC)}
	if u := sudoUser(log, tx); u != "malte" {
		t.Fatalf("got %q, want the pacman call before the transaction", u)
	}
	if u := sudoUser(log, pkgTx{Tool: "zypper", At: tx.At}); u != "" {
		t.Fatalf("other tool: %q", u)
	}
}

func TestOwnRunAndCursor(t *testing.T) {
	s := lt("2024-05-01 10:00:00")
	runs := []agentPkgRun{{Start: s, End: s.Add(time.Minute)}, {Start: s.Add(time.Hour)}}
	for at, want := range map[time.Time]bool{s.Add(30 * time.Second): true, s.Add(-time.Minute): false, s.Add(2 * time.Minute): false,
		s.Add(2 * time.Hour): true, s.Add(8 * time.Hour): false} {
		if ownRun(runs, at) != want {
			t.Errorf("ownRun(%v) != %v", at, want)
		}
	}
	all := []pkgTx{{At: s}, {At: s.Add(time.Minute)}}
	got, cur := cursorTxs(all, map[string]time.Time{}, "apt")
	if len(got) != 0 || !cur.Equal(s.Add(time.Minute)) {
		t.Fatalf("first scan sets the cursor only: %v %v", got, cur)
	}
	got, cur = cursorTxs(all, map[string]time.Time{"apt": s}, "apt")
	if len(got) != 1 || !cur.Equal(s.Add(time.Minute)) {
		t.Fatalf("after the cursor: %v %v", got, cur)
	}
}

// End to end on dnf: the first scan sets the cursor, a user's transaction
// is reported while the lock is on, the agent's own run is not, and with
// the lock off nothing is reported but the cursor moves on.
func TestScanPkgHistoryDNF(t *testing.T) {
	fakePkgRoot(t)
	defer func(c func(string, ...string) (string, error)) { pkgHistCmd = c }(pkgHistCmd)
	ids := []string{"1"}
	infos := map[string]string{}
	info := func(at time.Time, user, pkg string) string {
		return "Begin time     : " + at.Format("2006-01-02 15:04:05") + "\nUser           : " + user + "\nPackages altered:\n  Install " + pkg + " User fedora\n"
	}
	noteDuringScan := false
	pkgHistCmd = func(name string, args ...string) (string, error) {
		if name != "dnf" {
			return "", os.ErrNotExist
		}
		if args[0] != "-q" || args[1] != "--noplugins" {
			t.Errorf("dnf without its plugins: %v", args)
		}
		args = args[2:]
		if args[1] == "list" {
			if noteDuringScan { // the agent's run begins while the scan reads the history
				noteDuringScan = false
				end := notePkgRun()
				infos["5"] = info(time.Now().Truncate(time.Second), "4294967295 <unset>", "zsh-5.9-1.fc41.x86_64")
				end()
			}
			out := "ID | Command line | Date and time | Action(s) | Altered\n----\n"
			for _, id := range ids {
				out += "   " + id + " | x | 2024-05-01 10:00 | Install | 1\n"
			}
			return out, nil
		}
		return infos[args[2]], nil
	}
	var events []string
	a := &Agent{host: &host{family: "fedora"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.Catalog = &api.Catalog{StoresReadOnly: true}
	scan := func() []string {
		a.state.Events = nil
		a.lastSeen = nil
		a.scanPkgHistory()
		events = nil
		for _, e := range a.state.Events {
			_, msg, _ := strings.Cut(e, " ")
			events = append(events, msg)
		}
		return events
	}
	if ev := scan(); len(ev) != 0 || loadPkgHist().DNFID != 1 {
		t.Fatalf("first scan: %v %+v", ev, loadPkgHist())
	}

	// the agent's own run, then a user's sudo dnf
	end := notePkgRun()
	own := time.Now().Truncate(time.Second)
	end()
	user := own.Add(time.Hour)
	ids = append(ids, "2", "3")
	infos["2"] = info(own, "4294967295 <unset>", "vim-9.1-1.fc41.x86_64")
	infos["3"] = info(user, "1000 malte", "htop-3.3.0-1.fc41.x86_64")
	ev := scan()
	if len(ev) != 1 || ev[0] != "package transaction outside LiMDM by malte: install htop-3.3.0-1.fc41.x86_64" {
		t.Fatalf("events: %q", ev)
	}
	if st := loadPkgHist(); st.DNFID != 3 || len(st.Runs) != 1 || st.Runs[0].End.IsZero() {
		t.Fatalf("state: %+v", st)
	}

	// SEC-2: a run noted after the scan began still counts
	noteDuringScan = true
	ids = append(ids, "5")
	if ev := scan(); len(ev) != 0 {
		t.Fatalf("own run during the scan reported: %q", ev)
	}

	a.state.Catalog.StoresReadOnly = false
	ids = append(ids, "4")
	infos["4"] = info(user, "1000 malte", "nano-8.0-1.fc41.x86_64")
	if ev := scan(); len(ev) != 0 || loadPkgHist().DNF {
		t.Fatalf("lock off reads nothing and drops the cursor: %v %+v", ev, loadPkgHist())
	}
	a.state.Catalog.StoresReadOnly = true
	if ev := scan(); len(ev) != 0 {
		t.Fatalf("nothing old after the lock comes back: %v", ev)
	}
}

// Logs without a user in the record take it from the sudo log.
func TestScanPkgHistoryPacmanSudo(t *testing.T) {
	dir := fakePkgRoot(t)
	defer func(p string, c func(string, ...string) (string, error)) {
		pacmanLogFile, pkgHistCmd = p, c
	}(pacmanLogFile, pkgHistCmd)
	pacmanLogFile = filepath.Join(dir, "pacman.log")
	at := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	pkgHistCmd = func(name string, args ...string) (string, error) {
		return at.Add(-10*time.Second).Format("2006-01-02T15:04:05-0700") + " pc sudo[1]:    malte : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/pacman -S htop\n", nil
	}
	os.WriteFile(pkgHistFile, []byte(`{"since":{"pacman":"2020-01-01T00:00:00Z"}}`), 0o600)
	ts := at.Format("2006-01-02T15:04:05-0700")
	os.WriteFile(pacmanLogFile, []byte("["+ts+"] [ALPM] transaction started\n["+ts+"] [ALPM] installed htop (3.3.0-1)\n["+ts+"] [ALPM] transaction completed\n"), 0o600)
	a := &Agent{host: &host{family: "arch"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.Catalog = &api.Catalog{StoresReadOnly: true}
	a.scanPkgHistory()
	if len(a.state.Events) != 1 || !strings.HasSuffix(a.state.Events[0], "package transaction outside LiMDM by malte: install htop") {
		t.Fatalf("%q", a.state.Events)
	}
	if !loadPkgHist().Since["pacman"].Equal(at) {
		t.Fatalf("cursor: %+v", loadPkgHist())
	}
}

// SEC-3: inside an agent run only a transaction without a user and
// without a sudo call of the tool since the run began is the agent's.
func TestOwnTx(t *testing.T) {
	s := lt("2024-05-01 10:00:00")
	runs := []agentPkgRun{{Start: s, End: s.Add(time.Hour)}}
	at := s.Add(10 * time.Minute)
	sudo := []sudoEntry{
		{At: s.Add(-20 * time.Minute), User: "eve", Cmd: "pacman"}, // before the run: a query, not this transaction
		{At: s.Add(5 * time.Minute), User: "malte", Cmd: "dnf"},
	}
	for _, c := range []struct {
		tx   pkgTx
		want bool
	}{
		{pkgTx{Tool: "pacman", At: at}, true},
		{pkgTx{Tool: "zypper", At: at, User: "root"}, true},
		{pkgTx{Tool: "dnf", At: at, User: "malte"}, false},       // loginuid of a user
		{pkgTx{Tool: "dnf", At: at}, false},                      // sudo dnf in the window
		{pkgTx{Tool: "pacman", At: s.Add(2 * time.Hour)}, false}, // outside every run
	} {
		if got := ownTx(runs, sudo, c.tx); got != c.want {
			t.Errorf("%+v: %v, want %v", c.tx, got, c.want)
		}
	}
}

// LNX-3: a direct dpkg -i before a later apt run is reported once it settles.
func TestScanPkgHistoryDpkgCursor(t *testing.T) {
	dir := fakePkgRoot(t)
	defer func(h, d string, c func(string, ...string) (string, error)) {
		aptHistoryLog, dpkgLog, pkgHistCmd = h, d, c
	}(aptHistoryLog, dpkgLog, pkgHistCmd)
	aptHistoryLog, dpkgLog = filepath.Join(dir, "history.log"), filepath.Join(dir, "dpkg.log")
	pkgHistCmd = func(string, ...string) (string, error) { return "", os.ErrNotExist }
	f := "2006-01-02 15:04:05"
	t0 := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	os.WriteFile(pkgHistFile, []byte(`{"since":{"apt":"2020-01-01T00:00:00Z","dpkg":"2020-01-01T00:00:00Z"}}`), 0o600)
	os.WriteFile(dpkgLog, []byte(t0.Format(f)+" install x:amd64 <none> 1.0\n"), 0o600)
	t5 := t0.Add(5 * time.Minute)
	os.WriteFile(aptHistoryLog, []byte("Start-Date: "+t5.Format(f)+"\nCommandline: apt install y\nRequested-By: malte (1000)\nInstall: y:amd64 (1.0)\nEnd-Date: "+t5.Add(time.Second).Format(f)+"\n"), 0o600)
	a := &Agent{host: &host{family: "debian"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.Catalog = &api.Catalog{StoresReadOnly: true}
	a.scanPkgHistory()
	if ev := strings.Join(a.state.Events, "\n"); !strings.Contains(ev, "by malte: install y") || strings.Contains(ev, " x") {
		t.Fatalf("first scan: %q", a.state.Events)
	}
	// 21 minutes later the dpkg line has settled: move it back in time
	a.state.Events = nil
	t0 = t0.Add(-25 * time.Minute)
	os.WriteFile(dpkgLog, []byte(t0.Format(f)+" install x:amd64 <none> 1.0\n"), 0o600)
	st := loadPkgHist()
	if !st.Since["dpkg"].Before(t0) {
		t.Fatalf("dpkg cursor ran ahead: %v", st.Since)
	}
	a.scanPkgHistory()
	if ev := strings.Join(a.state.Events, "\n"); !strings.Contains(ev, "by unknown: install x") {
		t.Fatalf("settled dpkg line lost: %q", a.state.Events)
	}
}

// SEC-4: rpm -i (no history) shows in the inventory; packages a
// transaction names, of this scan or the last, do not.
func TestScanPkgHistoryInventory(t *testing.T) {
	fakePkgRoot(t)
	defer func(c func(string, ...string) (string, error)) { pkgHistCmd = c }(pkgHistCmd)
	ids, infos := []string{"1"}, map[string]string{}
	pkgHistCmd = func(name string, args ...string) (string, error) {
		if name != "dnf" {
			return "", os.ErrNotExist
		}
		if args[3] == "list" {
			out := ""
			for _, id := range ids {
				out += id + " | x\n"
			}
			return out, nil
		}
		return infos[args[4]], nil
	}
	inv := []api.Package{{Name: "bash", Version: "5.2-1", Arch: "x86_64"}}
	pkgInventory = func(*host) ([]api.Package, error) { return slices.Clone(inv), nil }
	a := &Agent{host: &host{family: "fedora"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.Catalog = &api.Catalog{StoresReadOnly: true}
	scan := func() string {
		a.state.Events = nil
		a.scanPkgHistory()
		return strings.Join(a.state.Events, "\n")
	}
	if ev := scan(); ev != "" {
		t.Fatalf("first scan: %q", ev)
	}
	// dnf installs htop (in the history), rpm -i installs evil, bash changes
	ids = append(ids, "2")
	infos["2"] = "Begin time : " + time.Now().Format("2006-01-02 15:04:05") + "\nUser : 1000 malte\nPackages altered:\n  Install htop-0:3.3.0-1.fc41.x86_64 User fedora\n"
	inv = append(inv, api.Package{Name: "htop", Version: "3.3.0-1", Arch: "x86_64"}, api.Package{Name: "evil", Version: "1.0-1", Arch: "x86_64"})
	inv[0].Version = "5.2-2"
	ev := scan()
	if !strings.Contains(ev, "by malte: install htop") || !strings.Contains(ev, "by unknown: change (no history) bash 5.2-2") ||
		!strings.Contains(ev, "by unknown: install (no history) evil 1.0-1") || strings.Contains(ev, "(no history) htop") {
		t.Fatalf("%s", ev)
	}
	// a transaction the last scan named explains what this inventory shows
	inv = append(inv, api.Package{Name: "late", Version: "1", Arch: "x86_64"})
	_ = os.WriteFile(pkgHistFile, func() []byte {
		st := loadPkgHist()
		st.Prev = append(st.Prev, "late-0:1-1.fc41.x86_64")
		b, _ := json.Marshal(st)
		return b
	}(), 0o600)
	if ev := scan(); ev != "" {
		t.Fatalf("explained by the last scan: %q", ev)
	}
}

// SEC-5: a package layered with sudo rpm-ostree install is reported.
func TestScanPkgHistoryOstree(t *testing.T) {
	root := fakePkgRoot(t)
	_ = os.MkdirAll(filepath.Join(root, "run"), 0o755)
	_ = os.WriteFile(ostreeMarker, nil, 0o644)
	defer func(c func(string, ...string) (string, error)) { pkgHistCmd = c }(pkgHistCmd)
	layered := `[]`
	pkgHistCmd = func(name string, args ...string) (string, error) {
		if name == "rpm-ostree" {
			return `{"deployments":[{"requested-packages":` + layered + `,"requested-local-packages":[]},{"requested-packages":["old"]}]}`, nil
		}
		if name == "journalctl" {
			return time.Now().Add(-time.Minute).Format("2006-01-02T15:04:05-0700") + " pc sudo[1]:    malte : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/rpm-ostree install htop\n", nil
		}
		t.Errorf("unexpected %s %v", name, args)
		return "", os.ErrNotExist
	}
	a := &Agent{host: &host{family: "fedora"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.Catalog = &api.Catalog{StoresReadOnly: true}
	a.scanPkgHistory()
	layered = `["htop"]`
	a.scanPkgHistory()
	if len(a.state.Events) != 1 || !strings.HasSuffix(a.state.Events[0], "package transaction outside LiMDM by malte: install htop") {
		t.Fatalf("%q", a.state.Events)
	}
}

// The guards' time stamps of automatic update units count as runs.
func TestAutoRuns(t *testing.T) {
	root := fakePkgRoot(t)
	f := filepath.Join(root, pkgAutoPath)
	_ = os.MkdirAll(filepath.Dir(f), 0o755)
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	_ = os.WriteFile(f, []byte(strconv.FormatInt(old.Unix(), 10)+"\n"+strconv.FormatInt(now.Unix(), 10)+"\n"), 0o600)
	runs := autoRuns()
	if len(runs) != 1 || !ownTx(runs, nil, pkgTx{Tool: "apt", At: now.Add(time.Minute)}) {
		t.Fatalf("%+v", runs)
	}
	if b, _ := os.ReadFile(f); strings.Contains(string(b), strconv.FormatInt(old.Unix(), 10)) {
		t.Fatal("old stamp kept")
	}
}

// LNX-4: history queries run quiet and without dnf's plugins.
func TestDNFArgs(t *testing.T) {
	root := fakePkgRoot(t)
	if a := dnfArgs("history", "list"); !slices.Equal(a, []string{"-q", "--noplugins", "history", "list"}) {
		t.Fatalf("dnf4: %v", a)
	}
	_ = os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/bin/dnf5"), nil, 0o755)
	_ = os.Symlink("dnf5", filepath.Join(root, "usr/bin/dnf"))
	if a := dnfArgs("history", "list"); a[1] != "--no-plugins" {
		t.Fatalf("dnf5: %v", a)
	}
}

// Two installed kernels (installonly) are no change.
func TestInventoryTxsInstallonly(t *testing.T) {
	inv := func(v ...string) map[string]string {
		m := map[string]string{}
		for _, x := range v {
			m["kernel-core\tx86_64\t"+x] = "kernel-core"
		}
		return m
	}
	if got := inventoryTxs(inv("6.1", "6.2"), inv("6.2", "6.1"), nil, "fedora", time.Now()); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	got := inventoryTxs(inv("6.1"), inv("6.1", "6.3"), nil, "fedora", time.Now())
	if len(got) != 1 || got[0].Action != "change (no history)" || got[0].Pkgs[0] != "kernel-core 6.3" || got[0].Tool != "rpm" {
		t.Fatalf("%+v", got)
	}
}

// A sudo line a user forged with logger -t sudo has the user's _UID and
// comm, so the journal query must ask for the trusted fields.
func TestSudoLogTrustedFields(t *testing.T) {
	defer func(c func(string, ...string) (string, error)) { pkgHistCmd = c }(pkgHistCmd)
	at := time.Now().UTC().Truncate(time.Second)
	line := func(user string) string {
		return at.Format("2006-01-02T15:04:05-0700") + " pc sudo[1]:    " + user + " : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/pacman -S htop\n"
	}
	pkgHistCmd = func(name string, args ...string) (string, error) {
		out := line("malte") // from sudo itself: _UID=0 _COMM=sudo
		if !slices.Contains(args, "_UID=0") || !slices.Contains(args, "_COMM=sudo") {
			out += line("eve") // logger -t sudo as uid 1000: _COMM=logger
		}
		return out, nil
	}
	got := sudoLog([]pkgTx{{Tool: "pacman", At: at}})
	if len(got) != 1 || got[0].User != "malte" {
		t.Fatalf("forged sudo line taken: %+v", got)
	}
}
