package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func fakePkgRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	oldRoot, oldOstree, oldState, oldHist, oldInv := pkgRoot, ostreeMarker, pkgGuardState, pkgHistFile, pkgInventory
	pkgRoot, ostreeMarker, pkgGuardState = root, filepath.Join(root, "run/ostree-booted"), filepath.Join(root, "pkg-guard.json")
	pkgHistFile = filepath.Join(root, "pkg-history.json")
	pkgInventory = func(*host) ([]api.Package, error) { return nil, os.ErrNotExist }
	t.Cleanup(func() {
		pkgRoot, ostreeMarker, pkgGuardState, pkgHistFile, pkgInventory = oldRoot, oldOstree, oldState, oldHist, oldInv
	})
	return root
}

func TestBeginPkgRunSharedToken(t *testing.T) {
	root := fakePkgRoot(t)
	f := filepath.Join(root, pkgRunPath)
	tok1, done1 := beginPkgRun()
	tok2, done2 := beginPkgRun()
	if tok1 == "" || tok1 != tok2 {
		t.Fatalf("overlapping runs share one token: %q %q", tok1, tok2)
	}
	b, err := os.ReadFile(f)
	if err != nil || string(b) != tok1 {
		t.Fatalf("token file %q %v", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, pkgRunEnvPath)); string(b) != pkgRunEnv+"="+tok1+"\n" {
		t.Fatalf("environment file %q", b)
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	done1()
	done1() // a second call must not end the other run
	if !exists(f) {
		t.Fatal("token file gone while a run lasts")
	}
	done2()
	if exists(f) || exists(filepath.Join(root, pkgRunEnvPath)) {
		t.Fatal("token file stays after the last run")
	}
	tok3, done3 := beginPkgRun()
	defer done3()
	if tok3 == tok1 {
		t.Fatal("a new run needs a new token")
	}
}

func TestWithPkgRun(t *testing.T) {
	fakePkgRoot(t)
	base := make([]string, 1, 4)
	base[0] = "A=1"
	for _, c := range []struct {
		root bool
		name string
		args []string
		want bool
	}{
		{true, "dnf", []string{"install", "-y", "x"}, true},
		{true, "apt-get", []string{"upgrade", "-y"}, true},
		{true, "pacman", []string{"-Syu", "--noconfirm"}, true},
		{true, "xbps-install", []string{"-yu"}, true},
		{true, "zypper", []string{"--non-interactive", "install", "x"}, true},
		{true, "unattended-upgrade", []string{"-v"}, true},
		{true, "dnf", []string{"remove", "--assumeno", "x"}, false},
		{true, "dnf", []string{"check-update"}, false},
		{true, "flatpak", []string{"install", "x"}, false},
		{false, "dnf", []string{"install", "x"}, false},
	} {
		env, done := withPkgRun(c.root, c.name, c.args, base)
		got := slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, pkgRunEnv+"=") && len(e) > len(pkgRunEnv)+1 })
		done()
		if got != c.want {
			t.Errorf("%v %s %v: token %v, want %v", c.root, c.name, c.args, got, c.want)
		}
		if base[:cap(base)][1] != "" {
			t.Fatal("caller's env backing array changed")
		}
	}
}

func TestPkgGuardScript(t *testing.T) {
	dir := t.TempDir()
	marker, tokFile, script := filepath.Join(dir, "store-lock"), filepath.Join(dir, "pkg-run"), filepath.Join(dir, "pkg-guard")
	autoFile, cgroup := filepath.Join(dir, "run", "pkg-auto"), filepath.Join(dir, "cgroup")
	if err := os.WriteFile(script, []byte(pkgGuardSh(marker, tokFile, autoFile, cgroup)), 0o755); err != nil {
		t.Fatal(err)
	}
	guard := func(env ...string) (string, bool) {
		cmd := exec.Command("sh", script)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err == nil
	}
	if _, ok := guard(); !ok {
		t.Fatal("lock off must pass")
	}
	_ = os.WriteFile(marker, nil, 0o600)
	if out, ok := guard(); ok || !strings.Contains(out, pkgGuardMsg) {
		t.Fatalf("lock on without a run: %v %q", ok, out)
	}
	_ = os.WriteFile(tokFile, []byte("abc"), 0o600)
	if _, ok := guard(pkgRunEnv + "=abc"); !ok {
		t.Fatal("the agent's run must pass")
	}
	if _, ok := guard(pkgRunEnv + "=wrong"); ok {
		t.Fatal("a wrong token must not pass")
	}
	if _, ok := guard(); ok {
		t.Fatal("no token must not pass")
	}
	_ = os.WriteFile(tokFile, nil, 0o600)
	if _, ok := guard(pkgRunEnv + "="); ok {
		t.Fatal("an empty token must not pass")
	}
	// the distribution's automatic updates pass and leave a time stamp
	_ = os.WriteFile(cgroup, []byte("0::/user.slice/user-1000.slice/session-2.scope\n"), 0o644)
	if _, ok := guard(); ok {
		t.Fatal("a session must not pass")
	}
	for _, unit := range []string{"apt-daily-upgrade.service", "dnf-automatic-install.service", "dnf5-automatic.service"} {
		_ = os.WriteFile(cgroup, []byte("0::/system.slice/"+unit+"\n"), 0o644)
		if _, ok := guard(); !ok {
			t.Fatalf("%s must pass", unit)
		}
	}
	if b, _ := os.ReadFile(autoFile); len(strings.Fields(string(b))) != 3 {
		t.Fatalf("time stamps %q", b)
	}
	_ = os.WriteFile(cgroup, []byte("0::/system.slice/dnf-automatic.service.fake/x\n"), 0o644)
	if _, ok := guard(); ok {
		t.Fatal("a unit name only containing it must not pass")
	}
}

func TestDNF4PluginParses(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	f := filepath.Join(t.TempDir(), "limdm_lock.py")
	_ = os.WriteFile(f, []byte(dnf4Plugin()), 0o644)
	if out, err := exec.Command(py, "-I", "-c", "import ast,sys; ast.parse(open(sys.argv[1]).read())", f).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestApplyPkgGuard(t *testing.T) {
	root := fakePkgRoot(t)
	for _, d := range []string{"etc/apt/apt.conf.d", "etc/pacman.d", "usr/bin", "usr/lib/python3.12/site-packages/dnf-plugins"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	_ = os.WriteFile(filepath.Join(root, "etc/pacman.conf"), nil, 0o644)
	_ = os.WriteFile(filepath.Join(root, "usr/bin/dnf5"), nil, 0o755)
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	py := filepath.Join(root, "usr/lib/python3.12/site-packages/dnf-plugins/limdm_lock.py")
	all := []string{storeLockMarker, pkgGuardPath, aptGuardPath, pacmanGuardPath, dnf5GuardPath, dnf4ConfPath}

	a.applyPkgGuard(true)
	for _, p := range all {
		if !exists(filepath.Join(root, p)) {
			t.Errorf("%s missing", p)
		}
	}
	if !exists(py) {
		t.Error("dnf4 plugin missing")
	}
	if fi, _ := os.Stat(filepath.Join(root, pkgGuardPath)); fi == nil || fi.Mode().Perm() != 0o755 {
		t.Error("guard not executable")
	}
	if b, _ := os.ReadFile(filepath.Join(root, aptGuardPath)); !strings.Contains(string(b), `DPkg::Pre-Invoke { "/usr/libexec/limdm/pkg-guard"; };`) {
		t.Errorf("apt hook %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(root, pacmanGuardPath)); !strings.Contains(string(b), "When = PreTransaction") || !strings.Contains(string(b), "AbortOnFail") {
		t.Errorf("pacman hook %q", b)
	}
	if ev := a.pendingEvents(); len(ev) != 0 {
		t.Fatalf("first write reports nothing: %v", ev)
	}

	a.applyPkgGuard(true)
	if ev := a.pendingEvents(); len(ev) != 0 {
		t.Fatalf("unchanged: %v", ev)
	}

	// root removes the apt hook, edits the guard and makes the pacman hook writable
	_ = os.Remove(filepath.Join(root, aptGuardPath))
	_ = os.WriteFile(filepath.Join(root, pkgGuardPath), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.Chmod(filepath.Join(root, pacmanGuardPath), 0o666)
	a.applyPkgGuard(true)
	ev := strings.Join(a.pendingEvents(), "\n")
	for _, p := range []string{aptGuardPath, pkgGuardPath, pacmanGuardPath} {
		if !strings.Contains(ev, "store lock guard "+p+" removed or changed, restored") {
			t.Errorf("no event for %s: %s", p, ev)
		}
		if !exists(filepath.Join(root, p)) {
			t.Errorf("%s not restored", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(root, pkgGuardPath)); string(b) != pkgGuardSh(storeLockMarker, pkgRunPath, pkgAutoPath, "/proc/self/cgroup") {
		t.Error("guard content not restored")
	}

	// an agent update with new guard content and a Python upgrade (a new
	// dnf-plugins directory) write silently
	n := len(a.pendingEvents())
	sums := map[string]string{}
	b, _ := os.ReadFile(pkgGuardState)
	_ = json.Unmarshal(b, &sums)
	old := "#!/bin/sh\n# an older agent's guard\n"
	_ = os.WriteFile(filepath.Join(root, pkgGuardPath), []byte(old), 0o755)
	sums[pkgGuardPath] = sha256Hex(old)
	b, _ = json.Marshal(sums)
	_ = os.WriteFile(pkgGuardState, b, 0o600)
	py13 := filepath.Join(root, "usr/lib/python3.13/site-packages/dnf-plugins")
	_ = os.MkdirAll(py13, 0o755)
	a.applyPkgGuard(true)
	if ev := a.pendingEvents(); len(ev) != n {
		t.Fatalf("agent or Python upgrade reported: %v", ev[n:])
	}
	if !exists(filepath.Join(py13, "limdm_lock.py")) {
		t.Fatal("new python dir not covered")
	}

	_ = os.MkdirAll(filepath.Join(filepath.Dir(py), "__pycache__"), 0o755)
	pyc := filepath.Join(filepath.Dir(py), "__pycache__", "limdm_lock.cpython-312.pyc")
	_ = os.WriteFile(pyc, nil, 0o644)
	a.applyPkgGuard(false)
	for _, p := range append(all, filepath.Dir(pkgGuardPath)) {
		if exists(filepath.Join(root, p)) {
			t.Errorf("%s left after the lock went off", p)
		}
	}
	if exists(py) || exists(pyc) {
		t.Error("dnf4 plugin left")
	}

	// on again after off: a fresh install, no tamper report
	before := len(a.pendingEvents())
	a.applyPkgGuard(true)
	if len(a.pendingEvents()) != before {
		t.Error("turning the lock on again reported a removal")
	}
}

func TestApplyPkgGuardOstree(t *testing.T) {
	root := fakePkgRoot(t)
	_ = os.MkdirAll(filepath.Join(root, "run"), 0o755)
	_ = os.WriteFile(ostreeMarker, nil, 0o644)
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.applyPkgGuard(true)
	if exists(filepath.Join(root, pkgGuardPath)) || exists(filepath.Join(root, storeLockMarker)) {
		t.Fatal("no guards on an image based system")
	}
}

// TestWithPkgRunNotesHistory: a wrapped run is recorded for the history
// scan, so the agent's own transactions are not reported as outside ones.
func TestWithPkgRunNotesHistory(t *testing.T) {
	fakePkgRoot(t)
	_, end := withPkgRun(true, "dnf", []string{"install", "-y", "x"}, nil)
	runs := loadPkgHist().Runs
	if len(runs) != 1 || !runs[0].End.IsZero() || !ownRun(runs, time.Now()) {
		t.Fatalf("open run: %+v", runs)
	}
	end()
	if runs = loadPkgHist().Runs; len(runs) != 1 || runs[0].End.IsZero() {
		t.Fatalf("ended run: %+v", runs)
	}
	if _, end := withPkgRun(true, "dnf", []string{"check-update"}, nil); len(loadPkgHist().Runs) != 1 {
		t.Fatal("a query is no run")
	} else {
		end()
	}
}

// SEC-8: the token reaches a transient unit through a root only file, not
// through systemd-run's argv.
func TestTxUnitArgsTokenFile(t *testing.T) {
	args := txUnitArgs("limdm-pkg-x", "/tmp/x.log", []string{"A=1", pkgRunEnv + "=secret"}, "dnf", []string{"install", "x"})
	j := strings.Join(args, " ")
	if strings.Contains(j, "secret") || !strings.Contains(j, "--property=EnvironmentFile="+pkgRunEnvPath) || !strings.Contains(j, "--setenv=A=1") {
		t.Fatalf("%v", args)
	}
}

// SEC-9, SEC-3: at the start a token stays while an earlier unit runs,
// and goes at once without one; open runs of the old process close.
func TestAdoptPkgRun(t *testing.T) {
	root := fakePkgRoot(t)
	var active atomic.Bool // read by adoptPkgRun's goroutine
	active.Store(true)
	defer func(f func() bool, d time.Duration) { pkgUnitsActive, pkgAdoptPoll = f, d }(pkgUnitsActive, pkgAdoptPoll)
	pkgUnitsActive, pkgAdoptPoll = active.Load, 10*time.Millisecond
	f := filepath.Join(root, pkgRunPath)
	_ = os.MkdirAll(filepath.Dir(f), 0o755)
	_ = os.WriteFile(f, []byte("oldtoken"), 0o600)
	_ = notePkgRun() // the old process's run, never ended
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	adoptPkgRun(ctx)
	tok, done := beginPkgRun()
	if tok != "oldtoken" {
		t.Fatalf("a running unit's token was replaced: %q", tok)
	}
	done()
	active.Store(false)
	for i := 0; exists(f) && i < 200; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if exists(f) {
		t.Fatal("token stays after the units ended")
	}
	for i := 0; i < 200 && loadPkgHist().Runs[0].End.IsZero(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if loadPkgHist().Runs[0].End.IsZero() {
		t.Fatal("old run left open")
	}

	_ = os.WriteFile(f, []byte("stale"), 0o600)
	adoptPkgRun(ctx)
	if exists(f) {
		t.Fatal("stale token without a unit stays")
	}
}

// SEC-1: sh -c dnf for an rpm artifact and artifact scripts carry the token.
func TestRunPkgRun(t *testing.T) {
	root := fakePkgRoot(t)
	out, err := runPkgRun(time.Minute, "sh", "-c", `printf '%s %s' "$(cat "$1")" "$`+pkgRunEnv+`"`, "sh", filepath.Join(root, pkgRunPath))
	f := strings.Fields(out)
	if err != nil || len(f) != 2 || f[0] != f[1] || f[0] == "" {
		t.Fatalf("token in env must match the file: %q %v", out, err)
	}
	if runs := loadPkgHist().Runs; len(runs) != 1 || runs[0].End.IsZero() {
		t.Fatalf("run not noted: %+v", runs)
	}
	if exists(filepath.Join(root, pkgRunPath)) {
		t.Fatal("token file stays")
	}
}

// LNX-2: a failed release must not leave the guards: the package's pre
// remove script removes every one on all three init paths.
func TestPreremoveReleasesGuards(t *testing.T) {
	b, err := os.ReadFile("../../packaging/agent-preremove.sh")
	if err != nil {
		t.Fatal(err)
	}
	pre := string(b)
	for _, p := range []string{storeLockMarker, pkgGuardPath, aptGuardPath, pacmanGuardPath, dnf5GuardPath, dnf4ConfPath, dnf4PluginGlob + "/limdm_lock.py", pkgRunPath, pkgRunEnvPath} {
		if !strings.Contains(pre, p) {
			t.Errorf("%s not removed", p)
		}
	}
	if n := strings.Count(pre, "\n    release_pkg_guard\n") + strings.Count(pre, "\nrelease_pkg_guard\n"); n != 3 {
		t.Errorf("release_pkg_guard called %d times, want 3 (runit, OpenRC, systemd)", n)
	}
}
