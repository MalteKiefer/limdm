package agent

import (
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// hookAgent is an agent that runs hooks as children in temporary dirs.
func hookAgent(t *testing.T) (*Agent, string) {
	t.Helper()
	root := fakePkgRoot(t)
	oldWork, oldEnv, oldUnits := hookWorkRoot, hookEnvRoot, hookUnits
	hookWorkRoot, hookEnvRoot, hookUnits = filepath.Join(root, "work"), filepath.Join(root, "run-hooks"), func() bool { return false }
	t.Cleanup(func() { hookWorkRoot, hookEnvRoot, hookUnits = oldWork, oldEnv, oldUnits })
	a := &Agent{log: slog.New(slog.DiscardHandler), host: &host{ID: "debian", Version: "13", family: "debian"},
		cfg: Config{AllowScripts: true, DeviceID: "dev-1"}, store: store{jobs: map[string]*appJob{}}}
	return a, root
}

func hk(body string) *api.Hook { return &api.Hook{Body: "#!/bin/sh\n" + body} }

// scriptApp logs each phase to $PARAM_LOG; fail names the phase that
// fails, check always reports "not installed".
func scriptApp(log, fail string) api.CatalogApp {
	step := func(p string) *api.Hook {
		code := "0" // check: 1 is "not installed yet"
		if p == fail || p == "check" {
			code = "1"
		}
		return hk(`echo ` + p + ` >>"$PARAM_LOG"; exit ` + code)
	}
	return api.CatalogApp{ID: "tool", Name: "Tool", Mode: api.AppRequired, Seq: 1, Sources: []api.AppSource{{
		Kind: api.AppKindScript, Install: step("install"), Check: step("check"), Pre: step("pre"), Post: step("post"),
		Uninstall: hk(`echo uninstall-$PARAM_V >>"$PARAM_LOG"`), Params: map[string]string{"LOG": log, "V": "1"},
	}}}
}

func readLog(t *testing.T, f string) string {
	t.Helper()
	b, _ := os.ReadFile(f)
	_ = os.Remove(f)
	return strings.Join(strings.Fields(string(b)), " ")
}

// S1, C19: root risk apps only from a verifiable signature with Seq > 0,
// never in a user's section; refused device apps are remembered.
func TestVerifyCatalogDropsRootRisk(t *testing.T) {
	a, _ := hookAgent(t)
	plain := api.CatalogApp{ID: "plain", Sources: []api.AppSource{{Kind: "flatpak", Flatpak: "org.x.Y"}}}
	risky := scriptApp("/dev/null", "")
	c := &api.Catalog{Apps: []api.CatalogApp{plain, risky}}
	a.verifyCatalog(false, c)
	if len(c.Apps) != 1 || c.Apps[0].ID != "plain" {
		t.Fatalf("unsigned catalog kept %v", c.Apps)
	}
	if a.state.Hooks.Refused[0] != "tool" {
		t.Fatalf("refused %v", a.state.Hooks.Refused)
	}
	if why := rootRiskRefusal(risky, true, false); why != "" {
		t.Fatalf("signed with Seq: %s", why)
	}
	risky.Seq = 0
	if rootRiskRefusal(risky, true, false) == "" || rootRiskRefusal(scriptApp("", ""), true, true) == "" {
		t.Fatal("Seq 0 and user sections must be refused")
	}
	withHook := plain
	withHook.Sources = []api.AppSource{{Kind: "flatpak", Flatpak: "org.x.Y", Post: hk("true")}}
	if rootRiskRefusal(withHook, false, false) == "" || rootRiskRefusal(plain, false, false) != "" {
		t.Fatal("a Flatpak with a hook is root risk, a plain one is not")
	}
}

func TestHookRunOrder(t *testing.T) {
	a, root := hookAgent(t)
	log := filepath.Join(root, "log")

	// check exits 0: installed, nothing else runs
	app := scriptApp(log, "")
	app.Sources[0].Check = hk(`echo check >>"$PARAM_LOG"`)
	if err := a.installHooked(app); err != nil || readLog(t, log) != "check" || !a.appState(app, nil).Installed {
		t.Fatalf("check 0: %v", err)
	}

	// pre fails: nothing installed, counted for pre
	app = scriptApp(log, "pre")
	if err := a.installHooked(app); err == nil || readLog(t, log) != "check pre" {
		t.Fatalf("pre fails: %v", err)
	}
	if st := a.appState(app, nil); st.Installed || st.Phase != api.HookPre || st.Failures != 1 {
		t.Fatalf("state %+v", st)
	}

	// install fails: post skipped
	app = scriptApp(log, "install")
	if err := a.installHooked(app); err == nil || readLog(t, log) != "check pre install" {
		t.Fatalf("install fails: %v", err)
	}
	// post fails twice more: the count survives the edits, the third stops
	app = scriptApp(log, "post")
	for i := range 3 {
		if err := a.installHooked(app); err == nil || readLog(t, log) != "check pre install post" {
			t.Fatalf("post fails %d: %v", i, err)
		}
	}
	if err := a.installHooked(app); err == nil || readLog(t, log) != "" || !strings.Contains(err.Error(), "3 times") {
		t.Fatalf("after 3 tries: %v", err)
	}

	// success only after post, and the counts go
	a.forgetHooked("tool")
	app = scriptApp(log, "")
	if err := a.installHooked(app); err != nil || readLog(t, log) != "check pre install post" {
		t.Fatalf("success: %v", err)
	}
	if st := a.appState(app, nil); !st.Installed || st.Failures != 0 || st.Via != "script" {
		t.Fatalf("state %+v", st)
	}
	// an edit runs it again
	app.Sources[0].Params["V"] = "2"
	if a.appState(app, nil).Installed {
		t.Fatal("edited app must run again")
	}

	a.cfg.AllowScripts = false
	if err := a.installHooked(app); !errors.Is(err, errNoScripts) || readLog(t, log) != "" {
		t.Fatalf("no allow_scripts: %v", err)
	}
}

// The uninstall hook comes from the copy stored at the install, never
// from the catalog's current app.
func TestUninstallHookFromStoredCopy(t *testing.T) {
	a, root := hookAgent(t)
	log := filepath.Join(root, "log")
	app := scriptApp(log, "")
	if err := a.installHooked(app); err != nil {
		t.Fatal(err)
	}
	readLog(t, log)
	cur := scriptApp(log, "")
	cur.Sources[0].Uninstall = hk(`echo injected >>"$PARAM_LOG"`)
	if err := a.removeApp(cur, nil, nil); err != nil || readLog(t, log) != "uninstall-1" {
		t.Fatalf("removal: %v", err)
	}
	if _, ok := a.hookCopy("tool"); ok {
		t.Fatal("copy kept after the removal")
	}
	if err := a.removeApp(cur, nil, nil); err == nil || readLog(t, log) != "" {
		t.Fatal("no copy: no hook may run")
	}
}

// D7: a Required app that left the catalog is removed with its stored
// uninstall hook; one the last catalog listed but refused stays.
func TestRemoveGone(t *testing.T) {
	a, root := hookAgent(t)
	log := filepath.Join(root, "log")
	if err := a.installHooked(scriptApp(log, "")); err != nil {
		t.Fatal(err)
	}
	readLog(t, log)
	a.withHooks(func(h *hookState) { h.Refused = []string{"tool"} })
	a.removeGone(&api.Catalog{}, nil)
	if _, ok := a.hookCopy("tool"); !ok {
		t.Fatal("a refused app was removed")
	}
	a.withHooks(func(h *hookState) { h.Refused = nil })
	a.removeGone(&api.Catalog{}, nil)
	for i := 0; i < 100 && a.store.job("tool") != nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if got := readLog(t, log); got != "uninstall-1" {
		t.Fatalf("removal ran %q", got)
	}
}

func TestHookEnvAndToken(t *testing.T) {
	a, root := hookAgent(t)
	t.Setenv("LIMDM_LEAK_TEST", "x")
	out := filepath.Join(root, "env")
	dump := func(p string) *api.Hook { return hk(`env >"$PARAM_OUT.` + p + `"; pwd >>"$PARAM_OUT.` + p + `"`) }
	app := api.CatalogApp{ID: "e", Name: "E", Seq: 1, Sources: []api.AppSource{{Kind: api.AppKindScript,
		Pre: dump("pre"), Install: dump("install"), Post: &api.Hook{Body: dump("post").Body, PkgManager: true},
		Params: map[string]string{"OUT": out}}}}
	if err := a.installHooked(app); err != nil {
		t.Fatal(err)
	}
	pre, _ := os.ReadFile(out + ".pre")
	inst, _ := os.ReadFile(out + ".install")
	post, _ := os.ReadFile(out + ".post")
	for _, want := range []string{"PARAM_OUT=" + out, "LIMDM_APP=e", "LIMDM_PHASE=pre", "LIMDM_FAMILY=debian", "LIMDM_DEVICE_ID=dev-1", "LIMDM_REBOOT_FILE=", "LC_ALL=C", "TMPDIR=" + hookWorkRoot} {
		if !strings.Contains(string(pre), want) {
			t.Errorf("pre env lacks %s:\n%s", want, pre)
		}
	}
	if strings.Contains(string(pre), "LIMDM_LEAK_TEST") || strings.Contains(string(pre), pkgRunEnv) {
		t.Errorf("agent environment or token leaked into pre:\n%s", pre)
	}
	// A8: only a hook flagged PkgManager gets a token, the install script not
	if strings.Contains(string(inst), pkgRunEnv+"=") || !strings.Contains(string(post), pkgRunEnv+"=") {
		t.Error("only PkgManager hooks get a token")
	}
	if ents, _ := os.ReadDir(hookWorkRoot); len(ents) != 0 {
		t.Errorf("work dirs left: %v", ents)
	}
	if ents, _ := os.ReadDir(hookEnvRoot); len(ents) != 0 {
		t.Errorf("env files left: %v", ents)
	}
	if ents, _ := os.ReadDir(filepath.Join(root, pkgRunDir)); len(ents) != 0 {
		t.Errorf("own run tokens left: %v", ents)
	}
}

// S4: a background child goes with the hook, also after exit 0.
func TestHookKillsBackgroundChild(t *testing.T) {
	_, root := hookAgent(t)
	pidFile := filepath.Join(root, "pid")
	body := "#!/bin/sh\nsleep 60 >/dev/null 2>&1 &\necho $! >" + pidFile + "\n"
	res, _, err := execHook("u", body, []string{"/bin/sh"}, []string{"PATH=" + hookPath}, time.Minute, nil)
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stderr, "stopped the processes") {
		t.Fatalf("%v %+v", err, res)
	}
	b, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	time.Sleep(50 * time.Millisecond)
	if pid <= 0 || syscall.Kill(pid, 0) == nil {
		_ = exec.Command("kill", "-9", strconv.Itoa(pid)).Run()
		t.Fatalf("child %d survived", pid)
	}
}

func TestHookMissingInterpreter(t *testing.T) {
	a, _ := hookAgent(t)
	app := api.CatalogApp{ID: "b", Seq: 1, Sources: []api.AppSource{{Kind: api.AppKindScript, Install: &api.Hook{Body: "#!/nonexistent/bash\necho hi\n"}}}}
	err := a.installHooked(app)
	if err == nil || !strings.Contains(err.Error(), "interpreter /nonexistent/bash missing on debian") {
		t.Fatalf("%v", err)
	}
	if err := interpreterMissing([]string{"/usr/bin/env", "nonexistent-shell-x"}); err == nil {
		t.Fatal("env shebang: the program is checked")
	}
}

func TestSecretValuesAndRedaction(t *testing.T) {
	refs := []api.SecretRef{{Name: "TOKEN", Version: 4}}
	if _, err := secretValues(refs, []api.SecretValue{{Name: "TOKEN", Version: 3, Value: "s"}}); err == nil {
		t.Fatal("an other version must refuse the run")
	}
	if _, err := secretValues(refs, nil); err == nil {
		t.Fatal("a missing value must refuse the run")
	}
	v, err := secretValues(refs, []api.SecretValue{{Name: "TOKEN", Version: 4, Value: "hunter22"}, {Name: "X", Version: 1}})
	if err != nil || len(v) != 1 || v["TOKEN"] != "hunter22" {
		t.Fatalf("%v %v", v, err)
	}
	if _, err := hookVars(map[string]string{"TOKEN": "a"}, v); err == nil {
		t.Fatal("a name both param and secret")
	}
	if _, err := hookVars(map[string]string{"PARAM_X": "a"}, nil); err == nil {
		t.Fatal("reserved prefix")
	}
	_, _ = hookAgent(t)
	res, _, err := execHook("u", "#!/bin/sh\necho \"t=$PARAM_TOKEN\"; echo \"$PARAM_TOKEN\" >&2\n", []string{"/bin/sh"},
		[]string{"PATH=" + hookPath, "PARAM_TOKEN=hunter22"}, time.Minute, []string{"hunter22"})
	if err != nil || strings.Contains(res.Stdout+res.Stderr, "hunter22") || !strings.Contains(res.Stdout, "t=[secret]") {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestHookRebootFile(t *testing.T) {
	a, _ := hookAgent(t)
	var calls []int
	old := shutdownIn
	t.Cleanup(func() { shutdownIn = old })
	shutdownIn = func(m int) error { calls = append(calls, m); return nil }
	app := api.CatalogApp{ID: "r", Name: "R", Seq: 1, Sources: []api.AppSource{{Kind: api.AppKindScript,
		Install: hk(`echo required >"$LIMDM_REBOOT_FILE"`)}}}
	if err := a.installHooked(app); err != nil || len(calls) != 0 || a.appState(app, nil).Reboot != "" {
		t.Fatalf("without allow_reboot: %v %v", err, calls)
	}
	a.forgetHooked("r")
	app.Sources[0].AllowReboot = true
	if err := a.installHooked(app); err != nil || len(calls) != 1 || calls[0] != api.HookRebootDefer.NoticeMinutes {
		t.Fatalf("with allow_reboot: %v %v", err, calls)
	}
	if st := a.appState(app, nil); st.Reboot != api.RebootScheduled {
		t.Fatalf("state %+v", st)
	}
	if d := a.hookRebootDefer(); d == nil || d.MaxDefers != api.HookRebootDefer.MaxDefers {
		t.Fatalf("deferral %+v", d)
	}
	a.forgetHooked("r")
	if err := a.installHooked(app); err != nil || len(calls) != 1 || a.appState(app, nil).Reboot != api.RebootLimited {
		t.Fatalf("second within a day: %v %v", err, calls)
	}
}

func TestFitRefsAndPackages(t *testing.T) {
	a, _ := hookAgent(t)
	arch := hostArch()
	src := api.AppSource{Kind: api.AppKindUpload, Uploads: []api.ArtifactRef{
		{SHA256: strings.Repeat("a", 64), Kind: "deb", Arch: arch, PkgName: "tool"},
		{SHA256: strings.Repeat("b", 64), Kind: "deb", Arch: "riscv64"},
		{SHA256: strings.Repeat("c", 64), Kind: "rpm", Arch: "any", Families: []string{"fedora"}},
		{SHA256: strings.Repeat("d", 64), Kind: "xbps", Arch: "any"},
		{SHA256: strings.Repeat("e", 64), Kind: "deb", Arch: "any", Families: []string{"suse"}},
	}}
	if got := a.fitRefs(src); len(got) != 1 || got[0].PkgName != "tool" {
		t.Fatalf("fits %v", got)
	}
	if n := a.removalNames("x", src); len(n) != 1 || n[0] != "tool" {
		t.Fatalf("names %v", n)
	}
	if !artifactFits("xbps", "void") || artifactFits("xbps", "debian") || artifactFits("unknown", "debian") || !artifactFits("script", "debian") {
		t.Fatal("artifactFits")
	}
	pk := api.AppSource{Kind: "package", Fedora: "firefox", Packages: map[string]string{"debian": "firefox-esr"}}
	if got := familyPackages(pk, "arch"); len(got) != 0 {
		t.Fatalf("Packages set: no fallback for arch, got %v", got)
	}
	if got := familyPackages(pk, "debian"); len(got) != 1 || got[0] != "firefox-esr" {
		t.Fatalf("debian %v", got)
	}
	if got := familyPackages(api.AppSource{Fedora: "firefox"}, "arch"); len(got) != 1 {
		t.Fatal("legacy fallback for arch kept")
	}
}

// A run's own token passes the guard only while its file exists.
func TestPkgGuardOwnRun(t *testing.T) {
	dir := t.TempDir()
	marker, tokFile, script := filepath.Join(dir, "store-lock"), filepath.Join(dir, "pkg-run"), filepath.Join(dir, "pkg-guard")
	_ = os.WriteFile(script, []byte(pkgGuardSh(marker, tokFile, filepath.Join(dir, "auto"), filepath.Join(dir, "cgroup"))), 0o755)
	_ = os.WriteFile(marker, nil, 0o600)
	guard := func(tok string) bool {
		cmd := exec.Command("sh", script)
		cmd.Env = []string{pkgRunEnv + "=" + tok}
		return cmd.Run() == nil
	}
	_ = os.MkdirAll(tokFile+".d", 0o700)
	_ = os.WriteFile(filepath.Join(tokFile+".d", "abc123"), nil, 0o600)
	if !guard("abc123") {
		t.Fatal("an own run must pass")
	}
	if guard("../pkg-run.d/abc123") || guard("abc") {
		t.Fatal("only an existing hex token passes")
	}
	_ = os.Remove(filepath.Join(tokFile+".d", "abc123"))
	if guard("abc123") {
		t.Fatal("an ended run must not pass")
	}
}
