package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func events(a *Agent) string { return strings.Join(a.state.Events, "\n") }

// fakeCmd puts an executable script named name first in PATH.
func fakeCmd(t *testing.T, name, body string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

// A1: without units a self update waits for running hooks.
func TestUpdateWaitsForHooks(t *testing.T) {
	a, _ := hookAgent(t)
	u := api.AgentUpdate{Version: "999.0.0"}
	hooksRunning.Add(1)
	err := a.installUpdate(t.Context(), u)
	hooksRunning.Add(-1)
	if err != nil {
		t.Fatalf("a running hook must defer the update without an error: %v", err)
	}
	if err := a.installUpdate(t.Context(), u); err == nil {
		t.Fatal("without hooks the update must go on (and fail here on the missing key)")
	}
}

// A2: the package names an upload installed decide its removal and state;
// an upload without one and without an uninstall script is never "removed".
func TestUploadNames(t *testing.T) {
	a, _ := hookAgent(t)
	src := api.AppSource{Kind: api.AppKindUpload, Uploads: []api.ArtifactRef{{SHA256: strings.Repeat("a", 64), Kind: "deb", Arch: "any", PkgName: "declared"}}}
	app := api.CatalogApp{ID: "up", Name: "Up", Mode: api.AppRequired, Seq: 1, Sources: []api.AppSource{src}}
	if n := a.removalNames("up", src); len(n) != 1 || n[0] != "declared" {
		t.Fatalf("declared %v", n)
	}
	a.hookName("up", "real")
	a.hookName("up", "real")
	if n := a.removalNames("up", src); len(n) != 1 || n[0] != "real" {
		t.Fatalf("stored names first %v", n)
	}
	a.hookDone(app, "")
	fakeCmd(t, "dpkg-query", `[ "$4" = real ] && printf ii`)
	if !a.appState(app, nil).Installed {
		t.Fatal("installed package: installed")
	}
	fakeCmd(t, "dpkg-query", `exit 1`)
	if a.appState(app, nil).Installed {
		t.Fatal("a removed package must show the app as not installed")
	}

	a.forgetHooked("up")
	app.Sources[0].Uploads[0].PkgName = ""
	a.hookDone(app, "")
	err := a.uninstallHooked("up", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "no package name") || strings.Contains(events(a), "removed") {
		t.Fatalf("no name, no hook: %v\n%s", err, events(a))
	}
	if _, ok := a.hookCopy("up"); !ok {
		t.Fatal("the copy must stay")
	}
	if pkgNameCheck(pkgMeta{Name: "evil"}, "tool") == nil || !errors.Is(pkgNameCheck(pkgMeta{Name: "evil"}, "tool"), errPreflight) ||
		pkgNameCheck(pkgMeta{Name: "tool"}, "tool") != nil || pkgNameCheck(pkgMeta{Name: "x"}, "") != nil {
		t.Fatal("pkgNameCheck")
	}
}

// A3: on a musl Void device only musl and any uploads fit.
func TestFitRefsMusl(t *testing.T) {
	a, _ := hookAgent(t)
	a.host = &host{ID: "void", family: "void"}
	arch := hostArch()
	fakeCmd(t, "xbps-uhelper", `echo `+arch+`-musl`)
	src := api.AppSource{Kind: api.AppKindUpload, Uploads: []api.ArtifactRef{
		{SHA256: strings.Repeat("a", 64), Kind: "xbps", Arch: arch + "-musl", PkgName: "m"},
		{SHA256: strings.Repeat("b", 64), Kind: "xbps", Arch: arch, PkgName: "g"},
		{SHA256: strings.Repeat("c", 64), Kind: "xbps", Arch: "noarch", PkgName: "n"},
		{SHA256: strings.Repeat("d", 64), Kind: "deb", Arch: "any", PkgName: "d"},
	}}
	var got []string
	for _, r := range a.fitRefs(src) {
		got = append(got, r.PkgName)
	}
	if strings.Join(got, " ") != "m n" {
		t.Fatalf("fits %v", got)
	}
	hostShell = filepath.Join(t.TempDir(), "none") // not ELF: the loader glob decides
	t.Cleanup(func() { hostShell = "/bin/sh" })
	if l := hostLibc(); l != "musl" && l != "glibc" {
		t.Fatal(l)
	}
}

// secretServer answers the secret fetch with status per phase.
func secretServer(t *testing.T, a *Agent, status map[string]int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req api.SecretFetchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if c := status[req.Phase]; c != 0 && c != http.StatusOK {
			w.WriteHeader(c)
			return
		}
		_ = json.NewEncoder(w).Encode(api.SecretFetchResponse{Secrets: []api.SecretValue{{Name: "TOKEN", Version: 1, Value: "s3cret"}}})
	}))
	t.Cleanup(srv.Close)
	a.cfg.Server, a.client = srv.URL, srv.Client()
}

func secretApp(log string) api.CatalogApp {
	app := scriptApp(log, "")
	app.Sources[0].Check = nil
	app.Sources[0].Secrets = []api.SecretRef{{Name: "TOKEN", Version: 1}}
	return app
}

// A4, A5: the uninstall script of an app whose secrets the server no
// longer has is skipped, the removal goes on with one event; a failed
// secret fetch is no failed try.
func TestUninstallSecretGone(t *testing.T) {
	a, root := hookAgent(t)
	log := filepath.Join(root, "log")
	status := map[string]int{api.HookPre: http.StatusInternalServerError}
	secretServer(t, a, status)
	app := secretApp(log)
	if err := a.installHooked(app); !errors.Is(err, errRetry) || a.appState(app, nil).Failures != 0 {
		t.Fatalf("a failed secret fetch: %v %+v", err, a.appState(app, nil))
	}
	status[api.HookPre] = http.StatusOK
	if err := a.installHooked(app); err != nil || readLog(t, log) != "pre install post" {
		t.Fatalf("install: %v", err)
	}
	status[api.HookUninstall] = http.StatusNotFound
	a.state.Events = nil
	if err := a.uninstallHooked("tool", nil, nil); err != nil || readLog(t, log) != "" {
		t.Fatalf("uninstall: %v", err)
	}
	if ev := events(a); strings.Count(ev, "\n") != 0 || !strings.Contains(ev, "removed Tool, its uninstall script was skipped") {
		t.Fatalf("one event: %q", ev)
	}
	if _, ok := a.hookCopy("tool"); ok {
		t.Fatal("forgotten after the removal")
	}
	var fails int
	a.withHooks(func(h *hookState) { fails = len(h.Fails) })
	if fails != 0 {
		t.Fatal("no failed try counted")
	}
}

// A4: an unlisted app whose uninstall script failed too often is forgotten
// with a final event, not retried forever.
func TestRemoveGoneGivesUp(t *testing.T) {
	a, root := hookAgent(t)
	if err := a.installHooked(scriptApp(filepath.Join(root, "log"), "")); err != nil {
		t.Fatal(err)
	}
	a.withHooks(func(h *hookState) { h.Fails["tool:"+api.HookUninstall] = api.MaxHookTries })
	a.removeGone(&api.Catalog{}, nil)
	if _, ok := a.hookCopy("tool"); ok || !strings.Contains(events(a), "remove of Tool requested by IT failed: its uninstall script failed 3 times") || a.store.job("tool") != nil {
		t.Fatalf("not given up: %s", events(a))
	}
}

// A5: what does not count as a failed try, what counts as final.
func TestHookFailKinds(t *testing.T) {
	a, _ := hookAgent(t)
	count := func() int {
		var n int
		a.withHooks(func(h *hookState) { n = h.Fails["x:pre"] })
		return n
	}
	a.hookFail("x", "pre", fmt.Errorf("download: %w", errRetry))
	a.hookFail("x", "pre", fmt.Errorf("install: %w", errPkgLocked))
	if count() != 0 {
		t.Fatal("retries counted")
	}
	a.hookFail("x", "pre", errors.New("exit code 1"))
	if count() != 1 {
		t.Fatal("a failure counts once")
	}
	a.hookFail("x", "pre", fmt.Errorf("%w: wrong arch", errPreflight))
	if count() != api.MaxHookTries {
		t.Fatal("a refused package is final at once")
	}
	if _, final := (artifactFail{N: 1, At: time.Now(), Final: true}).retry("deb"); !final {
		t.Fatal("applyArtifacts: a refused package is final")
	}
	if _, final := (artifactFail{N: 1, At: time.Now()}).retry("deb"); final {
		t.Fatal("a failed download backs off")
	}
}

// A6: a hook unit of the app still running defers install and removal
// without a failed try.
func TestHookUnitStillRunning(t *testing.T) {
	a, root := hookAgent(t)
	log := filepath.Join(root, "log")
	old := hookUnitList
	t.Cleanup(func() { hookUnitList = old })
	hookUnitList = func() ([]string, error) {
		return []string{hookUnitName("tool", api.HookPost), "limdm-hook-tool-x-pre"}, nil
	}
	app := scriptApp(log, "")
	if err := a.installHooked(app); !errors.Is(err, errRetry) || readLog(t, log) != "" || a.appState(app, nil).Failures != 0 {
		t.Fatalf("install: %v", err)
	}
	hookUnitList = func() ([]string, error) { return nil, nil }
	if err := a.installHooked(app); err != nil {
		t.Fatal(err)
	}
	readLog(t, log)
	hookUnitList = func() ([]string, error) { return []string{hookUnitName("tool", api.HookPre)}, nil }
	if err := a.uninstallHooked("tool", nil, nil); !errors.Is(err, errRetry) || readLog(t, log) != "" {
		t.Fatalf("uninstall: %v", err)
	}
	hookUnitList = func() ([]string, error) { return []string{hookUnitName("tool-x", api.HookPre)}, nil }
	if hookUnitActive("tool") {
		t.Fatal("another app's unit")
	}
}

// A7: stale run dirs go at start unless a hook unit runs; a secret cut at
// the start of a full output is masked.
func TestSweepHooksAndRedaction(t *testing.T) {
	_, _ = hookAgent(t)
	old := hookUnitList
	t.Cleanup(func() { hookUnitList = old })
	stale := []string{filepath.Join(hookWorkRoot, "run-1"), filepath.Join(hookEnvRoot, "run-2")}
	for _, d := range stale {
		_ = os.MkdirAll(d, 0o700)
	}
	hookUnitList = func() ([]string, error) { return []string{"limdm-hook-a-pre"}, nil }
	sweepHooks()
	if !exists(stale[0]) || !exists(stale[1]) {
		t.Fatal("swept while a hook runs")
	}
	hookUnitList = func() ([]string, error) { return nil, nil }
	sweepHooks()
	if exists(stale[0]) || exists(stale[1]) {
		t.Fatal("stale dirs left")
	}

	full := "ter22 rest" + strings.Repeat("x", api.MaxScriptOutput)
	if got := redactSecrets(full, []string{"hunter22"}); !strings.HasPrefix(got, "[secret] rest") {
		t.Fatalf("cut secret: %q", got[:20])
	}
	if got := redactSecrets("r22 short", []string{"hunter22"}); got != "r22 short" {
		t.Fatalf("an output not cut keeps its start: %q", got)
	}
	if got := redactSecrets("a hunter22 b", []string{"hunter22"}); got != "a [secret] b" {
		t.Fatal(got)
	}
}

// A10: the reboot names the app, is recorded only once scheduled, keeps
// IT's MaxDefers 0, and an ignored request leaves an event.
func TestHookRebootDetails(t *testing.T) {
	a, _ := hookAgent(t)
	old := shutdownIn
	t.Cleanup(func() { shutdownIn = old })
	shutdownIn = func(int) error { return errors.New("no shutdown") }
	app := api.CatalogApp{ID: "r", Name: "R", Seq: 1, Sources: []api.AppSource{{Kind: api.AppKindScript,
		Install: hk(`echo required >"$LIMDM_REBOOT_FILE"`)}}}
	if err := a.installHooked(app); err != nil || !strings.Contains(events(a), "refused the restart requested by R from the server: the app may not restart") {
		t.Fatalf("not allowed: %v %s", err, events(a))
	}
	a.forgetHooked("r")
	app.Sources[0].AllowReboot = true
	if err := a.installHooked(app); err != nil {
		t.Fatal(err)
	}
	var at time.Time
	a.withHooks(func(h *hookState) { at = h.RebootAt })
	if !at.IsZero() || !strings.Contains(events(a), "restart requested by R from the server: no shutdown") {
		t.Fatalf("a failed schedule must not count: %v", at)
	}
	shutdownIn = func(int) error { return nil }
	a.polView.Store(&api.Policy{Updates: api.Updates{RebootDefer: api.RebootDefer{NoticeMinutes: 10}}})
	a.forgetHooked("r")
	if err := a.installHooked(app); err != nil || !strings.Contains(events(a), "reboot scheduled at") || !strings.Contains(events(a), "to finish installing R") || a.rebootApp() != "R" {
		t.Fatalf("%v %s", err, events(a))
	}
	if d := a.hookRebootDefer(); d == nil || d.MaxDefers != 0 || d.NoticeMinutes != 10 {
		t.Fatalf("IT's MaxDefers 0 must stay: %+v", d)
	}
	if err := a.scheduleReboot(time.Now().Add(48*time.Hour), api.RebootDefer{}, ""); err != nil || a.rebootApp() != "" {
		t.Fatal("an update reboot names no app")
	}
}

// A11: package uploads are skipped on image based systems, not counted.
func TestApplyArtifactsImageBased(t *testing.T) {
	a, root := hookAgent(t)
	_ = os.MkdirAll(filepath.Dir(ostreeMarker), 0o755)
	_ = os.WriteFile(ostreeMarker, nil, 0o644)
	_ = root
	err := a.applyArtifacts([]api.Artifact{{SHA256: strings.Repeat("a", 64), Name: "tool", Kind: "deb", Size: 1}})
	if err == nil || !strings.Contains(err.Error(), "image based") || len(a.state.ArtifactFails) != 0 {
		t.Fatalf("%v %v", err, a.state.ArtifactFails)
	}
}
