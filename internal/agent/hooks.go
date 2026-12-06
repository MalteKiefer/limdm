package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Custom installs and install hooks (0.49): catalog apps of kind upload or
// script and apps with check, pre, post or uninstall scripts run code as
// root (api.RootRisk). The agent takes them only from a catalog signed
// with the pinned command key (verifyCatalog), runs them only on devices
// enrolled with allow_scripts, in the order check, pre, install, post, and
// counts failed tries per app and phase. Each hook runs from a fresh work
// dir with an allowlisted environment: built in LIMDM_ variables and the
// app's params and secret params as PARAM_<NAME>. With systemd it runs in
// its own transient unit (nothing it starts survives it, an agent restart
// does not kill it); on OpenRC and runit its process group is killed after
// every exit. Only the install script and hooks flagged PkgManager get a
// package run token of their own, under the agent's package lock.

var (
	// hookWorkRoot holds a fresh 0700 work dir per run (TMPDIR): /tmp may
	// be noexec (CIS). Tests replace it.
	hookWorkRoot = stateDir + "/work"
	// hookEnvRoot holds the environment file of a run while the hook's
	// shell reads it: on tmpfs, so secret values never reach the disk.
	hookEnvRoot = "/run/limdm/hooks"
	// hookUnits: hooks run in transient systemd units; tests replace it.
	hookUnits = txUnits
	// hooksRunning counts the hooks running now: a self update waits for
	// them on OpenRC and runit, where a restart would kill them.
	hooksRunning atomic.Int32
)

const hookPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// hookLoader is the shell a hook starts in: it reads the run's environment
// (env -i left it empty), removes the file and runs the interpreter.
const hookLoader = `umask 022; . "$0" && rm -f "$0" && cd "$TMPDIR" && exec "$@"`

var errNoScripts = errors.New("software with scripts or uploaded packages installs only on devices enrolled with allow_scripts")

// hookState is the agent's record of root risk apps; guarded by evMu.
type hookState struct {
	Done   map[string]string         `json:"done,omitempty"`   // app ID -> appSum of the sources whose whole sequence succeeded
	Fails  map[string]int            `json:"fails,omitempty"`  // app ID:phase -> failed tries, kept across edits
	Copies map[string]api.CatalogApp `json:"copies,omitempty"` // last verified copy of an installed app: its uninstall hook and removal
	Reboot map[string]string         `json:"reboot,omitempty"` // app ID -> api.RebootScheduled | api.RebootLimited
	// RebootAt is when a hook reboot was planned last (api.HookRebootInterval),
	// RebootDefer the deferral it got (deferReboot).
	RebootAt    time.Time          `json:"reboot_at,omitzero"`
	RebootDefer *api.RebootDefer   `json:"reboot_defer,omitempty"`
	Refused     []string           `json:"refused,omitempty"` // device apps the last catalog had, refused by verifyCatalog
	Results     []api.ScriptResult `json:"results,omitempty"` // hook runs not yet moved to ScriptResults
}

// withHooks runs f on the hook state under evMu.
func (a *Agent) withHooks(f func(h *hookState)) {
	a.evMu.Lock()
	defer a.evMu.Unlock()
	if a.state.Hooks == nil {
		a.state.Hooks = &hookState{}
	}
	h := a.state.Hooks
	if h.Done == nil {
		h.Done = map[string]string{}
	}
	if h.Fails == nil {
		h.Fails = map[string]int{}
	}
	if h.Copies == nil {
		h.Copies = map[string]api.CatalogApp{}
	}
	if h.Reboot == nil {
		h.Reboot = map[string]string{}
	}
	f(h)
}

// appSum identifies what an app installs: an edit of its sources (a hook
// body, a param, an upload) runs the sequence again.
func appSum(app api.CatalogApp) string {
	b, _ := json.Marshal(app.Sources)
	return sha256Hex(string(b))
}

// rootRiskRefusal says why verifyCatalog drops a root risk app before its
// signature is checked (S1, C19); "" when it may stay.
func rootRiskRefusal(app api.CatalogApp, verifiable, userSection bool) string {
	switch {
	case !api.RootRisk(app):
		return ""
	case userSection:
		return "scripts and uploaded packages are not allowed in a user's catalog"
	case !verifiable:
		return "scripts and uploaded packages need a catalog signed with the pinned command key"
	case app.Seq <= 0:
		return "scripts and uploaded packages need a signed sequence number"
	}
	return ""
}

// ---- host facts (Inventory.ImageBased, Init, Libc) ----

// imageBased: an ostree or transactional root, where only Flatpak apps
// install (C14).
func (h *host) imageBased() bool { return ostreeBooted() || h.transactional() }

func initSystem() string {
	switch {
	case systemd():
		return api.InitSystemd
	case openrc():
		return api.InitOpenRC
	case runit():
		return api.InitRunit
	}
	return ""
}

func hostLibc() string {
	for _, g := range []string{"/lib/ld-musl-*", "/usr/lib/ld-musl-*"} {
		if m, _ := filepath.Glob(g); len(m) > 0 {
			return "musl"
		}
	}
	return "glibc"
}

// hostArch is the uname machine (x86_64, aarch64), as uploads declare it.
func hostArch() string { return xbpsArchOf(runtime.GOARCH, false) }

// ---- sources ----

// fitRefs are the uploads of a source that install on this device: its
// family, a package kind of that family and its arch (with -musl on musl).
func (a *Agent) fitRefs(src api.AppSource) []api.ArtifactRef {
	fam, arch := a.host.family, hostArch()
	musl := hostLibc() == "musl"
	var out []api.ArtifactRef
	for _, r := range src.Uploads {
		// a plain arch is glibc for xbps
		archOK := r.Arch == "any" || musl && r.Arch == arch+"-musl" || r.Arch == arch && (!musl || r.Kind != "xbps")
		if archOK && artifactFits(r.Kind, fam) && r.Kind != "flatpak" && r.Kind != "script" && r.Kind != "file" &&
			(len(r.Families) == 0 || slices.Contains(r.Families, fam)) {
			out = append(out, r)
		}
	}
	return out
}

// refArtifact is the artifact installArtifact downloads and installs.
func refArtifact(r api.ArtifactRef) api.Artifact {
	name := r.PkgName
	if !api.ArtifactNameRe.MatchString(name) {
		name = "upload-" + r.SHA256[:min(12, len(r.SHA256))]
	}
	return api.Artifact{SHA256: r.SHA256, Name: name, Kind: r.Kind, Size: r.Size}
}

// hookSource is the source of a root risk app this device uses: the first
// one that fits. There is no fallback to a further source once a sequence
// started, as its pre hook would run twice.
func (a *Agent) hookSource(app api.CatalogApp) (api.AppSource, error) {
	img := a.host.imageBased()
	for _, src := range app.Sources {
		switch {
		case src.Kind == api.AppKindFlatpak:
			return src, nil
		case img:
		case src.Kind == api.AppKindPackage && len(familyPackages(src, a.host.family)) > 0,
			src.Kind == api.AppKindUpload && len(a.fitRefs(src)) > 0,
			src.Kind == api.AppKindScript && src.Install != nil:
			return src, nil
		}
	}
	if img {
		return api.AppSource{}, errors.New("only Flatpak apps install on an image based system")
	}
	return api.AppSource{}, errors.New("no source for this device")
}

// removalNames are the names a removal takes: the Flatpak ID, the
// family's packages or the package names of the fitting uploads.
func (a *Agent) removalNames(src api.AppSource) []string {
	switch src.Kind {
	case api.AppKindFlatpak:
		return []string{src.Flatpak}
	case api.AppKindPackage:
		return familyPackages(src, a.host.family)
	case api.AppKindUpload:
		var names []string
		for _, r := range a.fitRefs(src) {
			if r.PkgName != "" && !slices.Contains(names, r.PkgName) {
				names = append(names, r.PkgName)
			}
		}
		return names
	}
	return nil
}

// ---- state ----

// hookAppState is appState for a root risk app: installed once its whole
// sequence succeeded for the current sources (C11).
func (a *Agent) hookAppState(app api.CatalogApp) api.AppState {
	st := api.AppState{ID: app.ID}
	sum := appSum(app)
	a.withHooks(func(h *hookState) {
		st.Installed = h.Done[app.ID] == sum
		st.Reboot = h.Reboot[app.ID]
		st.Phase, st.Failures = maxFail(h, app.ID)
	})
	if st.Installed {
		if src, err := a.hookSource(app); err == nil {
			st.Via = map[string]string{api.AppKindFlatpak: "flatpak", api.AppKindScript: "script"}[src.Kind]
			if st.Via == "" {
				st.Via = "package"
			}
		}
	}
	if j := a.store.job(app.ID); j != nil && j.Err != "" {
		st.Error = j.Err
	}
	return st
}

// maxFail is the phase of an app with the most failed tries.
func maxFail(h *hookState, id string) (string, int) {
	phase, n := "", 0
	for _, p := range api.HookPhases {
		if c := h.Fails[id+":"+p]; c > n {
			phase, n = p, c
		}
	}
	return phase, n
}

func (a *Agent) hookFail(id, phase string) {
	a.withHooks(func(h *hookState) { h.Fails[id+":"+phase]++ })
}

func (a *Agent) hookDone(app api.CatalogApp, reboot string) {
	a.withHooks(func(h *hookState) {
		h.Done[app.ID], h.Copies[app.ID] = appSum(app), app
		for _, p := range api.HookPhases {
			delete(h.Fails, app.ID+":"+p)
		}
		if delete(h.Reboot, app.ID); reboot != "" {
			h.Reboot[app.ID] = reboot
		}
	})
}

// forgetHooked drops everything recorded of an app.
func (a *Agent) forgetHooked(id string) {
	a.withHooks(func(h *hookState) {
		delete(h.Done, id)
		delete(h.Copies, id)
		delete(h.Reboot, id)
		for _, p := range api.HookPhases {
			delete(h.Fails, id+":"+p)
		}
	})
}

func (a *Agent) hookCopy(id string) (app api.CatalogApp, ok bool) {
	a.withHooks(func(h *hookState) { app, ok = h.Copies[id] })
	return app, ok
}

// drainHookResults moves the hook runs into the script results of the
// check in (main loop only).
func (a *Agent) drainHookResults() {
	a.withHooks(func(h *hookState) {
		for _, r := range h.Results {
			if len(a.state.ScriptResults) >= 50 { // bounded while offline, as applyScripts
				a.state.ScriptResults = a.state.ScriptResults[1:]
			}
			a.state.ScriptResults = append(a.state.ScriptResults, r)
		}
		h.Results = nil
	})
}

// ---- install and removal ----

// installHooked runs the sequence of a root risk app: allow_scripts, then
// check (exit 0: installed, the rest is skipped), pre (failure: nothing is
// installed), install, post (failure: the app failed, the package stays).
// Success is recorded only after post.
func (a *Agent) installHooked(app api.CatalogApp) error {
	if !a.cfg.AllowScripts {
		return errNoScripts
	}
	var phase string
	var n int
	a.withHooks(func(h *hookState) { phase, n = maxFail(h, app.ID) })
	if n >= api.MaxHookTries {
		return fmt.Errorf("the %s step failed %d times, it is not tried again while the app stays assigned to this device", phase, n)
	}
	src, err := a.hookSource(app)
	if err != nil {
		return err
	}
	s := &hookSeq{a: a, app: app, src: src, left: api.MaxAppHookMinutes * time.Minute}
	if src.Check != nil {
		res, err := s.run(api.HookCheck, src.Check)
		if err != nil {
			a.hookFail(app.ID, api.HookCheck)
			return fmt.Errorf("check: %w", err)
		}
		if res.ExitCode == 0 { // installed already
			a.hookDone(app, "")
			return nil
		}
	}
	if err := s.step(api.HookPre, src.Pre); err != nil {
		return err
	}
	if err := s.install(); err != nil {
		a.hookFail(app.ID, api.HookInstall)
		return fmt.Errorf("install: %w", err)
	}
	if err := s.step(api.HookPost, src.Post); err != nil {
		return err
	}
	reboot := ""
	switch {
	case !s.reboot:
	case src.AllowReboot:
		reboot = a.hookReboot(app, time.Now())
	default:
		a.refused("restart requested by "+app.Name, errors.New("the app may not restart the device"))
	}
	a.hookDone(app, reboot)
	return nil
}

// uninstallHooked removes a root risk app with its last verified copy
// (never the catalog's current one): its uninstall hook, then the removal
// of what installed it. also are packages the user confirmed.
func (a *Agent) uninstallHooked(id string, flatpaks map[string]string, also []string) error {
	app, ok := a.hookCopy(id)
	if !ok {
		return errors.New("not installed through LiMDM on this device; ask IT to remove it")
	}
	src, err := a.hookSource(app)
	if err != nil {
		return err
	}
	if src.Uninstall != nil {
		if !a.cfg.AllowScripts {
			return errNoScripts
		}
		var n int
		a.withHooks(func(h *hookState) { n = h.Fails[id+":"+api.HookUninstall] })
		if n >= api.MaxHookTries {
			return fmt.Errorf("the uninstall step failed %d times, it is not tried again", n)
		}
		s := &hookSeq{a: a, app: app, src: src, left: api.MaxAppHookMinutes * time.Minute}
		if err := s.step(api.HookUninstall, src.Uninstall); err != nil {
			return err
		}
	}
	names := a.removalNames(src)
	switch src.Kind {
	case api.AppKindFlatpak:
		if flatpaks[src.Flatpak] == "system" {
			if _, err := flatpakCmd(nil, 30*time.Minute, "uninstall", "-y", "--noninteractive", src.Flatpak); err != nil {
				return err
			}
		}
	case api.AppKindPackage, api.AppKindUpload:
		names = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !a.host.isInstalled(n) })
		if _, err := a.host.removeConfirmed(also, names...); err != nil {
			return err
		}
	}
	a.forgetHooked(id)
	switch {
	case src.Kind == api.AppKindFlatpak:
		a.event("removed %s (Flatpak %s)", app.Name, src.Flatpak)
	case len(names) > 0:
		a.event("removed %s (packages %s)", app.Name, strings.Join(names, " "))
	default:
		a.event("removed %v", app.Name)
	}
	return nil
}

// removeGone handles the root risk apps that left the catalog (D7): a
// Required one with an uninstall hook or something to remove is removed,
// in the background; the others are forgotten. Apps the last catalog
// listed but verifyCatalog refused stay: a refusal is no unassignment.
func (a *Agent) removeGone(c *api.Catalog, flatpaks map[string]string) {
	var gone []api.CatalogApp
	a.withHooks(func(h *hookState) {
		listed := map[string]bool{}
		for _, app := range c.Apps {
			listed[app.ID] = true
			if cp, ok := h.Copies[app.ID]; ok && cp.Mode != app.Mode {
				cp.Mode = app.Mode // the mode decides the removal, the hooks stay the installed ones
				h.Copies[app.ID] = cp
			}
		}
		for _, id := range h.Refused {
			listed[id] = true
		}
		for id, app := range h.Copies {
			if !listed[id] {
				gone = append(gone, app)
			}
		}
		known := func(id string) bool { _, ok := h.Copies[id]; return listed[id] || ok }
		for k := range h.Fails {
			if id := k[:strings.LastIndex(k, ":")]; !known(id) {
				delete(h.Fails, k)
			}
		}
		maps.DeleteFunc(h.Done, func(id, _ string) bool { return !known(id) })
		maps.DeleteFunc(h.Reboot, func(id, _ string) bool { return !known(id) })
	})
	for _, app := range gone {
		src, err := a.hookSource(app)
		if app.Mode != api.AppRequired || err != nil || src.Uninstall == nil && len(a.removalNames(src)) == 0 {
			a.forgetHooked(app.ID)
			continue
		}
		if j := a.store.job(app.ID); j != nil && (j.Err == "" || time.Since(j.At) < appRetry) {
			continue
		}
		if !a.store.start(app.ID, "remove") {
			continue
		}
		go func() {
			err := a.uninstallHooked(app.ID, flatpaks, nil)
			a.store.finish(app.ID, err)
			if err != nil {
				a.event("%s of %s requested by %s failed: %v", "remove", app.Name, "IT", err) // no longer assigned
			}
			a.kickCheckin()
		}()
	}
}

// ---- reboot (section 15 of the design) ----

// hookReboot plans the reboot a hook asked for: at most one per
// api.HookRebootInterval and not while another one is pending, with the
// notice and deferrals of the updates declaration, api.HookRebootDefer
// filling what it leaves unset.
func (a *Agent) hookReboot(app api.CatalogApp, now time.Time) string {
	var last time.Time
	a.withHooks(func(h *hookState) { last = h.RebootAt })
	if now.Sub(last) < api.HookRebootInterval || a.rebootPending(now) {
		a.refused("restart requested by "+app.Name, errors.New("at most one restart for software a day, it waits for the next maintenance restart"))
		return api.RebootLimited
	}
	d := a.policy().Updates.RebootDefer
	if d.NoticeMinutes == 0 {
		d.NoticeMinutes = api.HookRebootDefer.NoticeMinutes
	}
	if d.MaxDefers == 0 {
		d.MaxDefers = api.HookRebootDefer.MaxDefers
	}
	if d.DeferMinutes == 0 {
		d.DeferMinutes = api.HookRebootDefer.DeferMinutes
	}
	now = now.Round(0)
	a.withHooks(func(h *hookState) { h.RebootAt, h.RebootDefer = now, &d })
	if err := a.scheduleReboot(now, d); err != nil {
		a.refused("restart requested by "+app.Name, err)
		return ""
	}
	return api.RebootScheduled // scheduleReboot told
}

// hookRebootDefer is the deferral of the planned reboot when a hook asked
// for it, else nil.
func (a *Agent) hookRebootDefer() *api.RebootDefer {
	var d *api.RebootDefer
	a.withHooks(func(h *hookState) {
		if h.RebootDefer != nil && h.RebootAt.Equal(a.state.RebootPlanned) {
			c := *h.RebootDefer
			d = &c
		}
	})
	return d
}

// ---- running one hook ----

// hookSeq is one sequence of an app's hooks.
type hookSeq struct {
	a      *Agent
	app    api.CatalogApp
	src    api.AppSource
	left   time.Duration // of api.MaxAppHookMinutes for all hooks together
	reboot bool          // a hook wrote the reboot file
}

// step runs an optional hook; a failure counts for its phase.
func (s *hookSeq) step(phase string, h *api.Hook) error {
	if h == nil {
		return nil
	}
	res, err := s.run(phase, h)
	if err == nil && res.ExitCode != 0 {
		err = fmt.Errorf("exit code %d%s", res.ExitCode, lastLineOf(res.Stderr))
	}
	if err != nil {
		s.a.hookFail(s.app.ID, phase)
		return fmt.Errorf("%s: %w", phase, err)
	}
	return nil
}

func lastLineOf(s string) string {
	if l := lastLines(strings.TrimSpace(s), 1); l != "" {
		return ": " + truncate(l, 200)
	}
	return ""
}

// install installs the source itself.
func (s *hookSeq) install() error {
	a, src := s.a, s.src
	switch src.Kind {
	case api.AppKindFlatpak:
		return a.installFlatpak(s.app, src)
	case api.AppKindPackage:
		return a.installPackages(s.app, src, familyPackages(src, a.host.family))
	case api.AppKindUpload:
		for _, r := range a.fitRefs(src) {
			art := refArtifact(r)
			if err := a.installArtifact(art); err != nil {
				return err
			}
			a.event("installed uploaded %s %s (%s)", art.Kind, art.Name, art.SHA256[:12])
		}
		return nil
	case api.AppKindScript:
		res, err := s.run(api.HookInstall, src.Install)
		if err == nil && res.ExitCode != 0 {
			err = fmt.Errorf("exit code %d%s", res.ExitCode, lastLineOf(res.Stderr))
		}
		if err == nil {
			a.event("installed %v", s.app.Name)
		}
		return err
	}
	return fmt.Errorf("unknown source kind %q", src.Kind)
}

// hookTimeout is the bound of one hook (C12): check MaxCheckSeconds, the
// install script DefaultInstallTimeout, the others DefaultHookTimeout,
// all at most MaxHookTimeout and MaxPkgManagerTimeout with PkgManager.
func hookTimeout(phase string, h *api.Hook) time.Duration {
	if phase == api.HookCheck {
		return api.MaxCheckSeconds * time.Second
	}
	m := h.TimeoutMinutes
	if m <= 0 {
		m = api.DefaultHookTimeout
		if phase == api.HookInstall {
			m = api.DefaultInstallTimeout
		}
	}
	m = min(m, api.MaxHookTimeout)
	if h.PkgManager {
		m = min(m, api.MaxPkgManagerTimeout)
	}
	return time.Duration(m) * time.Minute
}

// run runs one hook of the sequence and records its result as
// "<app>:<phase>". err is a run that did not start or timed out; the exit
// code is the caller's.
func (s *hookSeq) run(phase string, h *api.Hook) (api.ScriptResult, error) {
	a := s.a
	res := api.ScriptResult{Name: s.app.ID + ":" + phase, ExitCode: -1, Start: time.Now().UTC()}
	res.End = res.Start
	timeout := min(hookTimeout(phase, h), s.left)
	if timeout <= 0 {
		return res, fmt.Errorf("the scripts of this app used up their %d minutes", api.MaxAppHookMinutes)
	}
	interp := scriptInterpreter(h.Body)
	if err := interpreterMissing(interp); err != nil {
		return res, fmt.Errorf("%w on %s", err, a.host.ID)
	}
	secrets, err := a.hookSecrets(s.app, s.src, phase)
	if err != nil {
		return res, err
	}
	vars, err := hookVars(s.src.Params, secrets)
	if err != nil {
		return res, err
	}
	env := a.hookEnv(s.app, phase, vars)
	// only the install script and a hook flagged PkgManager may use the
	// package manager: under the package lock, with a token of their own
	if h.PkgManager || phase == api.HookInstall {
		a.host.pkgMu.Lock()
		defer a.host.pkgMu.Unlock()
		tok, end := beginOwnRun()
		defer end()
		env = append(env, pkgRunEnv+"="+tok)
	}
	start := time.Now()
	res, reboot, err := execHook(hookUnitName(s.app.ID, phase), h.Body, interp, env, timeout, slices.Collect(maps.Values(secrets)))
	res.Name = s.app.ID + ":" + phase
	s.left -= time.Since(start)
	s.reboot = s.reboot || reboot
	a.withHooks(func(st *hookState) {
		if len(st.Results) >= 50 {
			st.Results = st.Results[1:]
		}
		st.Results = append(st.Results, res)
	})
	return res, err
}

// interpreterMissing checks the shebang's interpreter, also the program
// of "#!/usr/bin/env bash" (C10).
func interpreterMissing(argv []string) error {
	check := argv[:1]
	if filepath.Base(argv[0]) == "env" {
		if i := slices.IndexFunc(argv[1:], func(s string) bool { return !strings.HasPrefix(s, "-") && !strings.Contains(s, "=") }); i >= 0 {
			check = append(check, argv[1+i])
		}
	}
	for _, p := range check {
		if _, err := exec.LookPath(p); err != nil {
			return fmt.Errorf("interpreter %s missing", p)
		}
	}
	return nil
}

// hookSecrets fetches the secret params of the source for one run over
// the device's mTLS connection (S8). Values stay in memory.
func (a *Agent) hookSecrets(app api.CatalogApp, src api.AppSource, phase string) (map[string]string, error) {
	if len(src.Secrets) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var resp api.SecretFetchResponse
	if err := a.post(ctx, "/api/v1/catalog/secrets", api.SecretFetchRequest{App: app.ID, Phase: phase}, &resp); err != nil {
		return nil, fmt.Errorf("secret params: %w", err)
	}
	return secretValues(src.Secrets, resp.Secrets)
}

// secretValues takes exactly the signed secrets, each in its signed
// version: any other answer refuses the run.
func secretValues(refs []api.SecretRef, got []api.SecretValue) (map[string]string, error) {
	out := make(map[string]string, len(refs))
	for _, r := range refs {
		i := slices.IndexFunc(got, func(v api.SecretValue) bool { return v.Name == r.Name })
		switch {
		case i < 0:
			return nil, fmt.Errorf("secret param %s: the server sent no value", r.Name)
		case got[i].Version != r.Version:
			return nil, fmt.Errorf("secret param %s: the server sent version %d, the signed app names version %d", r.Name, got[i].Version, r.Version)
		}
		out[r.Name] = got[i].Value
	}
	return out, nil
}

// hookVars are the params and secret params of a run by name, checked
// like script parameters; names are unique across both and never start
// with LIMDM_ or PARAM_ (C2).
func hookVars(params, secrets map[string]string) (map[string]string, error) {
	all := maps.Clone(params)
	if all == nil {
		all = map[string]string{}
	}
	for k, v := range secrets {
		if _, dup := all[k]; dup {
			return nil, fmt.Errorf("param %s is both a param and a secret param", k)
		}
		all[k] = v
	}
	for k := range all {
		if up := strings.ToUpper(k); strings.HasPrefix(up, "LIMDM_") || strings.HasPrefix(up, api.ParamPrefix) {
			return nil, fmt.Errorf("param %s: the prefixes LIMDM_ and PARAM_ are reserved", k)
		}
	}
	if err := api.ValidateScriptParams(all, 0); err != nil {
		return nil, err
	}
	return all, nil
}

// hookEnv is the whole environment of a hook (C3): no variable of the
// agent's own but the proxy it was given.
func (a *Agent) hookEnv(app api.CatalogApp, phase string, vars map[string]string) []string {
	hostname, _ := os.Hostname()
	env := []string{"PATH=" + hookPath, "LANG=" + firstNonEmpty(os.Getenv("LANG"), "C"), "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive",
		api.EnvPhase + "=" + phase, api.EnvApp + "=" + app.ID, api.EnvFamily + "=" + a.host.family,
		api.EnvDistro + "=" + a.host.ID, api.EnvDistroVersion + "=" + a.host.Version, api.EnvArch + "=" + hostArch(),
		api.EnvInit + "=" + initSystem(), api.EnvHostname + "=" + hostname, api.EnvDeviceID + "=" + a.cfg.DeviceID}
	for _, k := range []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	keys := slices.Collect(maps.Keys(vars))
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, api.ParamPrefix+k+"="+vars[k])
	}
	return env
}

// hookUnitName is the transient unit of an app's phase: one at a time, so
// a run an agent restart left behind blocks the next until it ends.
func hookUnitName(app, phase string) string {
	id := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '_'
	}, app)
	return "limdm-hook-" + truncate(id, 100) + "-" + phase
}

// execHook runs a hook body with interp in a fresh work dir. env is the
// whole environment; TMPDIR and the reboot file are added. Every value in
// secrets is removed from the output. reboot: the hook wrote the file.
func execHook(unit, body string, interp, env []string, timeout time.Duration, secrets []string) (res api.ScriptResult, reboot bool, err error) {
	res = api.ScriptResult{ExitCode: -1, Start: time.Now().UTC()}
	defer func() {
		res.End = time.Now().UTC()
		for _, v := range secrets {
			if v != "" {
				res.Stdout = strings.ReplaceAll(res.Stdout, v, "[secret]")
				res.Stderr = strings.ReplaceAll(res.Stderr, v, "[secret]")
				if err != nil {
					err = errors.New(strings.ReplaceAll(err.Error(), v, "[secret]"))
				}
			}
		}
	}()
	if err = os.MkdirAll(hookWorkRoot, 0o700); err != nil {
		return res, false, err
	}
	work, err := os.MkdirTemp(hookWorkRoot, "run-")
	if err != nil {
		return res, false, err
	}
	defer os.RemoveAll(work)
	script := filepath.Join(work, "hook")
	if err = os.WriteFile(script, []byte(strings.ReplaceAll(body, "\r\n", "\n")), 0o600); err != nil {
		return res, false, err
	}
	rebootFile := filepath.Join(work, "reboot")
	envFile, err := writeHookEnv(append(slices.Clone(env), "TMPDIR="+work, api.EnvRebootFile+"="+rebootFile))
	if err != nil {
		return res, false, err
	}
	defer os.Remove(envFile)
	argv := slices.Concat([]string{"/usr/bin/env", "-i", "/bin/sh", "-c", hookLoader, envFile}, interp, []string{script})
	hooksRunning.Add(1)
	defer hooksRunning.Add(-1)
	if hookUnits() {
		err = runHookUnit(&res, unit+".service", work, argv, timeout)
	} else {
		err = runHookChild(&res, argv, timeout)
	}
	_, rerr := os.Lstat(rebootFile)
	return res, rerr == nil, err
}

// writeHookEnv writes the environment as shell exports, single quoted.
func writeHookEnv(env []string) (string, error) {
	if err := os.MkdirAll(hookEnvRoot, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(hookEnvRoot, "env-")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		fmt.Fprintf(&b, "export %s='%s'\n", k, strings.ReplaceAll(v, "'", `'\''`))
	}
	_, err = f.WriteString(b.String())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// runHookChild runs the hook as a child in its own process group, killed
// after every exit: what the hook started in the background does not
// outlive it (S4). The cgroup is left alone, the agent's service shares it.
func runHookChild(res *api.ScriptResult, argv []string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Env = []string{}
	out, errOut := &tailBuffer{max: api.MaxScriptOutput}, &tailBuffer{max: api.MaxScriptOutput}
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.WaitDelay = 5 * time.Second // a background child must not keep the pipes open
	err := cmd.Start()
	if err == nil {
		_ = syscall.Setpriority(syscall.PRIO_PROCESS, cmd.Process.Pid, 0) // as runScript
		err = cmd.Wait()
		if syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) == nil {
			_, _ = errOut.Write([]byte("limdm: stopped the processes the script left running\n"))
		}
	}
	res.Stdout, res.Stderr = string(out.b), string(errOut.b)
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		res.ExitCode = -1
		return fmt.Errorf("timed out after %s", timeout)
	case err == nil, errors.Is(err, exec.ErrWaitDelay), errors.As(err, &ee):
		return nil // the exit code tells
	}
	return err
}

// runHookUnit runs the hook in a transient unit: its whole control group
// goes when it exits or times out, and an agent restart does not end it.
func runHookUnit(res *api.ScriptResult, unit, work string, argv []string, timeout time.Duration) error {
	outF, errF := filepath.Join(work, "stdout"), filepath.Join(work, "stderr")
	args := []string{"--unit=" + unit, "--wait", "--collect", "--quiet",
		"--property=KillMode=control-group", fmt.Sprintf("--property=RuntimeMaxSec=%d", int(timeout.Seconds())),
		"--property=TasksMax=1024", "--property=MemoryMax=50%",
		"--property=StandardOutput=file:" + outF, "--property=StandardError=file:" + errF, "--"}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemd-run", append(args, argv...)...)
	cmd.Cancel = func() error { killUnit(unit, "SIGKILL"); return cmd.Process.Kill() }
	msg := &tailBuffer{max: 4096}
	cmd.Stdout, cmd.Stderr = msg, msg
	start := time.Now()
	err := cmd.Run()
	res.Stdout, res.Stderr = readTail(outF, api.MaxScriptOutput), readTail(errF, api.MaxScriptOutput)
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	var ee *exec.ExitError
	switch {
	case time.Since(start) >= timeout:
		res.ExitCode = -1
		return fmt.Errorf("timed out after %s", timeout)
	case err != nil && !exists(outF): // the unit never started (one of this step still runs)
		res.ExitCode = -1
		return fmt.Errorf("systemd-run: %s", strings.TrimSpace(string(msg.b)))
	case err == nil, errors.As(err, &ee):
		return nil
	}
	return err
}
