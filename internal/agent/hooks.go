package agent

import (
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
// does not kill it); on OpenRC and runit it runs in a cgroup of its own
// (its process group without cgroup v2), killed after every exit. Only
// hooks flagged PkgManager get a package run token of their own, under the
// agent's package lock.

var (
	// hookWorkRoot holds a fresh 0700 work dir per run (TMPDIR): /tmp may
	// be noexec (CIS). Tests replace it.
	hookWorkRoot = stateDir + "/work"
	// hookEnvRoot holds a dir per run with its environment file (while the
	// hook's shell reads it) and its output: on tmpfs, so secret values
	// never reach the disk.
	hookEnvRoot = "/run/limdm/hooks"
	// hookUnits: hooks run in transient systemd units; tests replace it.
	hookUnits = txUnits
	// hookUnitList lists the hook units that run now (nil without units);
	// tests replace it.
	hookUnitList = func() ([]string, error) {
		if !hookUnits() {
			return nil, nil
		}
		out, err := run(30*time.Second, "systemctl", "list-units", "--state=active,activating,deactivating", "--plain", "--no-legend", "limdm-hook-*")
		if err != nil {
			return nil, err
		}
		var units []string
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				units = append(units, strings.TrimSuffix(f[0], ".service"))
			}
		}
		return units, nil
	}
	// hostShell is the shell whose loader names the C library.
	hostShell = "/bin/sh"
	// hooksRunning counts the hooks running now: a self update waits for
	// them on OpenRC and runit, where a restart would kill them.
	hooksRunning atomic.Int32
)

const hookPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// hookLoader is the shell a hook starts in: it reads the run's environment
// (env -i left it empty), removes the file and runs the interpreter.
const hookLoader = `umask 022; . "$0" && rm -f "$0" && cd "$TMPDIR" && exec "$@"`

var (
	errNoScripts = errors.New("software with scripts or uploaded packages installs only on devices enrolled with allow_scripts")
	// errRetry: a run that could not start (secret params, a download, a
	// unit still running, a held package lock) is tried again on the next
	// check in and is no failed try.
	errRetry = errors.New("trying again on the next check in")
	// errSecretGone: the server has no secret param for the app (404) or
	// another version than the signed one.
	errSecretGone = errors.New("the secret params of this app are not available")
)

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
	RebootApp   string             `json:"reboot_app,omitempty"` // the app the planned reboot finishes, "" for updates
	Refused     []string           `json:"refused,omitempty"`    // device apps the last catalog had, refused by verifyCatalog
	Results     []api.ScriptResult `json:"results,omitempty"`    // hook runs not yet moved to ScriptResults
	// Names are the package names uploads of an app installed, as the
	// package files said (their removal).
	Names map[string][]string `json:"names,omitempty"`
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
	if h.Names == nil {
		h.Names = map[string][]string{}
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

// hostLibc is the C library the shell's loader (ELF PT_INTERP) belongs
// to; a static shell (busybox) falls back to a musl loader on disk.
func hostLibc() string {
	if f, err := elf.Open(hostShell); err == nil {
		defer func() { _ = f.Close() }()
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP {
				b, _ := io.ReadAll(io.LimitReader(p.Open(), 4096))
				if strings.Contains(string(b), "ld-musl") {
					return "musl"
				}
				return "glibc"
			}
		}
	}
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

// fitRefs are the uploads of a source that install on this device: a
// package kind of its family, its families and its package arch (on Void
// with the C library, x86_64-musl).
func (a *Agent) fitRefs(src api.AppSource) []api.ArtifactRef {
	arch := a.host.pkgHostArch()
	var out []api.ArtifactRef
	for _, r := range src.Uploads {
		if r.Kind != "flatpak" && r.Kind != "script" && r.Kind != "file" && refFits(r, a.host.family, arch) {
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

// removalNames are the names a removal of app id takes: the Flatpak ID,
// the family's packages or the package names the uploads installed (else
// those the fitting uploads declare).
func (a *Agent) removalNames(id string, src api.AppSource) []string {
	switch src.Kind {
	case api.AppKindFlatpak:
		return []string{src.Flatpak}
	case api.AppKindPackage:
		return familyPackages(src, a.host.family)
	case api.AppKindUpload:
		var names []string
		a.withHooks(func(h *hookState) { names = slices.Clone(h.Names[id]) })
		if len(names) > 0 {
			return names
		}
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
// sequence succeeded for the current sources (C11) and, for packages and
// uploads, while its packages are installed.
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
				st.Installed = !slices.ContainsFunc(a.removalNames(app.ID, src), func(n string) bool { return !a.host.isInstalled(n) })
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

// hookFail counts a failed try of a phase: none for a run that could not
// start (errRetry, errPkgLocked), all at once for a package the device
// refused (errPreflight: the same file never fits).
func (a *Agent) hookFail(id, phase string, err error) {
	if errors.Is(err, errRetry) || errors.Is(err, errPkgLocked) {
		return
	}
	a.withHooks(func(h *hookState) {
		k := id + ":" + phase
		if h.Fails[k]++; errors.Is(err, errPreflight) {
			h.Fails[k] = max(h.Fails[k], api.MaxHookTries)
		}
	})
}

// hookUnitActive: a hook unit of the app still runs (one an agent restart
// left behind), so its next run waits.
func hookUnitActive(id string) bool {
	units, _ := hookUnitList() // an error: the unit's start says it
	return slices.ContainsFunc(api.HookPhases, func(p string) bool { return slices.Contains(units, hookUnitName(id, p)) })
}

var errHookBusy = fmt.Errorf("a script of this app from an earlier run still runs: %w", errRetry)

// sweepHooks removes the work and output dirs of hook runs a crash or an
// agent restart left behind, unless a hook unit still runs (at start).
func sweepHooks() {
	if units, err := hookUnitList(); err != nil || len(units) > 0 {
		return
	}
	old, _ := filepath.Glob(filepath.Join(hookWorkRoot, "run-*"))
	runs, _ := filepath.Glob(filepath.Join(hookEnvRoot, "*"))
	for _, d := range append(old, runs...) {
		_ = os.RemoveAll(d)
	}
}

// hookName records a package name an upload of app id installed.
func (a *Agent) hookName(id, name string) {
	a.withHooks(func(h *hookState) {
		if name != "" && !slices.Contains(h.Names[id], name) {
			h.Names[id] = append(h.Names[id], name)
		}
	})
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
		delete(h.Names, id)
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
	if hookUnitActive(app.ID) {
		return errHookBusy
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
			a.hookFail(app.ID, api.HookCheck, err)
			return fmt.Errorf("check: %w", err)
		}
		if res.ExitCode == 0 { // installed already
			s.rebootIgnored("the check script")
			a.hookDone(app, "")
			return nil
		}
	}
	if err := s.step(api.HookPre, src.Pre); err != nil {
		return err
	}
	if err := s.install(); err != nil {
		a.hookFail(app.ID, api.HookInstall, err)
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

// rebootIgnored reports a reboot file of a script that may not restart
// the device.
func (s *hookSeq) rebootIgnored(script string) {
	if s.reboot {
		s.a.refused("restart requested by "+s.app.Name, errors.New("only its install, pre and post scripts may restart the device, not "+script))
	}
}

// uninstallHooked removes a root risk app with its last verified copy
// (never the catalog's current one): its uninstall hook, then the removal
// of what installed it. also are packages the user confirmed.
func (a *Agent) uninstallHooked(id string, flatpaks map[string]string, also []string) error {
	app, ok := a.hookCopy(id)
	if !ok {
		return errors.New("not installed through LiMDM on this device; ask IT to remove it")
	}
	if hookUnitActive(id) {
		return errHookBusy
	}
	src, err := a.hookSource(app)
	if err != nil {
		return err
	}
	names := a.removalNames(id, src)
	if src.Kind == api.AppKindUpload && len(names) == 0 && src.Uninstall == nil {
		return errors.New("the uploaded package declares no package name and the app has no uninstall script: remove it by hand")
	}
	var skipped error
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
		switch err := s.step(api.HookUninstall, src.Uninstall); {
		case errors.Is(err, errSecretGone): // the app left the catalog: its secrets went with it
			skipped = err
		case err != nil:
			return err
		default:
			s.rebootIgnored("the uninstall script")
		}
	}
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
	case skipped != nil:
		a.event("removed %s, its uninstall script was skipped: %v", app.Name, skipped)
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
		maps.DeleteFunc(h.Names, func(id string, _ []string) bool { return !known(id) })
	})
	for _, app := range gone {
		src, err := a.hookSource(app)
		if app.Mode != api.AppRequired || err != nil || src.Uninstall == nil && len(a.removalNames(app.ID, src)) == 0 {
			a.forgetHooked(app.ID)
			continue
		}
		var n int
		a.withHooks(func(h *hookState) { n = h.Fails[app.ID+":"+api.HookUninstall] })
		if n >= api.MaxHookTries { // no longer assigned: nothing would ever try it again
			a.forgetHooked(app.ID)
			a.event("%s of %s requested by %s failed: %v", "remove", app.Name, "IT", fmt.Errorf("its uninstall script failed %d times, it is not tried again: remove the app by hand", n))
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
// notice and deferrals of the updates declaration (its MaxDefers 0 too:
// IT allows no postponing), api.HookRebootDefer when it declares none.
func (a *Agent) hookReboot(app api.CatalogApp, now time.Time) string {
	var last time.Time
	a.withHooks(func(h *hookState) { last = h.RebootAt })
	if now.Sub(last) < api.HookRebootInterval || a.rebootPending(now) {
		a.refused("restart requested by "+app.Name, errors.New("at most one restart for software a day, it waits for the next maintenance restart"))
		return api.RebootLimited
	}
	d := a.policy().Updates.RebootDefer
	if d == (api.RebootDefer{}) {
		d.MaxDefers = api.HookRebootDefer.MaxDefers
	}
	if d.NoticeMinutes == 0 {
		d.NoticeMinutes = api.HookRebootDefer.NoticeMinutes
	}
	if d.DeferMinutes == 0 {
		d.DeferMinutes = api.HookRebootDefer.DeferMinutes
	}
	now = now.Round(0)
	if err := a.scheduleReboot(now, d, app.Name); err != nil {
		a.refused("restart requested by "+app.Name, err)
		return ""
	}
	a.withHooks(func(h *hookState) { h.RebootAt, h.RebootDefer = now, &d })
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
		s.a.hookFail(s.app.ID, phase, err)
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
			m, err := a.installArtifact(art, r.PkgName)
			if !errors.Is(err, errPreflight) { // also after a failed install: what it left goes with the app
				a.hookName(s.app.ID, m.Name)
			}
			if err != nil {
				return err
			}
			a.event("installed uploaded %s %s (%s)", art.Kind, m.Name, art.SHA256[:12])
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
	// only a hook flagged PkgManager may use the package manager: under the
	// package lock, with a token of its own
	if h.PkgManager {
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
		if strings.Contains(err.Error(), ": 404 ") { // apiError: "<path>: 404 Not Found"
			return nil, fmt.Errorf("%w (%w): %w", errSecretGone, errRetry, err)
		}
		return nil, fmt.Errorf("secret params: %w (%w)", err, errRetry)
	}
	v, err := secretValues(src.Secrets, resp.Secrets)
	if err != nil {
		return nil, fmt.Errorf("%w (%w): %w", errSecretGone, errRetry, err)
	}
	return v, nil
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

// execHook runs a hook body with interp in a fresh work dir; its
// environment file and output live in a run dir on tmpfs. env is the
// whole environment; TMPDIR and the reboot file are added. Every value in
// secrets is removed from the output. reboot: the hook wrote the file.
func execHook(unit, body string, interp, env []string, timeout time.Duration, secrets []string) (res api.ScriptResult, reboot bool, err error) {
	res = api.ScriptResult{ExitCode: -1, Start: time.Now().UTC()}
	defer func() {
		res.End = time.Now().UTC()
		res.Stdout, res.Stderr = redactSecrets(res.Stdout, secrets), redactSecrets(res.Stderr, secrets)
		if err != nil {
			err = errors.New(redactSecrets(err.Error(), secrets))
		}
	}()
	var work, runDir string
	for _, d := range []struct {
		root string
		dir  *string
	}{{hookWorkRoot, &work}, {hookEnvRoot, &runDir}} {
		if err = os.MkdirAll(d.root, 0o700); err != nil {
			return res, false, err
		}
		if *d.dir, err = os.MkdirTemp(d.root, "run-"); err != nil {
			return res, false, err
		}
		defer os.RemoveAll(*d.dir)
	}
	script := filepath.Join(work, "hook")
	if err = os.WriteFile(script, []byte(strings.ReplaceAll(body, "\r\n", "\n")), 0o600); err != nil {
		return res, false, err
	}
	rebootFile := filepath.Join(work, "reboot")
	envFile := filepath.Join(runDir, "env")
	if err = writeHookEnv(envFile, append(slices.Clone(env), "TMPDIR="+work, api.EnvRebootFile+"="+rebootFile)); err != nil {
		return res, false, err
	}
	argv := slices.Concat([]string{"/usr/bin/env", "-i", "/bin/sh", "-c", hookLoader, envFile}, interp, []string{script})
	hooksRunning.Add(1)
	defer hooksRunning.Add(-1)
	if hookUnits() {
		err = runHookUnit(&res, unit+".service", runDir, argv, timeout)
	} else {
		err = runHookChild(&res, argv, timeout)
	}
	_, rerr := os.Lstat(rebootFile)
	return res, rerr == nil, err
}

// redactSecrets replaces every secret value in s, also the end of one that
// a full output buffer cut at its start.
func redactSecrets(s string, secrets []string) string {
	for _, v := range secrets {
		if v == "" {
			continue
		}
		s = strings.ReplaceAll(s, v, "[secret]")
		if len(s) < api.MaxScriptOutput {
			continue // not cut
		}
		for i := 1; i < len(v); i++ {
			if strings.HasPrefix(s, v[i:]) {
				s = "[secret]" + s[len(v)-i:]
				break
			}
		}
	}
	return s
}

// writeHookEnv writes the environment as shell exports, single quoted, to
// a new file.
func writeHookEnv(file string, env []string) error {
	var b strings.Builder
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		fmt.Fprintf(&b, "export %s='%s'\n", k, strings.ReplaceAll(v, "'", `'\''`))
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(b.String())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// runHookChild runs the hook as a child in a cgroup v2 group of its own
// below the agent's, killed after every exit: what the hook started in the
// background does not outlive it (S4), and a process that survives the
// kill fails the run. Without cgroup v2 its process group is killed
// instead, which a child that calls setsid escapes (a documented limit).
func runHookChild(res *api.ScriptResult, argv []string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, errOut := &tailBuffer{max: api.MaxScriptOutput}, &tailBuffer{max: api.MaxScriptOutput}
	cg := newHookCgroup()
	mk := func(into bool) *exec.Cmd {
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if into {
			cg.attach(cmd.SysProcAttr)
		}
		cmd.Cancel = func() error { cg.kill(); return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.Env = []string{}
		cmd.Stdout, cmd.Stderr = out, errOut
		cmd.WaitDelay = 5 * time.Second // a background child must not keep the pipes open
		return cmd
	}
	cmd := mk(true)
	err := cmd.Start()
	if err != nil && cg != nil { // a kernel before 5.7 cannot start a child in a cgroup: moved right after
		cmd = mk(false)
		if err = cmd.Start(); err == nil {
			cg.add(cmd.Process.Pid)
		}
	}
	var survived error
	if err == nil {
		_ = syscall.Setpriority(syscall.PRIO_PROCESS, cmd.Process.Pid, 0) // as runScript
		err = cmd.Wait()
		left := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) == nil
		cgLeft, cgErr := cg.end()
		if left || cgLeft {
			_, _ = errOut.Write([]byte("limdm: stopped the processes the script left running\n"))
		}
		survived = cgErr
	} else {
		_, _ = cg.end()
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
	case survived != nil:
		return survived
	case err == nil, errors.Is(err, exec.ErrWaitDelay), errors.As(err, &ee):
		return nil // the exit code tells
	}
	return err
}

// runHookUnit runs the hook in a transient unit: its whole control group
// goes when it exits or times out, and an agent restart does not end it.
// Its output goes to files in dir.
func runHookUnit(res *api.ScriptResult, unit, dir string, argv []string, timeout time.Duration) error {
	outF, errF := filepath.Join(dir, "stdout"), filepath.Join(dir, "stderr")
	args := []string{"--unit=" + unit, "--wait", "--collect", "--quiet",
		"--property=KillMode=control-group", "--property=TimeoutStopSec=10s",
		fmt.Sprintf("--property=RuntimeMaxSec=%d", int(timeout.Seconds())),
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
		return fmt.Errorf("systemd-run: %s (%w)", strings.TrimSpace(string(msg.b)), errRetry)
	case err == nil, errors.As(err, &ee):
		return nil
	}
	return err
}
