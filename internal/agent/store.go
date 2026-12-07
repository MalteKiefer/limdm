package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/maltekiefer/limdm/internal/api"
)

// Software catalog (self service). Users pick an app in the desktop app;
// the agent installs only apps the catalog offers this device, from the
// first source that works. An app counts as installed when any of its
// sources or further names is installed, however it got there, so an app
// installed as a distribution package is never installed again as Flatpak.

const (
	flathubURL    = "https://dl.flathub.org/repo/flathub.flatpakrepo"
	storeReadOnly = "/etc/polkit-1/rules.d/60-limdm-store-readonly.rules"
	// storeReadOnlyPkla is the lock for polkit 0.105, which has localauthority
	storeReadOnlyPkla = "/etc/polkit-1/localauthority/50-local.d/60-limdm-store-readonly.pkla"
	catalogIconsDir   = "/var/cache/limdm/catalog"
	appRetry          = time.Hour // a failed required or approved app is tried again after this
)

// appJob is a running or failed install or removal.
type appJob struct {
	Action string // install | remove
	Err    string
	At     time.Time
}

type store struct {
	mu   sync.Mutex
	jobs map[string]*appJob // app ID -> job
}

func (s *store) job(id string) *appJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.jobs[id]; j != nil {
		c := *j
		return &c
	}
	return nil
}

func (s *store) start(id, action string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.jobs[id]; j != nil && j.Err == "" {
		return false // already running
	}
	s.jobs[id] = &appJob{Action: action, At: time.Now()}
	return true
}

func (s *store) finish(id string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.jobs, id)
		return
	}
	s.jobs[id] = &appJob{Err: err.Error(), At: time.Now()}
}

// familyPackages are a source's package names on family: Packages when
// set (a family without a name is not offered), else the legacy Debian
// and Fedora names with their fallbacks (C6).
func familyPackages(src api.AppSource, family string) []string {
	if len(src.Packages) > 0 {
		return strings.Fields(src.Packages[family])
	}
	if family == "debian" {
		return strings.Fields(src.Debian)
	}
	if family == "void" {
		return voidPackages(src)
	}
	names := strings.Fields(src.Fedora) // rpm names; SUSE mostly uses the same ones
	if family == "suse" {
		for i, n := range names {
			if s := suseNames[n]; s != "" {
				names[i] = s
			}
		}
	}
	return names
}

// suseNames are the catalog's Fedora package names that openSUSE names
// differently. rpm -q knows package names only, not what they provide
// (MozillaFirefox provides firefox), so the installed state needs the
// SUSE name too. wireshark is only the command line part there.
var suseNames = map[string]string{
	"firefox": "MozillaFirefox", "thunderbird": "MozillaThunderbird", "freecad": "FreeCAD",
	"nextcloud-client": "nextcloud-desktop", "wireshark": "wireshark-ui-qt",
}

// voidNames are the catalog's package names that Void names differently
// (wireshark is only the command line part there), and Debian names of
// apps without a Fedora package that Void ships under a known name.
var voidNames = map[string]string{"obs-studio": "obs", "wireshark": "wireshark-qt",
	"telegram-desktop": "telegram-desktop", "handbrake": "handbrake"}

// voidPackages are a source's Void package names: the Fedora names, else
// the Debian names voidNames knows. Vendor repositories exist for other
// families only, so a vendor source has no Void package.
func voidPackages(src api.AppSource) []string {
	if len(src.Repos) > 0 {
		return nil
	}
	names := strings.Fields(src.Fedora)
	if len(names) == 0 {
		for _, n := range strings.Fields(src.Debian) {
			if voidNames[n] == "" {
				return nil
			}
			names = append(names, n)
		}
	}
	for i, n := range names {
		if v := voidNames[n]; v != "" {
			names[i] = v
		}
	}
	return names
}

// installedFlatpaks are the Flatpak IDs installed system wide or for any user.
func installedFlatpaks(apps []api.FlatpakApp) map[string]string {
	m := map[string]string{}
	for _, a := range apps {
		if _, ok := m[a.ID]; !ok || a.Installation == "system" {
			m[a.ID] = a.Installation
		}
	}
	return m
}

// deviceFlatpaks is installedFlatpaks for device level apps: a per user
// install the agent made (UserInstalled) serves that user only, so it
// neither counts as installed for the device nor stops a device install.
func (a *Agent) deviceFlatpaks(apps []api.FlatpakApp) map[string]string {
	a.evMu.Lock()
	kept := slices.DeleteFunc(slices.Clone(apps), func(f api.FlatpakApp) bool {
		return f.Installation != "system" && slices.Contains(a.state.UserInstalled[f.Installation], f.ID)
	})
	a.evMu.Unlock()
	return installedFlatpaks(kept)
}

// appState tells whether and how an app is installed.
func (a *Agent) appState(app api.CatalogApp, flatpaks map[string]string) api.AppState {
	if api.RootRisk(app) {
		return a.hookAppState(app) // hooks.go
	}
	st := api.AppState{ID: app.ID}
	for _, src := range app.Sources {
		switch src.Kind {
		case "flatpak":
			if _, ok := flatpaks[src.Flatpak]; ok {
				st.Installed, st.Via = true, "flatpak"
				return st
			}
		case "package":
			if names := familyPackages(src, a.host.family); len(names) > 0 {
				if via := a.installedVia(names[0]); via != "" {
					st.Installed, st.Via = true, via
					return st
				}
			}
		}
	}
	for _, d := range app.Detect {
		if via := a.installedVia(d); via != "" {
			st.Installed, st.Via = true, via
			return st
		}
	}
	if j := a.store.job(app.ID); j != nil && j.Err != "" {
		st.Error = j.Err
	}
	return st
}

func (a *Agent) catalogStates(flatpaks []api.FlatpakApp) []api.AppState {
	c := a.state.Catalog
	if c == nil {
		return nil
	}
	a.drainHookResults()
	fl := a.deviceFlatpaks(flatpaks)
	out := make([]api.AppState, 0, len(c.Apps))
	for _, app := range c.Apps {
		out = append(out, a.appState(app, fl))
	}
	return out
}

func (a *Agent) catalogApp(id string) (api.CatalogApp, bool) {
	if a.state.Catalog == nil {
		return api.CatalogApp{}, false
	}
	for _, app := range a.state.Catalog.Apps {
		if app.ID == id {
			return app, true
		}
	}
	return api.CatalogApp{}, false
}

// installApp installs from the first source that works.
func (a *Agent) installApp(app api.CatalogApp) error {
	if api.RootRisk(app) {
		return a.installHooked(app) // hooks.go: one source, with its scripts
	}
	var errs []error
	sources := app.Sources
	if preferPackages() {
		sources = slices.Clone(sources)
		slices.SortStableFunc(sources, func(x, y api.AppSource) int {
			return strings.Compare(y.Kind, x.Kind) // package before flatpak
		})
	}
	for _, src := range sources {
		switch src.Kind {
		case "flatpak":
			if err := a.installFlatpak(app, src); err != nil {
				errs = append(errs, err)
				continue
			}
			return nil
		case "package":
			names := familyPackages(src, a.host.family)
			if len(names) == 0 {
				continue
			}
			if err := a.installPackages(app, src, names); err != nil {
				errs = append(errs, err)
				continue
			}
			// a name resolved through provides is never seen as installed:
			// without this, every cycle would install it again
			if !a.appState(app, nil).Installed {
				return fmt.Errorf("installed %s, but the app is not detected: add the installed package name to its detect names", strings.Join(names, " "))
			}
			return nil
		}
	}
	if len(errs) == 0 {
		return errors.New("no source for this distribution")
	}
	return errors.Join(errs...)
}

// installFlatpak installs a Flatpak source system wide.
func (a *Agent) installFlatpak(app api.CatalogApp, src api.AppSource) error {
	// the remote must not change under the install (applyRemotes)
	flatpakSysMu.Lock()
	defer flatpakSysMu.Unlock()
	if err := a.ensureRemoteLocked(src.RemoteOf()); err != nil {
		return err
	}
	if _, err := flatpakCmd(nil, time.Hour, "install", "-y", "--noninteractive", src.RemoteOf(), src.Flatpak); err != nil {
		return fmt.Errorf("flatpak: %w", err)
	}
	a.event("installed %s (Flatpak %s)", app.Name, src.Flatpak)
	return nil
}

// installPackages installs a package source's names with its repositories.
func (a *Agent) installPackages(app api.CatalogApp, src api.AppSource, names []string) error {
	if err := a.setAppRepos(src.Repos, false); err != nil {
		return fmt.Errorf("package source: %w", err)
	}
	if err := a.host.install(names...); err != nil {
		return fmt.Errorf("packages: %w", err)
	}
	a.event("installed %s (packages %s)", app.Name, strings.Join(names, " "))
	return nil
}

// removalSource is the source a removal of app takes: the first one
// installed, with its packages for a package source. A snap (kind "snap")
// or a package found through a package or detect name comes with that
// name only.
func (a *Agent) removalSource(app api.CatalogApp, flatpaks map[string]string) (src api.AppSource, names []string, ok bool) {
	for _, src := range app.Sources {
		switch src.Kind {
		case "flatpak":
			if _, ok := flatpaks[src.Flatpak]; ok {
				return src, nil, true
			}
		case "package":
			names := familyPackages(src, a.host.family)
			if len(names) == 0 {
				continue
			}
			switch a.installedVia(names[0]) {
			case "package":
				return src, names, true
			case "snap":
				return api.AppSource{Kind: "snap"}, names[:1], true
			}
		}
	}
	for _, d := range app.Detect {
		if via := a.installedVia(d); via != "" {
			return api.AppSource{Kind: via}, []string{d}, true
		}
	}
	return api.AppSource{}, nil, false
}

// removeApp removes what installed the app (system Flatpak, snap or
// packages); also are the additional packages the user confirmed.
func (a *Agent) removeApp(app api.CatalogApp, flatpaks map[string]string, also []string) error {
	if _, ok := a.hookCopy(app.ID); ok || api.RootRisk(app) {
		return a.uninstallHooked(app.ID, flatpaks, also) // hooks.go: the last verified copy
	}
	src, names, ok := a.removalSource(app, flatpaks)
	if !ok {
		return errors.New("installed outside the catalog sources; ask IT to remove it")
	}
	switch src.Kind {
	case "flatpak":
		if flatpaks[src.Flatpak] != "system" {
			return errors.New("installed by the user in their own Flatpak installation")
		}
		if _, err := flatpakCmd(nil, 30*time.Minute, "uninstall", "-y", "--noninteractive", src.Flatpak); err != nil {
			return err
		}
		a.event("removed %s (Flatpak %s)", app.Name, src.Flatpak)
		return nil
	case "snap":
		if _, err := run(30*time.Minute, "snap", "remove", "--", names[0]); err != nil {
			return err
		}
		a.event("removed %s (snap %s)", app.Name, names[0])
		return nil
	}
	more, err := a.host.removeConfirmed(also, names...)
	if err != nil {
		return err
	}
	// its package source goes with the next applyCatalog, unless
	// another installed app still uses it
	a.event("removed %s (packages %s)", app.Name, strings.Join(append(names, more...), " "))
	return nil
}

// removalCheck simulates the removal a user asked for before it starts:
// one that would take more packages than the app's and those confirmed
// answers with the list (Also), so the desktop app and the CLI can ask.
func (a *Agent) removalCheck(app api.CatalogApp, also []string) *DesktopResponse {
	accts, _ := nssAccounts()
	apps, _ := flatpakInventory(accts)
	src, names, _ := a.removalSource(app, a.deviceFlatpaks(apps))
	if src.Kind != "package" || len(names) == 0 {
		return nil
	}
	if _, err := a.host.removeGuard(names, also); err != nil {
		if ar := (*alsoRemoves)(nil); errors.As(err, &ar) {
			return &DesktopResponse{Error: "removing it also removes other packages", Also: ar.More}
		}
		return &DesktopResponse{Error: err.Error()}
	}
	return nil
}

// applyCatalog installs required apps and requests IT approved with
// install, and sets the Flathub filter and the store lock. Failed apps wait
// appRetry. An approval without install lets the user install the app.
func (a *Agent) applyCatalog(flatpaks []api.FlatpakApp) {
	c := a.state.Catalog
	if c == nil {
		return
	}
	a.applyRemotes(c)
	a.applyStoreLock(c.StoresReadOnly, true)
	fl := a.deviceFlatpaks(flatpaks)
	a.removeGone(c, fl) // hooks.go: root risk apps no longer assigned
	var due []api.CatalogApp
	for _, app := range c.Apps {
		installed := a.appState(app, fl).Installed
		if !a.autoInstall(app, installed) || installed {
			continue
		}
		if j := a.store.job(app.ID); j != nil && (j.Err == "" || time.Since(j.At) < appRetry) {
			continue
		}
		if a.store.start(app.ID, "install") {
			due = append(due, app)
		}
	}
	// after start: the apps about to be installed keep their sources
	if err := a.setAppRepos(a.appRepos(c, fl), true); err != nil {
		a.event("%s", "catalog package sources: "+err.Error())
	}
	if len(due) > 0 {
		company := a.company()
		go func() { // large installs must not hold up the check in
			for _, app := range due {
				err := a.installApp(app)
				a.store.finish(app.ID, err)
				if err != nil {
					a.event("installing %s failed: %v", app.Name, err)
				}
				if app.Mode == api.AppRequired {
					continue
				}
				// the user who asked learns the result (the console from the
				// check in); the name may be one a user typed (notifyText)
				if err != nil {
					notifyAs(company, normal, "App installation failed", "%s could not be installed: %s", notifyText(app.Name), notifyText(truncate(err.Error(), 200)))
				} else {
					notifyAs(company, normal, "App installed", "%s is installed.", notifyText(app.Name))
				}
			}
			a.kickCheckin()
		}()
	}
	a.startUserApps(c) // usercatalog.go
	a.cacheCatalogIcons(c)
}

// autoInstall: the agent installs required apps and apps approved with
// install. An available app (approved for everyone) is installed once: once
// it was there, a removal by the user is final.
func (a *Agent) autoInstall(app api.CatalogApp, installed bool) bool {
	return a.autoInstallKey(app, app.ID, installed)
}

// autoInstallKey is autoInstall with the ApprovedInstalled key: the app ID,
// or app@user for a per user app (userKey). Per user runs are goroutines,
// so the map is guarded by evMu.
func (a *Agent) autoInstallKey(app api.CatalogApp, key string, installed bool) bool {
	if app.Mode == api.AppRequired {
		return true
	}
	a.evMu.Lock()
	defer a.evMu.Unlock()
	if app.Request != "approved" || !app.Install {
		// the server sends Install until the agent reported the install: a
		// later approval with install installs again
		delete(a.state.ApprovedInstalled, key)
		return false
	}
	if app.Mode != api.AppAvailable {
		return true
	}
	if installed {
		if a.state.ApprovedInstalled == nil {
			a.state.ApprovedInstalled = map[string]bool{}
		}
		a.state.ApprovedInstalled[key] = true
	}
	return !a.state.ApprovedInstalled[key]
}

// applyRemotes manages Flatpak remotes in the system and in users'
// installations: allowed remotes exist and are enabled (system), blocked
// ones and, with OnlyManagedRemotes, unmanaged ones are disabled, and remotes
// marked catalog only get the catalog filter while RestrictFlathub is on.
// It runs every cycle, so a user's changes do not last.
func (a *Agent) applyRemotes(c *api.Catalog) {
	if !hasCmd("flatpak") {
		return
	}
	// ponytail: skipped for a cycle while a background install changes the
	// system installation (flatpakSysMu); waiting could hold up the check
	// in for an hour. The next cycle applies it.
	if !flatpakSysMu.TryLock() {
		a.log.Info("Flatpak remotes: an install is changing the system installation, applied next cycle")
		return
	}
	defer flatpakSysMu.Unlock()
	managed := a.managedRemotes(c)
	// remotes a com.limdm.flatpak declaration sets up (applyFlatpak) are
	// managed too: OnlyManagedRemotes must not switch them off again
	declared := map[string]bool{}
	if f := a.pol.Extra.Flatpak; f != nil {
		for _, r := range f.Remotes {
			declared[r.InstallationScope()+"/"+r.Name] = true
		}
	}
	accts, _ := nssAccounts()
	installs := []*api.Account{nil}
	for _, u := range flatpakUsers(accts, false) {
		installs = append(installs, &u)
	}
	var system map[string]api.FlatpakRemoteInfo // the system remotes, listed first
	for _, inst := range installs {
		scope := "system"
		if inst != nil {
			scope = "user"
		}
		out, _ := flatpakCmd(inst, flatpakRead, "remotes", "--show-disabled", "--columns=name,url,title,options")
		present := map[string]api.FlatpakRemoteInfo{}
		for _, r := range parseFlatpakRemotes(out, "") {
			present[r.Name] = r
		}
		userManaged := managed
		if inst == nil {
			system = present
		} else {
			userManaged = a.dropForgedRemotes(inst, c, present, managed, system)
		}
		var origins map[string][]string // installed refs by remote, listed once when needed
		for name, r := range present {
			m, ok := managed[name]
			unmanaged := !ok && c.OnlyManagedRemotes && !declared[scope+"/"+name]
			if unmanaged {
				if origins == nil {
					out, _ := flatpakCmd(inst, flatpakRead, "list", "--columns=ref,origin")
					origins = flatpakOrigins(out)
				}
				// a disabled origin freezes its apps silently (no update, no
				// pending entry): the remote stays until they are gone
				if refs := origins[name]; len(refs) > 0 {
					a.event("unmanaged Flatpak remote %s (%s) kept: %d installed refs (%s)", name, installName(inst), len(refs), strings.Join(refs[:min(len(refs), 5)], ", "))
					continue
				}
			}
			switch {
			case ok && m.State == "blocked", unmanaged:
				if !r.Disabled {
					if _, err := flatpakCmd(inst, time.Minute, "remote-modify", "--disable", name); err == nil {
						a.event("disabled Flatpak remote %s (%s)", name, installName(inst))
					}
				}
			case ok && r.Disabled:
				if _, err := flatpakCmd(inst, time.Minute, "remote-modify", "--enable", name); err == nil {
					a.event("enabled Flatpak remote %s (%s)", name, installName(inst))
				}
			}
		}
		if inst == nil { // allowed remotes are set up system wide
			fails := loadRemoteFails()
			changed := false
			for name, m := range managed {
				if m.State != "allowed" {
					continue
				}
				cur, ok := present[name]
				switch {
				case !ok || remoteKeyless(nil, name): // missing, or left without a key by a failed add
					if f, off := remoteBackedOff(fails, name, m.URL, time.Now()); off {
						delete(present, name)
						a.reason(api.TypePackages, "adding Flatpak remote "+name+" failed: "+f.Err)
						continue
					}
					var existing []api.FlatpakRemoteInfo
					if ok {
						existing = append(existing, cur)
					}
					// applyRemote removes a remote whose add failed or left it
					// without a key: tried again after remoteRetry
					if err := applyRemote(nil, api.FlatpakRemote{Name: name, URL: m.URL}, existing); err != nil {
						delete(present, name)
						a.problem(api.TypePackages, "adding Flatpak remote %s failed: %v", name, err)
						fails[name], changed = remoteFail{URL: m.URL, At: time.Now().Round(0), Err: err.Error()}, true
					} else {
						a.event("added Flatpak remote %s", name)
						present[name] = api.FlatpakRemoteInfo{Name: name, URL: m.URL}
						if _, had := fails[name]; had {
							delete(fails, name)
							changed = true
						}
					}
				case remoteURLChanged(cur.URL, m.URL): // IT moved the remote
					_, _ = flatpakCmd(nil, time.Minute, "remote-modify", "--url="+m.URL, name)
				}
			}
			for name := range fails { // no longer an allowed remote
				if managed[name].State != "allowed" {
					delete(fails, name)
					changed = true
				}
			}
			if changed {
				saveRemoteFails(fails)
			}
		}
		for name := range present {
			setRemoteFilter(inst, c, name, managed[name], a.declaredFlatpaks())
		}
		a.enforceUserApps(inst, c, userManaged, declared)
	}
	openFilters(c, managed)
}

// dropForgedRemotes deletes a remote of a user's installation that has a
// managed remote's name but another repository or no signature check: by
// the name alone enforceUserApps would keep its apps. They are removed
// there, and ensureUserRemote adds the managed remote again when needed.
// It returns managed without those names.
func (a *Agent) dropForgedRemotes(inst *api.Account, c *api.Catalog, present map[string]api.FlatpakRemoteInfo, managed map[string]api.CatalogRemote, system map[string]api.FlatpakRemoteInfo) map[string]api.CatalogRemote {
	if !c.StoresReadOnly && !c.OnlyManagedRemotes {
		return managed // the user's installation is not limited
	}
	config := flatpakRepoConfig(inst)
	out := managed
	for name, r := range present {
		m, ok := managed[name]
		if !ok || m.State != "allowed" {
			continue
		}
		want := m.URL
		if strings.HasSuffix(want, ".flatpakrepo") {
			want = system[name].URL // the repository the file points to; unknown while the system remote is missing
		}
		badURL := want != "" && remoteURLChanged(r.URL, want)
		unsigned := config != "" && !remoteVerifies(config, name) // "": unreadable this cycle
		if !badURL && !unsigned {
			continue
		}
		if len(out) == len(managed) {
			out = maps.Clone(managed)
		}
		delete(out, name)
		if _, err := flatpakCmd(inst, time.Minute, "remote-delete", "--force", name); err != nil {
			a.problem(api.TypePackages, "deleting Flatpak remote %s of %s (not the managed repository) failed: %v", name, inst.Name, err)
			continue
		}
		delete(present, name)
		a.event("deleted Flatpak remote %s (%s): not the managed repository", name, inst.Name)
	}
	return out
}

// allowAllFilter replaces the filter of a remote that no longer needs one.
// The file stays: a user installation that was not reachable this cycle
// still points to it, and a missing file would break that remote.
const allowAllFilter = "# Managed by LiMDM: this remote is not limited.\nallow *\n"

// openFilters lifts the filter files of remotes that no longer need one.
func openFilters(c *api.Catalog, managed map[string]api.CatalogRemote) {
	files, _ := filepath.Glob(filterDir + "/limdm-*.filter")
	for _, f := range files {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "limdm-"), ".filter")
		if m := managed[name]; !c.RestrictFlathub || !m.CatalogOnly || m.State != "allowed" {
			_, _ = writeIfChanged(f, allowAllFilter, 0o644)
		}
	}
}

// managedRemotes are the catalog's Flatpak remotes by name.
func (a *Agent) managedRemotes(c *api.Catalog) map[string]api.CatalogRemote {
	managed := map[string]api.CatalogRemote{}
	for _, r := range c.Remotes {
		managed[r.Name] = r
	}
	// server before 0.10.1: Flathub, catalog only. A server that signs its
	// data always sends its remotes: none left means they were refused
	// (verifyCatalog) or unmanaged, never "Flathub allowed".
	if len(c.Remotes) == 0 && !a.state.SignedData {
		managed["flathub"] = api.CatalogRemote{Name: "flathub", URL: flathubURL, State: "allowed", CatalogOnly: true}
	}
	return managed
}

// filterDir holds the remote filter files; tests replace it.
var filterDir = "/etc/flatpak"

// appliedFilters remembers per installation and remote the filter the
// agent set ("" none). It stands in for the repository config where root
// cannot read it (NFS root_squash): remote-modify would run every cycle.
var appliedFilters sync.Map

// setRemoteFilter limits a catalog only remote to the catalog's apps while
// RestrictFlathub is on, and lifts the filter otherwise.
func setRemoteFilter(inst *api.Account, c *api.Catalog, name string, m api.CatalogRemote, declared []string) {
	file := filterDir + "/limdm-" + name + ".filter"
	want, changed := "", false
	if c.RestrictFlathub && m.CatalogOnly && m.State == "allowed" {
		// declared installs (com.limdm.flatpak) pass the filter too, and the
		// per user apps of every user: one file serves the system and the
		// user remotes, enforceUserApps limits each user to their own
		ids := slices.Concat(c.AllFlatpaks(name), declared)
		var err error
		if changed, err = writeIfChanged(file, flathubFilterContent(ids), 0o644); err != nil {
			return
		}
		want = file
	} else if !exists(file) {
		return // never filtered
	}
	// remote-modify rewrites the repository config and logs a line each
	// time: only when the filter changed or the remote does not use it
	key := "system/" + name
	if inst != nil {
		key = "user/" + inst.Name + "/" + name
	}
	cur, known := "", false
	if cfg := flatpakRepoConfig(inst); cfg != "" {
		cur, known = remoteFilter(cfg, name), true
	} else if v, ok := appliedFilters.Load(key); ok && time.Since(v.(appliedFilter).at) < filterRecheck {
		cur, known = v.(appliedFilter).file, true
	}
	if known && cur == want && (!changed || want == "") {
		return
	}
	arg := "--no-filter"
	if want != "" {
		arg = "--filter=" + file
	}
	if _, err := flatpakCmd(inst, time.Minute, "remote-modify", arg, name); err == nil {
		appliedFilters.Store(key, appliedFilter{want, time.Now()})
	}
}

// appliedFilter is a filter set where the config cannot be read; after
// filterRecheck it is set again, so one the user removed comes back.
type appliedFilter struct {
	file string
	at   time.Time
}

const filterRecheck = time.Hour

// userReads holds the user repository configs being read: a read that
// hangs (an NFS home) is given up after flatpakRead, and while it hangs
// no further one starts, so blocked reads do not pile up.
var userReads sync.Map

// flatpakRepoConfig reads the repository config of the system
// installation (inst nil) or of a user's installation; the user owns that
// path, so a link out of the home is not followed.
func flatpakRepoConfig(inst *api.Account) string {
	if inst == nil {
		return readFile("/var/lib/flatpak/repo/config")
	}
	path := inst.Home + "/.local/share/flatpak/repo/config"
	if _, busy := userReads.LoadOrStore(path, true); busy {
		return "" // unknown: the last read still hangs
	}
	ch := make(chan string, 1)
	go func() {
		defer userReads.Delete(path)
		ch <- readUserFile(inst.Home, ".local/share/flatpak/repo/config", inst.UID)
	}()
	select {
	case cfg := <-ch:
		return cfg
	case <-time.After(flatpakRead):
		return ""
	}
}

// remoteFilter is the xa.filter of remote name in an OSTree repository
// config ("" when unset or unreadable).
func remoteFilter(config, name string) string {
	in := false
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in = line == `[remote "`+name+`"]`
			continue
		}
		if k, v, ok := strings.Cut(line, "="); in && ok && strings.TrimSpace(k) == "xa.filter" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// declaredFlatpaks are the apps com.limdm.flatpak installs.
func (a *Agent) declaredFlatpaks() []string {
	if f := a.pol.Extra.Flatpak; f != nil {
		return f.Install
	}
	return nil
}

func installName(inst *api.Account) string {
	if inst == nil {
		return "system"
	}
	return inst.Name
}

// flatpakOrigins reads "flatpak list --columns=ref,origin": the installed
// refs of each remote.
func flatpakOrigins(out string) map[string][]string {
	m := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			m[f[1]] = append(m[f[1]], f[0])
		}
	}
	return m
}

// flatpakSysMu serialises changes to the system installation's remotes
// and runtimes: the cycle (applyRemotes) and background installs would
// otherwise race (remote-delete --force under a running install, OSTree
// lock contention).
var flatpakSysMu sync.Mutex

// ensureRemoteLocked makes the remote of a Flatpak source available system
// wide; the caller holds flatpakSysMu.
func (a *Agent) ensureRemoteLocked(name string) error {
	if !hasCmd("flatpak") {
		if err := a.host.install("flatpak"); err != nil {
			return err
		}
	}
	url, err := a.remoteURL(name)
	if err != nil {
		return err
	}
	out, _ := flatpakCmd(nil, flatpakRead, "remotes", "--show-disabled", "--columns=name,url,title,options")
	if err := applyRemote(nil, api.FlatpakRemote{Name: name, URL: url}, parseFlatpakRemotes(out, "system")); err != nil {
		return err
	}
	// the catalog may have gained this app since the cycle wrote the filter
	if c := a.state.Catalog; c != nil {
		setRemoteFilter(nil, c, name, a.managedRemotes(c)[name], a.declaredFlatpaks())
	}
	return nil
}

// remoteURL is the URL of an allowed managed remote.
func (a *Agent) remoteURL(name string) (string, error) {
	url := ""
	if c := a.state.Catalog; c != nil {
		for _, r := range c.Remotes {
			if r.Name == name {
				if r.State != "allowed" {
					return "", fmt.Errorf("remote %s is blocked", name)
				}
				url = r.URL
			}
		}
	}
	if url == "" && name == "flathub" && !a.state.SignedData { // server before 0.10.1 (applyRemotes)
		url = flathubURL
	}
	if url == "" {
		return "", fmt.Errorf("remote %s is not managed", name)
	}
	return url, nil
}

// storeLockActions are the polkit actions the store lock denies to every
// user but root.
var storeLockActions = []string{
	"org.freedesktop.packagekit.package-install",
	"org.freedesktop.packagekit.package-install-untrusted",
	"org.freedesktop.packagekit.package-remove",
	"org.freedesktop.packagekit.system-update",
	"org.freedesktop.packagekit.upgrade-system",
	"org.freedesktop.packagekit.repair-system",
	"org.freedesktop.packagekit.system-sources-configure",
	"org.freedesktop.packagekit.package-downgrade",
	"org.freedesktop.packagekit.package-reinstall",
	"org.freedesktop.packagekit.system-trust-signing-key",
	"org.freedesktop.packagekit.trigger-offline-update",
	"org.freedesktop.packagekit.trigger-offline-upgrade",
	// snapd: Ubuntu's App Center and snap install, connect and set as a user
	"io.snapcraft.snapd.manage",
	"io.snapcraft.snapd.manage-interfaces",
	"io.snapcraft.snapd.manage-configuration",
	"io.snapcraft.snapd.login",
	"org.freedesktop.Flatpak.app-install",
	"org.freedesktop.Flatpak.runtime-install",
	"org.freedesktop.Flatpak.install-bundle",
	"org.freedesktop.Flatpak.app-uninstall",
	"org.freedesktop.Flatpak.runtime-uninstall",
	"org.freedesktop.Flatpak.modify-repo",
	"org.freedesktop.Flatpak.configure-remote",
	"org.freedesktop.Flatpak.configure",
	"org.manjaro.pamac.commit",
	// pamac's other actions write pamac.conf (AUR back on) and the like
	"org.manjaro.pamac.*",
	// fwupd: GNOME Software's firmware page, KDE Discover and fwupdmgr
	// enable remotes (LVFS testing), install, downgrade and change BIOS
	// settings through it; firmware comes through IT only
	"org.freedesktop.fwupd.*",
	// rpm-ostree: GNOME Software on Silverblue and Kinoite layers packages,
	// upgrades and rebases through it
	"org.projectatomic.rpmostree1.*",
	// aptdaemon (Mint's software manager), software-properties (PPAs,
	// sources) and synaptic on Debian and Ubuntu
	"org.debian.apt.*",
	"com.ubuntu.softwareproperties.*",
	"com.ubuntu.pkexec.synaptic",
	// dnf5daemon: GNOME Software on Fedora 45 installs through it, wheel
	// users without a password; the prefix covers actions added later
	"org.rpm.dnf.v0.rpm.execute_transaction",
	"org.rpm.dnf.v0.rpm.execute_trusted_transaction",
	"org.rpm.dnf.v0.rpm.Repo.conf_write",
	"org.rpm.dnf.v0.rpm.Repo.confirm_key",
	"org.rpm.dnf.v0.base.Config.override",
	"org.rpm.dnf.v0.*",
	// Fedora's third party repositories switch (GNOME Software, initial setup)
	"org.fedoraproject.thirdparty.run",
	"org.fedoraproject.thirdparty.opt-out",
}

// osUpdateActions are denied while an update rule installs OS updates,
// also without the store lock: active local users may install every OS
// update through GNOME Software or KDE Discover by default, outside the
// rule's window, ring and reboot policy.
var osUpdateActions = []string{
	"org.freedesktop.packagekit.system-update",
	"org.freedesktop.packagekit.upgrade-system",
	"org.freedesktop.packagekit.trigger-offline-update",
	"org.freedesktop.packagekit.trigger-offline-upgrade",
}

// flatpakUpdateActions are denied too while an update rule installs
// Flatpak updates: active local users may run them by default, outside
// the rule's window and ring.
var flatpakUpdateActions = []string{"org.freedesktop.Flatpak.app-update", "org.freedesktop.Flatpak.runtime-update"}

// storeLockRule is the polkit rule of the store lock for actions; an
// action ending in * stands for every action with that prefix.
func storeLockRule(actions []string) string {
	return "// Managed by LiMDM: software is installed and updated through LiMDM only.\n" +
		"polkit.addRule(function(action, subject) {\n    var denied = [\n        \"" +
		strings.Join(actions, "\",\n        \"") + "\"\n    ];\n" +
		"    var hit = denied.some(function(d) {\n        return d.slice(-1) == \"*\" ? action.id.indexOf(d.slice(0, -1)) == 0 : action.id == d;\n    });\n" +
		"    if (hit && subject.user != \"root\") {\n        return polkit.Result.NO;\n    }\n});\n"
}

// storeLockSet is what the store lock denies: everything with the lock
// on, and the OS and Flatpak update actions while update rules install
// them.
func storeLockSet(on, osUpdates, flatpakUpdates bool) []string {
	var actions []string
	if on {
		actions = slices.Clone(storeLockActions)
	} else if osUpdates {
		actions = slices.Clone(osUpdateActions)
	}
	if flatpakUpdates {
		actions = append(actions, flatpakUpdateActions...)
	}
	return actions
}

// GNOME Software downloads and offers every update on its own: with the
// store lock or an update rule that installs OS updates its update page
// goes, so no install nobody may run is offered.
const (
	gnomeSoftwareDconf      = "/etc/dconf/db/local.d/60-limdm-software"
	gnomeSoftwareDconfLocks = "/etc/dconf/db/local.d/locks/60-limdm-software"
)

// applyGnomeSoftwareDconf writes or removes the GNOME Software update
// settings where dconf is in use; it never installs dconf for them.
func applyGnomeSoftwareDconf(on bool) error {
	settings, locks := "", ""
	if on && hasCmd("dconf") {
		settings = managedHeader + "[org/gnome/software]\ndownload-updates=false\nallow-updates=false\n"
		locks = managedHeader + "/org/gnome/software/download-updates\n/org/gnome/software/allow-updates\n"
	}
	c1, e1 := writeOrRemove(gnomeSoftwareDconf, settings, 0o644)
	c2, e2 := writeOrRemove(gnomeSoftwareDconfLocks, locks, 0o644)
	if err := errors.Join(e1, e2); err != nil || !c1 && !c2 || !hasCmd("dconf") {
		return err
	}
	return dconfUpdate(true, settings != "")
}

// applyStoreLock makes GNOME Software, KDE Discover and Manjaro's pamac
// read only, and switches off pamac's AUR builds while the lock is on.
// With rules (false when LiMDM lets go of the device) users may not run
// the OS or Flatpak updates the update rules install either.
func (a *Agent) applyStoreLock(on, rules bool) {
	osUpdates := rules && a.pol.Updates.Installs()
	if b, err := os.ReadFile(pamacConf); err == nil {
		if next := pamacAUR(string(b), on); next != string(b) {
			if _, err := writeIfChanged(pamacConf, next, 0o644); err != nil {
				a.event("store lock: %v", err)
			} else {
				a.event("pamac AUR builds off: %v", on)
			}
		}
	}
	// sudo dnf, apt, pacman (pkgguard.go); open while IT released the
	// uninstall, or the agent's removal would be refused
	a.applyPkgGuard(on && !uninstallAllowed(time.Now()))
	if err := applyGnomeSoftwareDconf(on || osUpdates); err != nil {
		a.event("store lock: %v", err)
	}
	content, pkla := "", ""
	if actions := storeLockSet(on, osUpdates, rules && a.flatpakUpdatesManaged()); len(actions) > 0 {
		content = storeLockRule(actions)
		// polkit 0.105 (Ubuntu 22.04, Mint 21, Debian before 12) reads only
		// .pkla files and ignores the JavaScript rule
		if exists(filepath.Dir(filepath.Dir(storeReadOnlyPkla))) {
			pkla = storeLockPkla(actions)
		}
	}
	if pkla != "" {
		if err := mkdirReadable(filepath.Dir(storeReadOnlyPkla)); err != nil {
			a.event("store lock: %v", err)
		}
	}
	_, err := writeOrRemove(storeReadOnlyPkla, pkla, 0o644)
	if changed, err2 := writeOrRemove(storeReadOnly, content, 0o644); err != nil || err2 != nil {
		a.event("store lock: %v", errors.Join(err, err2))
	} else if changed {
		a.event("software stores read only: %v", on)
	}
}

// pamacConf is the configuration of pamac, Manjaro's software store.
const pamacConf = "/etc/pamac.conf"

// pamacAUROff marks the AUR options the store lock commented out, so that
// lifting the lock restores exactly those and nothing an admin set.
const pamacAUROff = " # LiMDM store lock"

// pamacAUR comments out EnableAUR and CheckAURUpdates while the store is
// locked (AUR packages are built from unsigned user recipes) and restores
// them when the lock is lifted.
func pamacAUR(conf string, lock bool) string {
	lines := strings.Split(conf, "\n")
	for i, l := range lines {
		t := strings.TrimSpace(l)
		switch {
		case lock && (t == "EnableAUR" || t == "CheckAURUpdates"):
			lines[i] = "#" + t + pamacAUROff
		case !lock && strings.HasPrefix(t, "#") && strings.HasSuffix(t, pamacAUROff):
			lines[i] = strings.TrimSuffix(strings.TrimPrefix(t, "#"), pamacAUROff)
		}
	}
	return strings.Join(lines, "\n")
}

// storeLockPkla is storeLockRule for polkit 0.105, whose Action key takes
// globs, so a prefix entry ending in * works there as is. It cannot exempt root;
// the agent runs package managers and flatpak as root directly, without
// polkit.
func storeLockPkla(actions []string) string {
	return "# Managed by LiMDM: software is installed through the LiMDM catalog only.\n[LiMDM store read only]\nIdentity=unix-user:*\nAction=" +
		strings.Join(actions, ";") + "\nResultAny=no\nResultInactive=no\nResultActive=no\n"
}

// cacheCatalogIcons fetches app icons for the desktop app (readable by users).
func (a *Agent) cacheCatalogIcons(c *api.Catalog) {
	// explicit chmod of both levels: the agent runs with UMask=0077, and the
	// desktop app reads the icons as the user
	if err := os.MkdirAll(catalogIconsDir, 0o755); err != nil { //nolint:gosec // icons are read by the user's desktop app
		return
	}
	_ = os.Chmod(brandingDir, 0o755)     //nolint:gosec // see above
	_ = os.Chmod(catalogIconsDir, 0o755) //nolint:gosec // see above
	apps := c.Apps
	for _, u := range c.Users {
		apps = slices.Concat(apps, u.Apps)
	}
	for _, app := range apps {
		if app.IconHash == "" {
			continue
		}
		f := catalogIconsDir + "/" + app.ID + ".png"
		stamp := f + "." + app.IconHash[:12]
		if exists(stamp) {
			_ = os.Chmod(f, 0o644) //nolint:gosec // repairs icons cached before the permission fix
			continue
		}
		var png []byte
		if err := a.getBytes("/api/v1/catalog/icons/"+app.ID, 512<<10, &png); err != nil {
			continue
		}
		if _, err := writeIfChanged(f, string(png), 0o644); err == nil {
			_ = os.WriteFile(stamp, nil, 0o644) //nolint:gosec // marker next to a public icon
		}
	}
}

// ---- desktop socket operations ----

// DesktopApp is a catalog entry as the desktop app shows it.
type DesktopApp struct {
	api.CatalogApp
	Installed bool   `json:"installed"`
	Via       string `json:"via,omitempty"`
	Busy      string `json:"busy,omitempty"` // install | remove while running
	Error     string `json:"error,omitempty"`
	Icon      string `json:"icon,omitempty"`  // cached icon file
	Scope     string `json:"scope,omitempty"` // "user": a per user app, installed for the caller only
}

func (a *Agent) desktopCatalog(flatpaks []api.FlatpakApp) []DesktopApp {
	c := a.state.Catalog
	if c == nil {
		return nil
	}
	fl := a.deviceFlatpaks(flatpaks)
	out := make([]DesktopApp, 0, len(c.Apps))
	for _, app := range c.Apps {
		out = append(out, a.desktopApp(app, fl))
	}
	return out
}

func (a *Agent) desktopApp(app api.CatalogApp, fl map[string]string) DesktopApp {
	st := a.appState(app, fl)
	d := DesktopApp{CatalogApp: app, Installed: st.Installed, Via: st.Via, Error: st.Error}
	if f := catalogIconsDir + "/" + app.ID + ".png"; exists(f) {
		d.Icon = f
	}
	return d
}

// storeAction runs an install, removal or request a user asked for.
// also are the additional packages a user confirmed for a removal.
// An app of the user's own section (Catalog.Users) wins over the device's.
func (a *Agent) storeAction(op, id, user, note string, also []string) DesktopResponse {
	app, ok := a.catalogApp(id)
	perUser := false
	if sec := a.userSection(user); sec != nil {
		if i := slices.IndexFunc(sec.Apps, func(x api.CatalogApp) bool { return x.ID == id }); i >= 0 {
			app, ok, perUser = sec.Apps[i], true, true
		}
	}
	if !ok {
		return DesktopResponse{Error: "not in the catalog"}
	}
	switch op {
	case "request":
		if app.Mode != api.AppOnRequest {
			return DesktopResponse{Error: "this app needs no request"}
		}
		a.evMu.Lock()
		if !slices.ContainsFunc(a.state.AppRequests, func(r api.AppRequest) bool { return r.App == id && r.User == user }) {
			a.state.AppRequests = append(a.state.AppRequests, api.AppRequest{App: id, User: user, Note: truncate(note, 500)})
		}
		a.evMu.Unlock()
		a.requestSince.Store(time.Now().Unix())
		a.kickCheckin()
		return DesktopResponse{OK: true}
	case "install":
		if app.Mode == api.AppOnRequest && app.Request != "approved" {
			return DesktopResponse{Error: "this app needs approval by IT"}
		}
	case "remove":
		if app.Mode != api.AppAvailable {
			return DesktopResponse{Error: "IT manages this app"}
		}
		if !perUser { // a user's Flatpak takes no packages with it
			if r := a.removalCheck(app, also); r != nil {
				return *r
			}
		}
	default:
		return DesktopResponse{Error: "unknown operation"}
	}
	if perUser {
		if !a.store.start(userKey(id, user), op) {
			return DesktopResponse{Error: "already in progress"}
		}
		a.runUserStoreJob(app, op, user)
		return DesktopResponse{OK: true}
	}
	if !a.store.start(id, op) {
		return DesktopResponse{Error: "already in progress"}
	}
	a.runStoreJob(app, op, user, also)
	return DesktopResponse{OK: true}
}

// runUserStoreJob is runStoreJob for a per user app: flatpak --user as
// that user.
func (a *Agent) runUserStoreJob(app api.CatalogApp, op, who string) {
	go func() {
		acct, err := lookupUser(who)
		if err == nil && op == "install" {
			err = a.installUserApp(&acct, app)
		} else if err == nil {
			err = a.removeUserApp(&acct, app)
		}
		a.store.finish(userKey(app.ID, who), err)
		if err != nil {
			a.event("%s of %s requested by %s failed: %v", op, app.Name, who, err)
		} else {
			a.event("%s of %s requested by %s", op, app.Name, who)
		}
		a.kickCheckin()
	}()
}

// runStoreJob installs or removes an app in the background; the job
// table keeps the state for the desktop app.
func (a *Agent) runStoreJob(app api.CatalogApp, op, who string, also []string) {
	go func() {
		accts, _ := nssAccounts()
		apps, _ := flatpakInventory(accts)
		var err error
		if op == "install" {
			err = a.installApp(app)
		} else {
			err = a.removeApp(app, a.deviceFlatpaks(apps), also)
		}
		a.store.finish(app.ID, err)
		if err != nil {
			a.event("%s of %s requested by %s failed: %v", op, app.Name, who, err)
		} else {
			a.event("%s of %s requested by %s", op, app.Name, who)
		}
		a.kickCheckin() // report the new state
	}()
}

// appCommand runs an install or removal IT sent from the console.
func (a *Agent) appCommand(op, id string) (string, error) {
	app, ok := a.catalogApp(id)
	if !ok {
		return "", fmt.Errorf("%s is not in this device's catalog", id)
	}
	if !a.store.start(id, op) {
		return "", errors.New("already in progress")
	}
	a.runStoreJob(app, op, "IT", nil)
	return op + " of " + app.Name + " started", nil
}

func (a *Agent) kickCheckin() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// flathubFilterContent allows runtimes and the catalog's apps of a remote, nothing else.
func flathubFilterContent(ids []string) string {
	var b strings.Builder
	b.WriteString("# Managed by LiMDM: this remote offers only the software catalog.\ndeny *\nallow runtime/*\n")
	ids = slices.Clone(ids)
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		b.WriteString("allow app/" + id + "\n")
	}
	return b.String()
}

// ---- apps outside the catalog ----

// DesktopHit is a search result; Icon is a cached file the app can read.
type DesktopHit struct {
	api.FlatpakHit
	Icon string `json:"icon,omitempty"`
}

// searchApps asks the server (which asks Flathub) and caches the icons.
func (a *Agent) searchApps(q string) DesktopResponse {
	q = strings.TrimSpace(q)
	if len(q) < 2 || len(q) > 80 {
		return DesktopResponse{Error: "search: 2 to 80 characters"}
	}
	var body []byte
	if err := a.getBytes("/api/v1/catalog/search?q="+url.QueryEscape(q), 1<<20, &body); err != nil {
		return DesktopResponse{Error: "the server did not answer the search"}
	}
	var hits []api.FlatpakHit
	if err := json.Unmarshal(body, &hits); err != nil {
		return DesktopResponse{Error: "the server did not answer the search"}
	}
	if err := os.MkdirAll(searchIconsDir, 0o755); err == nil { //nolint:gosec // icons are read by the user's desktop app
		_ = os.Chmod(searchIconsDir, 0o755) //nolint:gosec // see above, the agent runs with UMask=0077
	}
	pruneSearchIcons(time.Now())
	out := make([]DesktopHit, 0, len(hits))
	for _, h := range hits {
		if api.ValidFlatpakID(h.ID) {
			out = append(out, DesktopHit{FlatpakHit: h})
		}
	}
	a.searchIcons(out)
	return DesktopResponse{OK: true, Hits: out}
}

// requestNewApp queues a request for an app outside the catalog; IT decides
// in the console.
func (a *Agent) requestNewApp(r api.AppRequest) DesktopResponse {
	if !api.ValidFlatpakID(r.Flatpak) || (r.Remote != "" && !api.ValidRemoteName(r.Remote)) {
		return DesktopResponse{Error: "invalid app"}
	}
	// the name shows in other users' terminals (limdm software requests): no control characters
	r.Name, r.Note = truncate(strings.TrimSpace(printable(r.Name)), 80), truncate(r.Note, 500)
	a.evMu.Lock()
	switch {
	case slices.ContainsFunc(a.state.AppRequests, func(q api.AppRequest) bool { return q.Flatpak == r.Flatpak }):
	case len(a.state.AppRequests) >= 20:
		a.evMu.Unlock()
		return DesktopResponse{Error: "too many open requests, wait for the next check in"}
	default:
		a.state.AppRequests = append(a.state.AppRequests, r)
	}
	a.evMu.Unlock()
	a.requestSince.Store(time.Now().Unix())
	a.kickCheckin()
	return DesktopResponse{OK: true}
}

// withQueued adds the requests of user not yet sent to the server as pending.
func (a *Agent) withQueued(reqs []api.RequestState, user string) []api.RequestState {
	out := slices.Clone(reqs)
	a.evMu.Lock()
	defer a.evMu.Unlock()
	for _, q := range a.state.AppRequests {
		if q.Flatpak != "" && q.User == user && !slices.ContainsFunc(out, func(r api.RequestState) bool { return r.Flatpak == q.Flatpak }) {
			out = append(out, api.RequestState{Flatpak: q.Flatpak, Name: q.Name, Status: "pending"})
		}
	}
	return out
}

// requestDecision is IT's answer to a request of this device; User is set
// for the request of one user (a per user app, a request for a new app).
type requestDecision struct {
	Name, Status string // approved | denied
	Install      bool
	User         string
}

// requestDecisions lists the requests pending in old and decided in cur.
func requestDecisions(old, cur *api.Catalog) []requestDecision {
	if old == nil || cur == nil {
		return nil
	}
	pending := map[string]bool{}
	for _, app := range old.Apps {
		if app.Request == "pending" {
			pending["app:"+app.ID] = true
		}
	}
	for _, u := range old.Users {
		for _, app := range u.Apps {
			if app.Request == "pending" {
				pending["app:"+userKey(app.ID, u.Username)] = true
			}
		}
	}
	for _, r := range old.Requests {
		if r.Status == "pending" {
			pending["flatpak:"+userKey(r.Flatpak, r.User)] = true
		}
	}
	decided := func(s string) bool { return s == "approved" || s == "denied" }
	var out []requestDecision
	for _, app := range cur.Apps {
		if pending["app:"+app.ID] && decided(app.Request) {
			out = append(out, requestDecision{Name: app.Name, Status: app.Request, Install: app.Install})
		}
	}
	for _, u := range cur.Users {
		for _, app := range u.Apps {
			if pending["app:"+userKey(app.ID, u.Username)] && decided(app.Request) {
				out = append(out, requestDecision{Name: app.Name, Status: app.Request, Install: app.Install, User: u.Username})
			}
		}
	}
	for _, r := range cur.Requests {
		if pending["flatpak:"+userKey(r.Flatpak, r.User)] && decided(r.Status) {
			out = append(out, requestDecision{Name: r.Name, Status: r.Status, Install: r.Install, User: r.User})
		}
	}
	return out
}

// announceDecisions shows desktop users IT's answer to their requests as
// soon as a catalog brings it; true when an approved app is to be
// installed now.
func (a *Agent) announceDecisions(old, cur *api.Catalog) bool {
	install := false
	for _, d := range requestDecisions(old, cur) {
		d.Name = notifyText(d.Name)
		notifyUsers := a.notifyUsers // the name keeps the texts in the locale check
		if d.User != "" {            // only the user who asked
			company := a.company()
			notifyUsers = func(urgency, title, body string, args ...any) bool {
				return notifyOnly(company, d.User, urgency, title, body, args...)
			}
		}
		switch {
		case d.Status == "denied":
			notifyUsers(normal, "App request declined", "IT declined your request for %s.", d.Name)
		case d.Install:
			install = true
			notifyUsers(normal, "App request approved", "IT approved %s and installs it now.", d.Name)
		default:
			notifyUsers(normal, "App request approved", "IT approved %s. You can install it now in the software catalog.", d.Name)
		}
	}
	return install
}

// notifyText makes a name a user typed (a request for a new app) plain text
// in a notification: notify-send bodies take markup such as links.
func notifyText(s string) string {
	return html.EscapeString(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
}

// trackRequests notes since when a request waits for IT: pollLoop asks
// every requestPoll meanwhile, for at most requestPollMax.
func (a *Agent) trackRequests() {
	open := false
	if c := a.state.Catalog; c != nil {
		pending := func(x api.CatalogApp) bool { return x.Request == "pending" }
		open = slices.ContainsFunc(c.Apps, pending) ||
			slices.ContainsFunc(c.Users, func(u api.UserCatalog) bool { return slices.ContainsFunc(u.Apps, pending) }) ||
			slices.ContainsFunc(c.Requests, func(r api.RequestState) bool { return r.Status == "pending" })
	}
	a.evMu.Lock()
	open = open || len(a.state.AppRequests) > 0
	a.evMu.Unlock()
	switch {
	case !open:
		a.requestSince.Store(0)
	case a.requestSince.Load() == 0:
		a.requestSince.Store(time.Now().Unix())
	}
}
