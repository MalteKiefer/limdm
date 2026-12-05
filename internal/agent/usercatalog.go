package agent

import (
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Per user catalog apps (Catalog.Users): a device user gets apps on top of
// the device's. They are installed with flatpak --user, run as that user,
// never as packages; their runtimes go to the system installation, so
// each exists once. Installs start at login (session-start from the tray)
// or, without the tray, in the next cycle while the user has a session.
// Nothing is uninstalled when a section goes away: enforceUserApps keeps
// what the agent installed (UserInstalled).

// userRunPrefix marks the jobs entry of a running applyUserCatalog.
const userRunPrefix = "@"

// userKey is the job and ApprovedInstalled key of a per user app.
func userKey(id, username string) string { return id + "@" + username }

// deviceUser: name is on the device user list the server signed.
func (a *Agent) deviceUser(name string) bool {
	return slices.ContainsFunc(a.state.Users, func(u api.User) bool { return u.Username == name })
}

// userSection is the catalog section of a device user, nil for anyone else
// (the list may have shrunk since the catalog came).
func (a *Agent) userSection(name string) *api.UserCatalog {
	c := a.state.Catalog
	if c == nil || name == "" || !a.deviceUser(name) {
		return nil
	}
	for i := range c.Users {
		if c.Users[i].Username == name {
			return &c.Users[i]
		}
	}
	return nil
}

// errNoAccount: the name service does not know a section user.
var errNoAccount = errors.New("the account is not found on this device")

// lookupUser resolves a section user without touching the home: root may
// not read an NFS home (root_squash). Without cgo os/user reads only
// /etc/passwd, so directory users (SSSD, LDAP, winbind) come from getent.
// Tests replace it.
var lookupUser = func(name string) (api.Account, error) {
	acct, err := passwdAccount(name)
	if err != nil {
		return api.Account{}, err
	}
	if acct.UID < 1000 || !filepath.IsAbs(acct.Home) {
		return api.Account{}, fmt.Errorf("%s is not a regular account", name)
	}
	return acct, nil
}

func passwdAccount(name string) (api.Account, error) {
	if u, err := user.Lookup(name); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		return api.Account{Name: u.Username, UID: uid, GID: gid, Home: u.HomeDir}, nil
	}
	if !userRe.MatchString(name) {
		return api.Account{}, errNoAccount
	}
	out, err := run(flatpakRead, "getent", "passwd", name)
	if err != nil {
		return api.Account{}, errNoAccount
	}
	return getentAccount(out, name)
}

// getentAccount reads the line of name from getent passwd output.
func getentAccount(out, name string) (api.Account, error) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 7 || f[0] != name {
			continue
		}
		uid, e1 := strconv.Atoi(f[2])
		gid, e2 := strconv.Atoi(f[3])
		if e1 != nil || e2 != nil {
			break
		}
		return api.Account{Name: name, UID: uid, GID: gid, Home: f[5]}, nil
	}
	return api.Account{}, errNoAccount
}

// sessionUsers are the accounts with a login session (logind, or a
// graphical one found in /proc where there is no logind). Tests replace it.
var sessionUsers = func() map[string]bool {
	m := map[string]bool{}
	for _, s := range loginSessions() {
		if s.Class == "user" && s.State != "closing" {
			m[s.User] = true
		}
	}
	for _, s := range graphicalSessions() {
		m[s.user] = true
	}
	return m
}

// userFlatpaks are the Flatpaks a user has: the user installation, read as
// the user, and the system one (runtimes included). missing are the
// runtimes of the user's apps, by app ID, that the system installation
// lacks.
func userFlatpaks(acct *api.Account) (fl map[string]string, missing map[string]string, err error) {
	out, err := flatpakCmd(acct, flatpakRead, "list", "--app", "--columns=application,runtime")
	if err != nil {
		return nil, nil, err
	}
	fl, need := map[string]string{}, map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		f := flatpakColumns(l, 2)
		if f[0] == "" || f[0] == "Application ID" {
			continue
		}
		fl[f[0]] = acct.Name
		if f[1] != "" {
			need[f[0]] = f[1]
		}
	}
	sys, err := flatpakCmd(nil, flatpakRead, "list", "--columns=ref")
	if err != nil {
		return fl, nil, nil // runtimes unknown: none counts as missing
	}
	have := map[string]bool{}
	for _, l := range strings.Split(sys, "\n") {
		ref := strings.TrimSpace(l)
		if id, _, ok := strings.Cut(ref, "/"); ok {
			fl[id], have[ref] = "system", true
		}
	}
	missing = map[string]string{}
	for id, rt := range need {
		if !have[rt] {
			missing[id] = rt
		}
	}
	return fl, missing, nil
}

// cacheUserFlatpaks keeps what was read from a user installation for the
// check in and the desktop (userFlatpaksOf); they never read a home
// themselves.
func (a *Agent) cacheUserFlatpaks(name string, fl map[string]string) {
	own := map[string]string{}
	for id, where := range fl {
		if where == name {
			own[id] = where
		}
	}
	a.userFlMu.Lock()
	defer a.userFlMu.Unlock()
	if a.lastUserFlatpaks == nil {
		a.lastUserFlatpaks = map[string]map[string]string{}
	}
	a.lastUserFlatpaks[name] = own
}

// noteUserFlatpak records an install (on) or removal in the cache.
func (a *Agent) noteUserFlatpak(name, id string, on bool) {
	a.userFlMu.Lock()
	defer a.userFlMu.Unlock()
	m := a.lastUserFlatpaks[name]
	if on {
		if m == nil {
			if a.lastUserFlatpaks == nil {
				a.lastUserFlatpaks = map[string]map[string]string{}
			}
			m = map[string]string{}
			a.lastUserFlatpaks[name] = m
		}
		m[id] = name
	} else {
		delete(m, id)
	}
}

// userFlatpaksOf are a user's Flatpaks without running flatpak: the system
// ones from the inventory, the user's from the last read (or from the
// inventory where root can list them).
func (a *Agent) userFlatpaksOf(name string, inv []api.FlatpakApp) map[string]string {
	fl := inventoryFor(name, inv)
	a.userFlMu.Lock()
	defer a.userFlMu.Unlock()
	for id, where := range a.lastUserFlatpaks[name] {
		fl[id] = where
	}
	return fl
}

// networkDown: flatpak failed because the network is not up yet (a Wi-Fi,
// 802.1X or VPN that comes with the login). flatpak runs with LC_ALL=C.
func networkDown(msg string) bool {
	for _, m := range []string{"Could not resolve", "Couldn't resolve", "Temporary failure in name resolution",
		"Network is unreachable", "No route to host", "Could not connect", "Couldn't connect", "Connection refused", "Timeout was reached"} {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// netRetry is appRetry for a network failure: the next cycle tries again.
const netRetry = 2 * time.Minute

// inventoryFor is userFlatpaks from the inventory, which lists a user
// installation only where root can see it.
func inventoryFor(name string, inv []api.FlatpakApp) map[string]string {
	fl := map[string]string{}
	for _, f := range inv {
		if f.Installation == "system" || f.Installation == name {
			fl[f.ID] = f.Installation
		}
	}
	return fl
}

// startUserCatalog runs applyUserCatalog for a device user in the
// background, one run per user at a time.
func (a *Agent) startUserCatalog(name string) {
	sec := a.userSection(name)
	if sec == nil || len(sec.Apps) == 0 || !a.store.start(userRunPrefix+name, "apply") {
		return
	}
	s, company := *sec, a.company()
	go func() {
		defer a.store.finish(userRunPrefix+name, nil)
		_ = a.survive("user catalog", func() { a.applyUserCatalog(s, company) })
	}()
}

// applyUserCatalog installs a user's required apps and those IT approved
// with install. Failed apps wait appRetry, as on the device level.
func (a *Agent) applyUserCatalog(sec api.UserCatalog, company string) {
	acct, err := lookupUser(sec.Username)
	if err != nil {
		a.log.Info("user catalog", "user", sec.Username, "err", err)
		// the console shows why the apps do not come
		for _, app := range sec.Apps {
			key := userKey(app.ID, sec.Username)
			if j := a.store.job(key); (j == nil || j.Err != "") && a.autoInstallKey(app, key, false) {
				a.store.finish(key, err)
			}
		}
		return
	}
	fl, missing, err := userFlatpaks(&acct)
	if err != nil {
		a.log.Warn("user catalog: reading the Flatpaks failed", "user", acct.Name, "err", err)
		return
	}
	a.cacheUserFlatpaks(acct.Name, fl)
	a.repairRuntimes(acct.Name, missing, sec)
	done := false
	for _, app := range sec.Apps {
		key := userKey(app.ID, acct.Name)
		installed := a.appState(app, fl).Installed
		if !a.autoInstallKey(app, key, installed) || installed {
			continue
		}
		prev := a.store.job(key)
		if prev != nil && (prev.Err == "" || time.Since(prev.At) < retryAfter(prev.Err)) {
			continue
		}
		if !a.store.start(key, "install") {
			continue
		}
		err := a.installUserApp(&acct, app)
		a.store.finish(key, err)
		done = true
		if err != nil {
			a.event("installing %s failed: %v", app.Name+" ("+acct.Name+")", err)
		}
		if !tellUser(app, err, prev) {
			continue
		}
		if err != nil {
			notifyOnly(company, acct.Name, normal, "App installation failed", "%s could not be installed: %s", notifyText(app.Name), notifyText(truncate(err.Error(), 200)))
		} else {
			notifyOnly(company, acct.Name, normal, "App installed", "%s is installed.", notifyText(app.Name))
		}
	}
	if done {
		a.kickCheckin()
	}
}

// tellUser: the user learns the result of an install they asked for once,
// not at every retry, and nothing while the network is not up yet (the
// next cycle tries again).
func tellUser(app api.CatalogApp, err error, prev *appJob) bool {
	return app.Mode != api.AppRequired && (err == nil || !networkDown(err.Error()) && (prev == nil || prev.Err != err.Error()))
}

// retryAfter is how long a failed per user install waits.
func retryAfter(msg string) time.Duration {
	if networkDown(msg) {
		return netRetry
	}
	return appRetry
}

// installUserApp installs an app into a user's installation from its first
// Flatpak source: the runtime system wide, then the app as the user.
// Without flatpak it fails: a user's install never installs packages as
// root.
func (a *Agent) installUserApp(acct *api.Account, app api.CatalogApp) error {
	i := slices.IndexFunc(app.Sources, func(s api.AppSource) bool { return s.Kind == "flatpak" && s.Flatpak != "" })
	if i < 0 {
		return errors.New("no Flatpak source for a per user install")
	}
	if !hasCmd("flatpak") {
		return errors.New("flatpak is not installed")
	}
	src := app.Sources[i]
	remote := src.RemoteOf()
	if err := a.installRuntimeOf(remote, src.Flatpak); err != nil {
		return err
	}
	if err := a.ensureUserRemote(acct, remote); err != nil {
		return err
	}
	// no --or-update here nor for the runtime: updates keep to the update
	// rules' window and ring
	if _, err := flatpakCmd(acct, time.Hour, "install", "-y", "--noninteractive", remote, src.Flatpak); err != nil && !alreadyInstalled(err) {
		if s := err.Error(); strings.Contains(s, "No space left") || strings.Contains(s, "Disk quota exceeded") {
			return errors.New("no space in the user's home")
		}
		return fmt.Errorf("flatpak: %w", err)
	}
	a.event("installed %s (Flatpak %s)", app.Name+" ("+acct.Name+")", src.Flatpak)
	a.evMu.Lock()
	if a.state.UserInstalled == nil {
		a.state.UserInstalled = map[string][]string{}
	}
	if !slices.Contains(a.state.UserInstalled[acct.Name], src.Flatpak) {
		a.state.UserInstalled[acct.Name] = append(a.state.UserInstalled[acct.Name], src.Flatpak)
	}
	a.evMu.Unlock()
	a.noteUserFlatpak(acct.Name, src.Flatpak, true)
	return nil
}

// installRuntimeOf sets up the remote and the runtime of a per user app in
// the system installation, holding flatpakSysMu throughout.
func (a *Agent) installRuntimeOf(remote, flatpak string) error {
	flatpakSysMu.Lock()
	defer flatpakSysMu.Unlock()
	if err := a.ensureRemoteLocked(remote); err != nil { // the runtime comes from the system remote
		return err
	}
	out, err := flatpakCmd(nil, time.Minute, "remote-info", "--show-runtime", remote, flatpak)
	if err != nil {
		return fmt.Errorf("flatpak: %w", err)
	}
	if rt := strings.TrimSpace(out); rt != "" {
		return installRuntime(remote, rt)
	}
	return nil
}

// runtimeRefRe is a runtime ref without its "runtime/" prefix: name/arch/branch.
var runtimeRefRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_-]+)+/[A-Za-z0-9_]+/[A-Za-z0-9_.-]+$`)

// installRuntime installs a runtime system wide from remote, or from any
// system remote that has it (remote "", or a vendor remote that ships the
// app without its runtime, as a device install does). It is pinned: no
// system app needs it, and flatpak before 1.9.1, or for a runtime that
// came as a dependency, would remove it with "uninstall --unused".
// The caller holds flatpakSysMu.
func installRuntime(remote, rt string) error {
	if !runtimeRefRe.MatchString(rt) {
		return fmt.Errorf("flatpak runtime: not a runtime ref: %q", truncate(rt, 120))
	}
	rt = "runtime/" + rt // an explicit ref: never read as an option or an app
	var err error
	if remote != "" {
		_, err = flatpakCmd(nil, time.Hour, "install", "-y", "--noninteractive", remote, rt)
	}
	if remote == "" || err != nil && !alreadyInstalled(err) {
		if _, err := flatpakCmd(nil, time.Hour, "install", "-y", "--noninteractive", rt); err != nil && !alreadyInstalled(err) {
			return fmt.Errorf("flatpak runtime: %w", err)
		}
	}
	_, _ = flatpakCmd(nil, time.Minute, "pin", rt) // flatpak before 1.9.1 has no pin
	return nil
}

// repairRuntimes installs again the system runtimes that apps the agent
// installed for a user lack (removed by hand or by "uninstall --unused"):
// without them the app does not start and still counts as installed.
// missing comes from the user's installation, which the user controls: it
// only says which apps to look at. The runtime installed as root is the
// one the system remote of the app's catalog source names
// (installRuntimeOf), never the name read as the user.
func (a *Agent) repairRuntimes(name string, missing map[string]string, sec api.UserCatalog) {
	a.evMu.Lock()
	own := slices.Clone(a.state.UserInstalled[name])
	a.evMu.Unlock()
	for id := range missing {
		if !slices.Contains(own, id) || !api.ValidFlatpakID(id) {
			continue
		}
		remote := ""
		for _, app := range sec.Apps {
			for _, src := range app.Sources {
				if src.Kind == "flatpak" && src.Flatpak == id {
					remote = src.RemoteOf()
				}
			}
		}
		if remote == "" { // no longer in the user's catalog: nothing to repair from
			continue
		}
		// a failed repair waits like a failed install (a.event drops the
		// same failure text for eventRepeat)
		key := "rt:" + id
		prev := a.store.job(key)
		if prev != nil && (prev.Err == "" || time.Since(prev.At) < retryAfter(prev.Err)) || !a.store.start(key, "install") {
			continue
		}
		err := a.installRuntimeOf(remote, id)
		a.store.finish(key, err)
		// the event formats of an install (api.EventFormats)
		if err != nil {
			a.event("installing %s failed: %v", "the runtime of "+id+" ("+name+")", err)
		} else {
			a.event("installed %s (Flatpak %s)", "the missing runtime of "+id+" ("+name+")", id)
		}
	}
}

func alreadyInstalled(err error) bool { return strings.Contains(err.Error(), "already installed") }

// ensureUserRemote adds a managed remote to a user's installation, with
// the same filter as the system one.
func (a *Agent) ensureUserRemote(acct *api.Account, name string) error {
	url, err := a.remoteURL(name)
	if err != nil {
		return err
	}
	out, _ := flatpakCmd(acct, flatpakRead, "remotes", "--show-disabled", "--columns=name,url,title,options")
	if err := applyRemote(acct, api.FlatpakRemote{Name: name, URL: url}, parseFlatpakRemotes(out, acct.Name)); err != nil {
		return fmt.Errorf("flatpak remote %s for %s: %w", name, acct.Name, err)
	}
	if c := a.state.Catalog; c != nil {
		setRemoteFilter(acct, c, name, a.managedRemotes(c)[name], a.declaredFlatpaks())
	}
	return nil
}

// removeUserApp uninstalls a per user app from the user's installation,
// as the user.
func (a *Agent) removeUserApp(acct *api.Account, app api.CatalogApp) error {
	fl, _, err := userFlatpaks(acct)
	if err != nil {
		return err
	}
	for _, src := range app.Sources {
		if src.Kind != "flatpak" || fl[src.Flatpak] != acct.Name {
			continue
		}
		if _, err := flatpakCmd(acct, 30*time.Minute, "uninstall", "-y", "--noninteractive", src.Flatpak); err != nil {
			return err
		}
		a.evMu.Lock()
		if ids := slices.DeleteFunc(a.state.UserInstalled[acct.Name], func(id string) bool { return id == src.Flatpak }); len(ids) > 0 {
			a.state.UserInstalled[acct.Name] = ids
		} else {
			delete(a.state.UserInstalled, acct.Name)
		}
		a.evMu.Unlock()
		a.noteUserFlatpak(acct.Name, src.Flatpak, false)
		a.event("removed %s (Flatpak %s)", app.Name+" ("+acct.Name+")", src.Flatpak)
		return nil
	}
	return errors.New("installed outside the catalog sources; ask IT to remove it")
}

// userCatalogStates are the install states of the per user apps. They run
// no flatpak as a user: a stopped flatpak or a hung NFS home would hold
// up every check in. The user installations come from what
// applyUserCatalog read last in the background (only for users with a
// session: a home that is not mounted lists nothing, and reading it would
// mount it), else from the inventory.
func (a *Agent) userCatalogStates(inv []api.FlatpakApp) []api.AppState {
	c := a.state.Catalog
	if c == nil {
		return nil
	}
	var out []api.AppState
	for _, sec := range c.Users {
		if !a.deviceUser(sec.Username) {
			continue
		}
		fl := a.userFlatpaksOf(sec.Username, inv)
		for _, app := range sec.Apps {
			st := a.appState(app, fl)
			st.User, st.Error = sec.Username, ""
			if j := a.store.job(userKey(app.ID, sec.Username)); !st.Installed && j != nil {
				st.Error = j.Err
			}
			out = append(out, st)
		}
	}
	return out
}

// desktopUserCatalogs are the catalogs of the device users as the desktop
// app shows them: the device's apps with the user's section laid over.
func (a *Agent) desktopUserCatalogs(device []DesktopApp, inv []api.FlatpakApp) map[string][]DesktopApp {
	c := a.state.Catalog
	if c == nil || len(c.Users) == 0 {
		return nil
	}
	m := map[string][]DesktopApp{}
	for _, sec := range c.Users {
		if !a.deviceUser(sec.Username) {
			continue
		}
		fl := a.userFlatpaksOf(sec.Username, inv)
		list := slices.Clone(device)
		for _, app := range sec.Apps {
			d := a.desktopApp(app, fl)
			d.Scope, d.Error = "user", ""
			if i := slices.IndexFunc(list, func(x DesktopApp) bool { return x.ID == app.ID }); i >= 0 {
				list[i] = d
			} else {
				list = append(list, d)
			}
		}
		m[sec.Username] = list
	}
	return m
}

// startUserApps starts the user catalogs of the users with a session: the
// fallback for sessions without the tray's session-start.
func (a *Agent) startUserApps(c *api.Catalog) {
	if len(c.Users) == 0 {
		return
	}
	active := sessionUsers()
	for _, sec := range c.Users {
		if active[sec.Username] {
			a.startUserCatalog(sec.Username)
		}
	}
}
