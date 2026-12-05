package agent

import (
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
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

// lookupUser resolves a section user without touching the home: root may
// not read an NFS home (root_squash). Tests replace it.
var lookupUser = func(name string) (api.Account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return api.Account{}, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if uid < 1000 || !filepath.IsAbs(u.HomeDir) {
		return api.Account{}, fmt.Errorf("%s is not a regular account", name)
	}
	return api.Account{Name: u.Username, UID: uid, GID: gid, Home: u.HomeDir}, nil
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
// the user, and the system one.
func userFlatpaks(acct *api.Account) (map[string]string, error) {
	out, err := flatpakCmd(acct, time.Minute, "list", "--app", "--columns=application")
	if err != nil {
		return nil, err
	}
	fl := map[string]string{}
	for _, f := range parseFlatpakApps(out, acct.Name) {
		fl[f.ID] = acct.Name
	}
	sys, _ := flatpakCmd(nil, time.Minute, "list", "--app", "--columns=application")
	for _, f := range parseFlatpakApps(sys, "system") {
		fl[f.ID] = "system"
	}
	return fl, nil
}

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
		return
	}
	fl, err := userFlatpaks(&acct)
	if err != nil {
		a.log.Warn("user catalog: reading the Flatpaks failed", "user", acct.Name, "err", err)
		return
	}
	done := false
	for _, app := range sec.Apps {
		key := userKey(app.ID, acct.Name)
		installed := a.appState(app, fl).Installed
		if !a.autoInstallKey(app, key, installed) || installed {
			continue
		}
		prev := a.store.job(key)
		if prev != nil && (prev.Err == "" || time.Since(prev.At) < appRetry) {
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
		// the user learns the result once, not at every retry
		if app.Mode == api.AppRequired || err != nil && prev != nil && prev.Err == err.Error() {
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

// installUserApp installs an app into a user's installation from its first
// Flatpak source: the runtime system wide, then the app as the user.
func (a *Agent) installUserApp(acct *api.Account, app api.CatalogApp) error {
	i := slices.IndexFunc(app.Sources, func(s api.AppSource) bool { return s.Kind == "flatpak" && s.Flatpak != "" })
	if i < 0 {
		return errors.New("no Flatpak source for a per user install")
	}
	src := app.Sources[i]
	remote := src.RemoteOf()
	if err := a.ensureRemote(remote); err != nil { // the runtime comes from the system remote
		return err
	}
	out, err := flatpakCmd(nil, time.Minute, "remote-info", "--show-runtime", remote, src.Flatpak)
	if err != nil {
		return fmt.Errorf("flatpak: %w", err)
	}
	if rt := strings.TrimSpace(out); rt != "" {
		if _, err := flatpakCmd(nil, time.Hour, "install", "-y", "--noninteractive", "--or-update", remote, rt); err != nil && !alreadyInstalled(err) {
			// a vendor remote may ship the app without its runtime: flatpak
			// then takes it from any system remote that has it, as a device
			// install does
			if _, err2 := flatpakCmd(nil, time.Hour, "install", "-y", "--noninteractive", "--or-update", rt); err2 != nil && !alreadyInstalled(err2) {
				return fmt.Errorf("flatpak runtime: %w", err2)
			}
		}
	}
	if err := a.ensureUserRemote(acct, remote); err != nil {
		return err
	}
	if _, err := flatpakCmd(acct, time.Hour, "install", "-y", "--noninteractive", "--or-update", remote, src.Flatpak); err != nil && !alreadyInstalled(err) {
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
	return nil
}

func alreadyInstalled(err error) bool { return strings.Contains(err.Error(), "already installed") }

// ensureUserRemote adds a managed remote to a user's installation, with
// the same filter as the system one.
func (a *Agent) ensureUserRemote(acct *api.Account, name string) error {
	url, err := a.remoteURL(name)
	if err != nil {
		return err
	}
	out, _ := flatpakCmd(acct, time.Minute, "remotes", "--show-disabled", "--columns=name,url,title,options")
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
	fl, err := userFlatpaks(acct)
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
		a.event("removed %s (Flatpak %s)", app.Name+" ("+acct.Name+")", src.Flatpak)
		return nil
	}
	return errors.New("installed outside the catalog sources; ask IT to remove it")
}

// userCatalogStates are the install states of the per user apps; the
// user installations are read as the users and kept for the desktop. Only
// users with a session are read: a home that is not mounted (locked,
// pam_mount, autofs, server down) lists nothing, and reading it would
// mount it. The others keep what was read last, else the inventory's.
func (a *Agent) userCatalogStates(inv []api.FlatpakApp) []api.AppState {
	c := a.state.Catalog
	if c == nil {
		return nil
	}
	seen := map[string]map[string]string{}
	var out []api.AppState
	var active map[string]bool
	for _, sec := range c.Users {
		if !a.deviceUser(sec.Username) {
			continue
		}
		if active == nil {
			active = sessionUsers()
		}
		fl := inventoryFor(sec.Username, inv)
		for id, where := range a.lastUserFlatpaks[sec.Username] {
			if where == sec.Username {
				fl[id] = where
			}
		}
		if acct, err := lookupUser(sec.Username); err == nil && active[sec.Username] {
			if m, err := userFlatpaks(&acct); err == nil {
				fl = m
			}
		}
		seen[sec.Username] = fl
		for _, app := range sec.Apps {
			st := a.appState(app, fl)
			st.User, st.Error = sec.Username, ""
			if j := a.store.job(userKey(app.ID, sec.Username)); !st.Installed && j != nil {
				st.Error = j.Err
			}
			out = append(out, st)
		}
	}
	a.lastUserFlatpaks = seen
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
		fl, ok := a.lastUserFlatpaks[sec.Username]
		if !ok {
			fl = inventoryFor(sec.Username, inv)
		}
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
