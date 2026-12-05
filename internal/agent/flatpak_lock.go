package agent

import (
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// ostreeKeyrings are the global keyrings OSTree checks besides a remote's
// own <name>.trustedkeys.gpg.
var ostreeKeyrings = []string{"/usr/share/ostree/trusted.gpg.d", "/etc/ostree/trusted.gpg.d"}

// remoteKeyless reports whether a remote verifies signatures without any
// key to verify them with: added from a plain repository URL, it can never
// load its summary and breaks remote-ls and update checks for every remote.
func remoteKeyless(inst *api.Account, name string) bool {
	if !remoteVerifies(flatpakRepoConfig(inst), name) {
		return false
	}
	for _, d := range ostreeKeyrings {
		if g, _ := filepath.Glob(filepath.Join(d, "*.gpg")); len(g) > 0 {
			return false // a global key may cover it
		}
	}
	key := name + ".trustedkeys.gpg"
	if inst == nil {
		return !exists(filepath.Join("/var/lib/flatpak/repo", key))
	}
	f, _, err := openUserFile(inst.Home, ".local/share/flatpak/repo/"+key) // the user owns the path: no links out, no FIFO
	if err != nil {
		return true
	}
	_ = f.Close()
	return false
}

// remoteVerifies: the remote's section in an OSTree repository config sets
// gpg-verify or gpg-verify-summary.
func remoteVerifies(config, name string) bool {
	in := false
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in = line == `[remote "`+name+`"]`
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if k = strings.TrimSpace(k); in && ok && (k == "gpg-verify" || k == "gpg-verify-summary") && strings.TrimSpace(v) == "true" {
			return true
		}
	}
	return false
}

// keylessHint explains a failed remote-add from a plain repository URL.
func keylessHint(url string) string {
	if strings.HasPrefix(url, "https://") && !strings.HasSuffix(url, ".flatpakrepo") {
		return " (a repository URL carries no signing key: use the remote's .flatpakrepo file)"
	}
	return ""
}

// enforceUserApps removes apps from a user's own Flatpak installation that
// the catalog does not allow while the stores are read only or only
// managed remotes count: polkit never asks for flatpak --user, so a user
// can add any remote, a .flatpakref or a bundle and install from it.
func (a *Agent) enforceUserApps(inst *api.Account, c *api.Catalog, managed map[string]api.CatalogRemote, declared map[string]bool) {
	if inst == nil || !c.StoresReadOnly && !c.OnlyManagedRemotes {
		return
	}
	out, err := flatpakCmd(inst, time.Minute, "list", "--app", "--columns=application,name,version,branch,origin")
	if err != nil {
		return
	}
	// besides the device's apps: the user's own section and what the
	// agent installed for the user, which stays when the section goes
	a.evMu.Lock()
	own := slices.Concat(a.declaredFlatpaks(), a.state.UserInstalled[inst.Name])
	a.evMu.Unlock()
	sec := a.userSection(inst.Name)
	for _, app := range parseFlatpakApps(out, inst.Name) {
		allowedIDs := own
		if sec != nil {
			allowedIDs = slices.Concat(own, sec.Flatpaks(app.Origin))
		}
		if userAppAllowed(app, c, managed, declared, allowedIDs) {
			continue
		}
		if _, err := flatpakCmd(inst, 30*time.Minute, "uninstall", "-y", "--noninteractive", app.ID); err != nil {
			a.problem(api.TypePackages, "removing Flatpak %s of %s (remote %s, not allowed by the catalog) failed: %v", app.ID, inst.Name, app.Origin, err)
			continue
		}
		a.event("removed Flatpak %s of %s: remote %s is not allowed by the catalog", app.ID, inst.Name, app.Origin)
	}
}

// userAppAllowed: a user's app comes from an allowed managed remote (and is
// a catalog app there while RestrictFlathub limits it), or from a remote a
// com.limdm.flatpak declaration sets up for users.
func userAppAllowed(app api.FlatpakApp, c *api.Catalog, managed map[string]api.CatalogRemote, declared map[string]bool, declaredApps []string) bool {
	if declared["user/"+app.Origin] {
		return true
	}
	m, ok := managed[app.Origin]
	if !ok || m.State != "allowed" {
		return false
	}
	if c.RestrictFlathub && m.CatalogOnly {
		return slices.Contains(c.Flatpaks(app.Origin), app.ID) || slices.Contains(declaredApps, app.ID)
	}
	return true
}

// flatpakUpdatesManaged: an update rule installs Flatpak updates, so users
// must not update system Flatpaks outside its window and ring.
func (a *Agent) flatpakUpdatesManaged() bool {
	for _, r := range a.pol.Updates.EffectiveRules() {
		if r.Source == api.SourceFlatpak && r.Mode == "install" {
			return true
		}
	}
	return false
}
