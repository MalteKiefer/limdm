package api

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Software catalog (self service). The console keeps a catalog of apps; the
// server sends each device the entries for its blueprints. Users install
// from the desktop app: it hands the agent an app ID, never a package name,
// and the agent installs only what the catalog allows. No user needs admin
// rights.

// App modes.
const (
	AppAvailable = "available" // users install and remove it themselves
	AppRequired  = "required"  // installed on every device that gets it
	AppOnRequest = "request"   // users ask, an admin approves in the console
)

// CatalogApp is one entry. Sources are tried in order; the first one usable
// on the device installs it. The app counts as installed when any source,
// or any name in Detect, is installed, whatever way it got there.
type CatalogApp struct {
	ID       string      `json:"id"` // slug, e.g. "firefox"
	Name     string      `json:"name"`
	Summary  string      `json:"summary,omitempty"`
	Category string      `json:"category,omitempty"`
	Mode     string      `json:"mode"`
	Sources  []AppSource `json:"sources"`
	Detect   []string    `json:"detect,omitempty"` // further package names that mean "installed" (firefox-esr, code)
	IconHash string      `json:"icon_hash,omitempty"`
	Request  string      `json:"request,omitempty"` // this device's request: pending | approved | denied
	// Install: IT approved the request and the agent installs the app at
	// once; without it the user may install it. Agents before 0.25 install
	// every approved "request" app.
	Install bool `json:"install,omitempty"`
	// Signature is the command key's signature over CatalogAppSigned.
	Signature string `json:"signature,omitempty"`
	// Seq grows with every signed change (SignedSeq).
	Seq int64 `json:"seq,omitempty"`
	// Catalog is the display name of the catalog whose entry won on this
	// device (Mode comes from it). Not signed, display only; older agents
	// ignore it.
	Catalog string `json:"catalog,omitempty"`
	// CatalogID is the ID of that catalog, server side only (never sent).
	CatalogID int64 `json:"-"`
}

// AppSource is a way to install an app. Every field after Repos came with
// 0.49 (software.go) and is left out when empty, so the signature message of
// an older source (CatalogAppSigned) stays byte identical.
type AppSource struct {
	Kind    string `json:"kind"`              // AppKindFlatpak | AppKindPackage | AppKindUpload | AppKindScript
	Flatpak string `json:"flatpak,omitempty"` // application ID
	Remote  string `json:"remote,omitempty"`  // Flatpak remote, flathub when empty
	Debian  string `json:"debian,omitempty"`  // package name(s), space separated
	Fedora  string `json:"fedora,omitempty"`
	// Repos are vendor package repositories the packages come from, at
	// most one per family; the agent adds it before installing.
	Repos []Repository `json:"repos,omitempty"`
	// Packages are the package names per family (Families), space
	// separated. When set, a family without a name is not offered; when
	// unset, Debian and Fedora apply with the legacy fallback (C6).
	Packages map[string]string `json:"packages,omitempty"`
	// Uploads are the package files of kind upload, at most MaxAppUploads.
	Uploads []ArtifactRef `json:"uploads,omitempty"`
	// Install is the install script of kind script; Check, Pre, Post and
	// Uninstall are optional hooks of every kind (HookPhases). Any hook
	// makes the app a root risk app (RootRisk).
	Install   *Hook `json:"install,omitempty"`
	Check     *Hook `json:"check,omitempty"`
	Pre       *Hook `json:"pre,omitempty"`
	Post      *Hook `json:"post,omitempty"`
	Uninstall *Hook `json:"uninstall,omitempty"`
	// Params reach the hooks as PARAM_<NAME> environment variables; the
	// values are visible to admins and approvers, not confidential.
	Params map[string]string `json:"params,omitempty"`
	// Secrets name the secret params of the app; the agent fetches their
	// values at run time (SecretFetchRequest) and exports them as
	// PARAM_<NAME> too. Names are unique across Params and Secrets.
	Secrets []SecretRef `json:"secrets,omitempty"`
	// AllowReboot lets the hooks of this source ask for a reboot by
	// writing EnvRebootFile; without it the agent ignores the file.
	AllowReboot bool `json:"allow_reboot,omitempty"`
}

// Catalog is what a device receives in the check in.
type Catalog struct {
	Apps []CatalogApp `json:"apps"` // device level, installed system wide
	// Users are per local account additions, keyed by username. The server
	// sends them only to agents that handle them (0.46 and newer) and hashes
	// what it sent, so older agents never see the field.
	Users []UserCatalog `json:"users,omitempty"`
	// RestrictFlathub limits every remote marked CatalogOnly (Flathub by
	// default) to the catalog's apps with a remote filter.
	RestrictFlathub    bool            `json:"restrict_flathub"`
	StoresReadOnly     bool            `json:"stores_read_only"` // GNOME Software and KDE Discover cannot install
	Remotes            []CatalogRemote `json:"remotes,omitempty"`
	OnlyManagedRemotes bool            `json:"only_managed_remotes,omitempty"` // other remotes are disabled, also users'
	Requests           []RequestState  `json:"requests,omitempty"`             // this device's requests for apps outside the catalog
	Hash               string          `json:"hash"`
}

// UserCatalog is what one local account gets on top of the device's apps:
// only apps it gets in a stronger mode than the device, or not at all at
// device level. Installed with flatpak --user, Flatpak sources only. The
// agent accepts a section only for a username in the device's signed user
// list; Apps carry the same signatures as device level apps.
type UserCatalog struct {
	Username string         `json:"username"`
	Apps     []CatalogApp   `json:"apps"`               // Request and Install are this user's request state
	Requests []RequestState `json:"requests,omitempty"` // this user's requests for apps outside the catalog
}

// CatalogRemote is a Flatpak remote IT manages for all devices.
type CatalogRemote struct {
	Name        string `json:"name"`
	URL         string `json:"url"` // .flatpakrepo file, repository or oci+https URL
	Title       string `json:"title,omitempty"`
	State       string `json:"state"`               // allowed | blocked
	CatalogOnly bool   `json:"catalog_only"`        // with RestrictFlathub only catalog apps
	Signature   string `json:"signature,omitempty"` // command key signature over CatalogRemoteSigned
	Seq         int64  `json:"seq,omitempty"`       // grows with every signed change (SignedSeq)
}

var remoteNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Validate checks a remote before it is stored.
func (r CatalogRemote) Validate() error {
	switch {
	case !remoteNameRe.MatchString(r.Name):
		return fmt.Errorf("remote name %q: letters, digits, dots, dashes", r.Name)
	// a blocked remote is matched by name and never used: an insecure one
	// (http, file) must be blockable
	case r.State != "blocked" && !strings.HasPrefix(r.URL, "https://") && !strings.HasPrefix(r.URL, "oci+https://"):
		return fmt.Errorf("remote %s: URL must start with https:// or oci+https://", r.Name)
	case len(r.URL) > 512 || strings.ContainsAny(r.URL, " \n\x00") || len(r.Title) > 80:
		return fmt.Errorf("remote %s: URL up to 512 characters without spaces, title up to 80", r.Name)
	case r.State != "allowed" && r.State != "blocked":
		return fmt.Errorf("remote %s: state is allowed or blocked", r.Name)
	}
	return nil
}

// RemoteOf is the remote a Flatpak source installs from.
func (s AppSource) RemoteOf() string {
	if s.Remote == "" {
		return "flathub"
	}
	return s.Remote
}

// AppRequest is a user's request, sent with the check in: for a catalog app
// in "request" mode (App), or for a Flatpak that is not in the catalog yet
// (Flatpak, Remote, Name).
type AppRequest struct {
	App     string `json:"app,omitempty"`
	Flatpak string `json:"flatpak,omitempty"`
	Remote  string `json:"remote,omitempty"`
	Name    string `json:"name,omitempty"`
	User    string `json:"user"`
	Note    string `json:"note,omitempty"`
}

// RequestState is a device's request for an app outside the catalog.
type RequestState struct {
	Flatpak string `json:"flatpak"`
	Name    string `json:"name"`
	Status  string `json:"status"`            // pending | approved | denied
	App     string `json:"app,omitempty"`     // catalog app created on approval
	Install bool   `json:"install,omitempty"` // approved with install by the agent
	User    string `json:"user,omitempty"`    // requesting local user
}

// FlatpakHit is a search result for apps outside the catalog.
type FlatpakHit struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Summary   string `json:"summary,omitempty"`
	Remote    string `json:"remote"`
	Icon      string `json:"icon,omitempty"` // https URL on dl.flathub.org
	Category  string `json:"category,omitempty"`
	Developer string `json:"developer,omitempty"`
	// InCatalog: the caller's library has this Flatpak already, as App
	// (console search only; such hits come first).
	InCatalog bool   `json:"in_catalog,omitempty"`
	App       string `json:"app,omitempty"`
}

// ValidFlatpakID reports whether id is a Flatpak application ID.
func ValidFlatpakID(id string) bool { return flatpakIDRe.MatchString(id) }

// ValidRemoteName reports whether name is a Flatpak remote name.
func ValidRemoteName(name string) bool { return remoteNameRe.MatchString(name) }

// AppState is the catalog state of one app on a device (inventory).
type AppState struct {
	ID        string `json:"id"`
	Installed bool   `json:"installed"`
	Via       string `json:"via,omitempty"` // flatpak | package
	Error     string `json:"error,omitempty"`
	User      string `json:"user,omitempty"` // set for a per user install (flatpak --user)
	// Phase is the hook phase that failed (HookPhases) and Failures the
	// tries of that phase so far (MaxHookTries); 0.49 agents and later.
	Phase    string `json:"phase,omitempty"`
	Failures int    `json:"failures,omitempty"`
	// Reboot is RebootScheduled when a hook asked for a reboot and the
	// agent planned it, RebootLimited when the rate limit refused it.
	Reboot string `json:"reboot,omitempty"`
}

var (
	appIDRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	flatpakIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,}$`)
	pkgListRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]*( [a-z0-9][a-z0-9+._-]*)*$`)
	// rpm names may have capitals (NetworkManager-openconnect, perl-DBI)
	rpmListRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*( [A-Za-z0-9][A-Za-z0-9+._-]*)*$`)
)

// Validate checks an app before it is stored or installed.
func (a CatalogApp) Validate() error {
	switch {
	case !appIDRe.MatchString(a.ID):
		return fmt.Errorf("app id %q: lower case letters, digits and dashes", a.ID)
	case a.Name == "" || len(a.Name) > 80 || len(a.Summary) > 300 || len(a.Category) > 40:
		return fmt.Errorf("app %s: name up to 80, summary up to 300, category up to 40 characters", a.ID)
	case a.Mode != AppAvailable && a.Mode != AppRequired && a.Mode != AppOnRequest:
		return fmt.Errorf("app %s: mode is available, required or request", a.ID)
	case len(a.Sources) == 0:
		return fmt.Errorf("app %s: at least one source", a.ID)
	}
	for _, s := range a.Sources {
		switch s.Kind {
		case "flatpak":
			if !flatpakIDRe.MatchString(s.Flatpak) {
				return fmt.Errorf("app %s: invalid Flatpak ID %q", a.ID, s.Flatpak)
			}
			if s.Remote != "" && !remoteNameRe.MatchString(s.Remote) {
				return fmt.Errorf("app %s: invalid remote %q", a.ID, s.Remote)
			}
		case "package":
			if s.Debian == "" && s.Fedora == "" && !slices.ContainsFunc(slices.Collect(maps.Values(s.Packages)), func(v string) bool { return v != "" }) {
				return fmt.Errorf("app %s: a package source needs a package name", a.ID)
			}
			if s.Debian != "" && !pkgListRe.MatchString(s.Debian) || s.Fedora != "" && !rpmListRe.MatchString(s.Fedora) {
				return fmt.Errorf("app %s: invalid package list %q %q", a.ID, s.Debian, s.Fedora)
			}
			fams := map[string]bool{}
			for _, r := range s.Repos {
				if err := r.Validate(); err != nil {
					return fmt.Errorf("app %s: %w", a.ID, err)
				}
				if fams[r.Family] {
					return fmt.Errorf("app %s: one repository per family", a.ID)
				}
				fams[r.Family] = true
			}
		case AppKindUpload, AppKindScript:
		default:
			return fmt.Errorf("app %s: source kind is flatpak, package, upload or script", a.ID)
		}
		if err := validateSource049(a.ID, s); err != nil {
			return err
		}
	}
	for _, d := range a.Detect {
		if !rpmListRe.MatchString(d) || len(d) > 64 {
			return fmt.Errorf("app %s: invalid detect name %q", a.ID, d)
		}
	}
	return nil
}

// Flatpaks returns the Flatpak IDs the catalog installs system wide from a
// remote (device level apps only).
func (c Catalog) Flatpaks(remote string) []string { return flatpaksOf(c.Apps, remote) }

// Flatpaks returns the Flatpak IDs the user's section installs from a remote.
func (u UserCatalog) Flatpaks(remote string) []string { return flatpaksOf(u.Apps, remote) }

// AllFlatpaks returns the Flatpak IDs of the device level apps and of every
// user section from a remote: what the device's remote filter allows.
func (c Catalog) AllFlatpaks(remote string) []string {
	ids := c.Flatpaks(remote)
	for _, u := range c.Users {
		ids = append(ids, u.Flatpaks(remote)...)
	}
	return ids
}

func flatpaksOf(apps []CatalogApp, remote string) []string {
	var ids []string
	for _, a := range apps {
		for _, s := range a.Sources {
			if s.Kind == "flatpak" && s.RemoteOf() == remote {
				ids = append(ids, s.Flatpak)
			}
		}
	}
	return ids
}

// SoftwareStore is the store policy of a device (com.limdm.softwarestore).
type SoftwareStore struct {
	RestrictFlathub    bool `json:"restrict_flathub"`               // remotes marked catalog only offer only catalog apps
	StoresReadOnly     bool `json:"stores_read_only"`               // GNOME Software and KDE Discover cannot install
	OnlyManagedRemotes bool `json:"only_managed_remotes,omitempty"` // every other Flatpak remote is disabled
}
