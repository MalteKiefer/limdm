package api

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Custom installs, install hooks, params, secret params and hook reboots
// (0.49). The design is .claude/software/design.md; this file is the
// contract the server, the agent and the console build against.

// Source kinds (AppSource.Kind).
const (
	AppKindFlatpak = "flatpak"
	AppKindPackage = "package"
	AppKindUpload  = "upload" // package files from the server's package store
	AppKindScript  = "script" // custom install by AppSource.Install
)

// Families are the package families, one canonical list (AppSource.Packages,
// ArtifactRef.Families, InstallerPreview.Families).
var Families = []string{"debian", "fedora", "suse", "arch", "alpine", "void"}

// Hook phases, in run order: check (exit 0 means installed, the rest is
// skipped), pre, install (kind script), post; uninstall on removal.
const (
	HookCheck     = "check"
	HookPre       = "pre"
	HookInstall   = "install"
	HookPost      = "post"
	HookUninstall = "uninstall"
)

// HookPhases lists the phases in run order, uninstall last.
var HookPhases = []string{HookCheck, HookPre, HookInstall, HookPost, HookUninstall}

// Limits of hooks, uploads and retries (C1, C11, C12).
const (
	MaxHookBody           = 32 << 10 // bytes of one hook body, shebang included
	DefaultHookTimeout    = 10       // minutes, pre, post and uninstall
	DefaultInstallTimeout = 30       // minutes, the install script
	MaxHookTimeout        = 60       // minutes, every hook but check
	MaxPkgManagerTimeout  = 15       // minutes, a hook with PkgManager
	MaxCheckSeconds       = 60       // the check hook
	MaxAppHookMinutes     = 60       // all hooks of one app together
	MaxAppUploads         = 20       // ArtifactRefs per app
	MaxHookTries          = 3        // per (app, phase), for every kind
	MaxOpenUploads        = 3        // open upload sessions per tenant
	UploadChunk           = 16 << 20 // bytes per chunk of a chunked upload
)

// Hook is one script of an app. The body starts with its shebang
// (#!/bin/sh prefilled by the console) and is signed with the app.
type Hook struct {
	Body           string `json:"body"`
	TimeoutMinutes int    `json:"timeout_minutes,omitempty"` // 0: the phase default
	// PkgManager runs the hook under the agent's package lock with a per
	// run token, capped at MaxPkgManagerTimeout. Off by default.
	PkgManager bool `json:"pkg_manager,omitempty"`
}

// ArtifactRef is an uploaded package file of a source of kind upload. The
// agent installs it only where Families, Arch and its own preflight fit.
type ArtifactRef struct {
	SHA256   string   `json:"sha256"`
	Kind     string   `json:"kind"` // ArtifactKinds except flatpak, script and file
	Arch     string   `json:"arch"` // uname machine (x86_64, aarch64), <machine>-musl for musl builds, "any" for noarch
	Size     int64    `json:"size"`
	Families []string `json:"families"`          // required for rpm (fedora, suse) and zstd kinds (arch, void)
	PkgName  string   `json:"pkgname,omitempty"` // from the package metadata: removal and detection use it
	Version  string   `json:"version,omitempty"`
}

// SecretRef names a secret param. Version grows with every new value, so a
// changed value changes the signed app and needs approval again; the agent
// accepts a fetched value only with the signed version.
type SecretRef struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
}

// ParamPrefix is put before every param and secret name in the hook's
// environment (C2). Names starting with LIMDM_ or PARAM_ are refused.
const ParamPrefix = "PARAM_"

// Built in variables of every hook run (section 6 of the design).
const (
	EnvPhase          = "LIMDM_PHASE"
	EnvApp            = "LIMDM_APP"
	EnvFamily         = "LIMDM_FAMILY"
	EnvDistro         = "LIMDM_DISTRO"
	EnvDistroVersion  = "LIMDM_DISTRO_VERSION"
	EnvArch           = "LIMDM_ARCH"
	EnvInit           = "LIMDM_INIT"
	EnvHostname       = "LIMDM_HOSTNAME" // device controlled, quote it
	EnvDeviceID       = "LIMDM_DEVICE_ID"
	EnvTenant         = "LIMDM_TENANT"
	EnvArtifact       = "LIMDM_ARTIFACT"    // path of the downloaded upload, install phase of kind upload
	EnvRebootFile     = "LIMDM_REBOOT_FILE" // writing this file asks for a reboot (AllowReboot)
	EnvRebootRequired = "required"          // optional content; any existing file counts
)

// Init systems (Inventory.Init, LIMDM_INIT).
const (
	InitSystemd = "systemd"
	InitOpenRC  = "openrc"
	InitRunit   = "runit"
)

// Hook reboots (section 15 of the design): at most one per device in
// HookRebootInterval; notice and deferral come from the device's updates
// declaration (RebootDefer), HookRebootDefer fills what it leaves unset.
const HookRebootInterval = 24 * time.Hour

var HookRebootDefer = RebootDefer{NoticeMinutes: 15, MaxDefers: 3, DeferMinutes: 60}

// AppState.Reboot values.
const (
	RebootScheduled = "scheduled"
	RebootLimited   = "rate_limited"
)

// CatalogV2Since is the first agent version that gets the 0.49 source
// fields. Older agents get root risk apps and apps whose sources need
// Packages filtered out; reports show them as "not applied".
const CatalogV2Since = "0.49.0"

// RootRisk reports an app that runs code as root beyond the distribution's
// and Flathub's packages: kind upload or script, or any hook. It always
// needs four eyes (C7, S2) and allow_scripts on the device (S5).
func RootRisk(a CatalogApp) bool {
	for _, s := range a.Sources {
		if s.Kind == AppKindUpload || s.Kind == AppKindScript ||
			s.Install != nil || s.Check != nil || s.Pre != nil || s.Post != nil || s.Uninstall != nil {
			return true
		}
	}
	return false
}

// ---- console API shapes ----

// InstallerDraft is the body of POST /api/v1/software/installers, PUT
// /api/v1/software/installers/{id} and POST /api/v1/software/installers/preview.
type InstallerDraft struct {
	App     InstallerApp     `json:"app"`
	Shared  bool             `json:"shared,omitempty"` // as App.Shared
	Entries []InstallerEntry `json:"entries"`          // empty: nobody gets it yet
	// SecretValues sets secret params by name: a value replaces the
	// stored one (new SecretRef.Version), a name missing here keeps it, a
	// secret missing from App.Sources is deleted. Write only, never returned.
	SecretValues map[string]string `json:"secret_values,omitempty"`
	// ConfirmSecretNames: the admin confirmed params with secret looking
	// names (C9); without it the server refuses such names.
	ConfirmSecretNames bool   `json:"confirm_secret_names,omitempty"`
	Reason             string `json:"reason,omitempty"` // note for the approver
}

// InstallerApp is the app of a draft as the console form edits it (the
// openapi CatalogAppInput): mode and scope live in catalog entries.
type InstallerApp struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Summary    string      `json:"summary,omitempty"`
	Category   string      `json:"category,omitempty"`
	Sources    []AppSource `json:"sources"`
	Detect     []string    `json:"detect,omitempty"`
	Enabled    *bool       `json:"enabled,omitempty"`   // new apps, default true; a change keeps the stored state
	Tenant     int64       `json:"tenant_id,omitempty"` // new apps of global accounts; a tenant account's own only
	Shared     bool        `json:"shared,omitempty"`    // tenant 1 apps, global accounts
	Icon       []byte      `json:"icon,omitempty"`      // PNG, base64
	RemoveIcon bool        `json:"remove_icon,omitempty"`
}

// InstallerEntry puts the app into a catalog with a mode.
type InstallerEntry struct {
	CatalogID int64  `json:"catalog_id"`
	Mode      string `json:"mode"` // AppAvailable | AppRequired; AppOnRequest is refused for root risk apps
}

// Stepper steps (InstallerPreview.FirstInvalidStep, the console's ?step=).
const (
	StepWhat    = "what"
	StepSource  = "source"
	StepName    = "name"
	StepTargets = "targets"
	StepHooks   = "hooks"
	StepReview  = "review"
)

// InstallerPreview is the answer of the preview: a dry run of the save.
// Counts are scoped to the caller's tenant.
type InstallerPreview struct {
	Errors           map[string]string `json:"errors,omitempty"` // field path (app.sources.0.pre.body) to message
	FirstInvalidStep string            `json:"first_invalid_step,omitempty"`
	RootRisk         bool              `json:"root_risk"`
	NeedsApproval    bool              `json:"needs_approval"`
	// SingleAdminRisk: the tenant accepted the single admin risk and the
	// caller's change applies without a second admin (section 13).
	SingleAdminRisk bool        `json:"single_admin_risk,omitempty"`
	Families        []FamilyFit `json:"families"`
	// Targets: reached devices that get the app (family offered, agent new
	// enough, arch fits, scripts allowed for a root risk app).
	Targets int `json:"targets"`
	// TargetsWithoutScripts: reached devices without allow_scripts (root
	// risk apps), whether or not they get the app otherwise.
	TargetsWithoutScripts int `json:"targets_without_scripts"`
	// AgentTooOld: reached devices with an agent before CatalogV2Since.
	AgentTooOld int            `json:"agent_too_old"`
	Warnings    []LintWarning  `json:"warnings,omitempty"`
	Secrets     []SecretStatus `json:"secrets,omitempty"`
}

// FamilyFit is one row of the family matrix.
type FamilyFit struct {
	Family  string `json:"family"`
	Devices int    `json:"devices"` // devices of this family in the app's fleet, reached or not
	Offered bool   `json:"offered"`
	Reason  string `json:"reason,omitempty"` // FitNoName, ...; empty when offered
}

// FamilyFit.Reason values.
const (
	FitNoName     = "no_name"       // no package name for the family
	FitNoUpload   = "no_upload"     // no upload fits the family
	FitArch       = "arch_mismatch" // uploads exist, none for the devices' arch or libc
	FitImageBased = "image_based"   // ostree or transactional root: Flatpak only
	FitAgentOld   = "agent_too_old" // the devices' agents are before CatalogV2Since
)

// LintWarning is a hint on a hook body; it never blocks a save.
type LintWarning struct {
	Field string `json:"field"` // as in InstallerPreview.Errors
	Line  int    `json:"line,omitempty"`
	Code  string `json:"code"` // LintSystemctl, ...
}

// LintWarning.Code values.
const (
	LintSystemctl   = "systemctl_non_systemd" // systemctl with alpine or void targets
	LintInterpreter = "interpreter_missing"   // bash or python shebang with alpine or void targets
	LintEval        = "eval"                  // eval or sh -c "$VAR"
	LintRemove      = "uninstall_removes"     // remove, purge, -R or del in an uninstall hook
	LintSecretName  = "secret_name"           // a plain param with a secret looking name (C9)
	LintUnquotedVar = "unquoted_var"          // $PARAM_ or $LIMDM_ outside double quotes
)

// SecretStatus is what the console sees of a secret param: never the value.
type SecretStatus struct {
	Name      string     `json:"name"`
	Version   int64      `json:"version"`
	Set       bool       `json:"set"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// InstallerSaved answers a save: the app as stored, or the approval that
// holds it. Applied is false while an approval is pending.
type InstallerSaved struct {
	ID         string `json:"id"`
	Applied    bool   `json:"applied"`
	ApprovalID int64  `json:"approval_id,omitempty"`
	// SingleAdminRisk: applied without a second admin under the tenant's
	// accepted risk; the audit log records it.
	SingleAdminRisk bool `json:"single_admin_risk,omitempty"`
}

// UploadOpen opens a chunked upload: POST /api/v1/packages/uploads.
type UploadOpen struct {
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	Reason   string `json:"reason,omitempty"`
	// Shared lets other tenants' apps name the upload: global sessions,
	// tenant 1, never kind file.
	Shared bool `json:"shared,omitempty"`
}

// UploadSession answers UploadOpen and a refused chunk (409 with Received
// to resume from).
type UploadSession struct {
	ID       string `json:"id"`
	Chunk    int64  `json:"chunk"` // UploadChunk
	Received int64  `json:"received"`
	Size     int64  `json:"size"`
}

// UploadResult answers POST /api/v1/packages/uploads/{id}/complete: what
// the server found. Families and Arch are suggestions the admin confirms
// in the ArtifactRef; MetaChecked is false where only the device can
// check the metadata (C4), the console then says so.
type UploadResult struct {
	ID          int64    `json:"id"` // artifacts.id
	SHA256      string   `json:"sha256"`
	Kind        string   `json:"kind"`
	Size        int64    `json:"size"`
	Families    []string `json:"families"`
	Arch        string   `json:"arch"`
	PkgName     string   `json:"pkgname,omitempty"`
	Version     string   `json:"version,omitempty"`
	MetaChecked bool     `json:"meta_checked"`
	Status      string   `json:"status"` // ok | pending (waits for approval)
}

// SingleAdminRisk is a tenant's opt out of the second admin for root risk
// apps (section 13): off by default, set only by a global admin, audited.
// GET and PUT /api/v1/tenants/{id}/single-admin-risk.
type SingleAdminRisk struct {
	Accepted bool       `json:"accepted"`
	Reason   string     `json:"reason,omitempty"` // required when switching on
	By       string     `json:"by,omitempty"`     // response only
	At       *time.Time `json:"at,omitempty"`     // response only
}

// ---- agent API shapes ----

// SecretFetchRequest is the body of the agent's POST /api/v1/catalog/secrets
// (mTLS): the values of one app's secret params for one hook run.
type SecretFetchRequest struct {
	App   string `json:"app"`
	Phase string `json:"phase"`
}

// SecretFetchResponse holds the values; the agent compares each Version
// with the signed SecretRef and refuses the run on any difference. Values
// live only in the hook's environment, never on disk or in events.
type SecretFetchResponse struct {
	Secrets []SecretValue `json:"secrets"`
}

type SecretValue struct {
	Name    string `json:"name"`
	Version int64  `json:"version"`
	Value   string `json:"value"`
}

// ---- roles ----

// Console and API token roles. RoleSoftware is the software manager
// (section 14): catalogs, apps, uploads, hooks, params and secret params
// of its tenant; never device commands, scripts, users or settings, and
// never the approval of its own change.
const (
	RoleAdmin    = "admin"
	RoleHelpdesk = "helpdesk"
	RoleAuditor  = "auditor"
	RoleSoftware = "software"
	RoleMetrics  = "metrics" // API tokens only
)

// ConsoleRoles are the roles of console accounts.
var ConsoleRoles = []string{RoleAdmin, RoleHelpdesk, RoleAuditor, RoleSoftware}

// ---- validation of the 0.49 source fields (CatalogApp.Validate) ----

var (
	archRe      = regexp.MustCompile(`^(any|[a-z0-9_]{1,20}(-musl)?)$`) // musl builds: <arch>-musl
	uploadPkgRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._@-]{0,127}$`)
	pkgVerRe    = regexp.MustCompile(`^[A-Za-z0-9._+:~-]{1,64}$`)
)

// kindFamilies are the families an upload kind installs on.
var kindFamilies = map[string][]string{
	"deb": {"debian"}, "rpm": {"fedora", "suse"}, "apk": {"alpine"}, "pacman": {"arch"}, "xbps": {"void"},
}

// UploadKindFamilies are the families an upload of kind may name; nil for
// kinds a source of kind upload cannot hold (flatpak, script, file).
func UploadKindFamilies(kind string) []string { return kindFamilies[kind] }

// HookOf returns the hook of a source for a phase, or nil.
func (s AppSource) HookOf(phase string) *Hook {
	switch phase {
	case HookCheck:
		return s.Check
	case HookPre:
		return s.Pre
	case HookInstall:
		return s.Install
	case HookPost:
		return s.Post
	case HookUninstall:
		return s.Uninstall
	}
	return nil
}

// HookTimeout is the effective timeout of a hook of phase in minutes
// (check: MaxCheckSeconds rounded up to one minute).
func HookTimeout(phase string, h *Hook) int {
	switch {
	case phase == HookCheck:
		return 1
	case h.TimeoutMinutes > 0:
		return h.TimeoutMinutes
	case phase == HookInstall:
		return DefaultInstallTimeout
	}
	return DefaultHookTimeout
}

// validateSource049 checks the 0.49 fields of a source (Validate). The
// server and the agent both run it: an app from an older server or one
// changed in its database never reaches a hook runner unchecked.
func validateSource049(id string, s AppSource) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("app %s: "+format, append([]any{id}, args...)...)
	}
	if s.Kind != AppKindPackage && len(s.Packages) > 0 {
		return bad("package names per family belong to a source of kind package")
	}
	if s.Kind != AppKindUpload && len(s.Uploads) > 0 {
		return bad("uploads belong to a source of kind upload")
	}
	if s.Kind != AppKindScript && s.Install != nil {
		return bad("an install script belongs to a source of kind script")
	}
	for fam, names := range s.Packages {
		if !slices.Contains(Families, fam) {
			return bad("unknown family %q (%s)", fam, strings.Join(Families, ", "))
		}
		re := pkgListRe
		if fam == "fedora" || fam == "suse" {
			re = rpmListRe
		}
		if names != "" && (!re.MatchString(names) || len(names) > 512) {
			return bad("invalid package list %q for %s", names, fam)
		}
	}
	switch s.Kind {
	case AppKindUpload:
		if len(s.Uploads) == 0 || len(s.Uploads) > MaxAppUploads {
			return bad("a source of kind upload holds 1 to %d uploads", MaxAppUploads)
		}
		seen := map[string]bool{}
		for _, u := range s.Uploads {
			fams := kindFamilies[u.Kind]
			switch {
			case !sha256Re.MatchString(u.SHA256) || seen[u.SHA256]:
				return bad("upload %q: a SHA-256, each upload once", u.SHA256)
			case fams == nil:
				return bad("upload %s: kind deb, rpm, apk, pacman or xbps", u.SHA256[:12])
			case !archRe.MatchString(u.Arch):
				return bad("upload %s: arch like x86_64 or aarch64, any for noarch", u.SHA256[:12])
			case u.Size <= 0:
				return bad("upload %s: size as uploaded", u.SHA256[:12])
			case len(u.Families) == 0 && len(fams) > 1:
				return bad("upload %s: choose the families (%s)", u.SHA256[:12], strings.Join(fams, ", "))
			case u.PkgName != "" && !uploadPkgRe.MatchString(u.PkgName), u.Version != "" && !pkgVerRe.MatchString(u.Version):
				return bad("upload %s: invalid package name or version", u.SHA256[:12])
			}
			seen[u.SHA256] = true
			for _, f := range u.Families {
				if !slices.Contains(fams, f) {
					return bad("upload %s: a %s file installs on %s only", u.SHA256[:12], u.Kind, strings.Join(fams, ", "))
				}
			}
		}
	case AppKindScript:
		if s.Install == nil {
			return bad("a source of kind script needs an install script")
		}
	}
	total := 0
	for _, phase := range HookPhases {
		h := s.HookOf(phase)
		if h == nil {
			continue
		}
		if err := validateHook(h, phase); err != nil {
			return bad("%s: %v", phase, err)
		}
		if phase != HookUninstall {
			total += HookTimeout(phase, h)
		}
	}
	if total > MaxAppHookMinutes {
		return bad("the scripts of one install run up to %d minutes together", MaxAppHookMinutes)
	}
	if err := ValidateScriptParams(s.Params, 0); err != nil {
		return bad("params: %v", err)
	}
	secrets := map[string]string{}
	for _, sec := range s.Secrets {
		if _, dup := secrets[sec.Name]; dup || sec.Version < 1 {
			return bad("secret %q: each name once, version from 1", sec.Name)
		}
		if _, dup := s.Params[sec.Name]; dup {
			return bad("%q is a param and a secret; names are unique across both", sec.Name)
		}
		secrets[sec.Name] = ""
	}
	if err := ValidateScriptParams(secrets, 0); err != nil {
		return bad("secrets: %v", err)
	}
	if len(s.Params)+len(s.Secrets) > 50 {
		return bad("at most 50 params and secrets")
	}
	if (len(s.Params) > 0 || len(s.Secrets) > 0 || s.AllowReboot) && !RootRisk(CatalogApp{Sources: []AppSource{s}}) {
		return bad("params, secrets and reboots need a script")
	}
	return nil
}

// hasScriptBody reports whether body holds a command after its interpreter
// line: a line that is neither blank nor a # comment.
func hasScriptBody(body string) bool {
	_, rest, _ := strings.Cut(body, "\n")
	for line := range strings.Lines(rest) {
		if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
			return true
		}
	}
	return false
}

// validateHook checks one hook body and its limits (C10, C12, C1).
func validateHook(h *Hook, phase string) error {
	switch {
	case len(h.Body) > MaxHookBody:
		return fmt.Errorf("up to %d KiB", MaxHookBody>>10)
	case !strings.HasPrefix(h.Body, "#!"), !utf8.ValidString(h.Body), strings.ContainsRune(h.Body, 0):
		return errors.New("UTF-8 text starting with an interpreter line such as #!/bin/sh")
	case strings.TrimSpace(strings.SplitN(h.Body, "\n", 2)[0]) == "#!":
		return errors.New("the first line names the interpreter, for example #!/bin/sh")
	case !hasScriptBody(h.Body): // an empty check exits 0: the app would count as installed
		return errors.New("the script needs commands after the interpreter line")
	case h.TimeoutMinutes < 0 || h.TimeoutMinutes > MaxHookTimeout:
		return fmt.Errorf("timeout 1 to %d minutes", MaxHookTimeout)
	case phase == HookCheck && h.TimeoutMinutes > 1:
		return fmt.Errorf("the check runs up to %d seconds", MaxCheckSeconds)
	case phase == HookCheck && h.PkgManager:
		return errors.New("the check cannot use the package manager")
	case h.PkgManager && HookTimeout(phase, h) > MaxPkgManagerTimeout: // every phase, install too
		return fmt.Errorf("a script that uses the package manager runs up to %d minutes", MaxPkgManagerTimeout)
	}
	return nil
}
