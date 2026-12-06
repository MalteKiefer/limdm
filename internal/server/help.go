package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/maltekiefer/limdm/internal/api"
)

// In console help: the glossary page, short explanations of declaration
// types and status terms, readable audit action names and links into the
// documentation. Every English text here is a translation key.

// docsURL is the documentation site; pages link into it with a path
// (and anchor) relative to it. Every path must be in testdata/docslinks.txt
// (TestDocsLinks).
const docsURL = "https://docs.limdm.com/"

// typeInfo describes every declaration type for the type picker and links
// its page in the library reference of the documentation (TestHelpComplete).
var typeInfo = map[string]struct{ Desc, Doc string }{
	api.TypeAgent:          {"How often the agent checks in, and the offline lock after a long time without server contact.", "library/agent/agent/"},
	api.TypeCompliance:     {"Compliance level (L1 or L2), automatic remediation, exceptions, grace period and automatic lock.", "library/agent/compliance/"},
	api.TypePrivacy:        {"Which inventory data the agent collects (network details, signed in users).", "library/agent/privacy/"},
	api.TypeUpdates:        {"Automatic operating system updates: mode, time window, reboot.", "library/software/updates/"},
	api.TypePackages:       {"System packages to install or remove.", "library/software/packages/"},
	api.TypeFlatpak:        {"Flatpak remotes and apps to install or remove.", "library/software/flatpak/"},
	api.TypeRepositories:   {"Additional signed package repositories for apt, dnf or zypper.", "library/software/repositories/"},
	api.TypeServices:       {"systemd services to enable or disable.", "library/system/services/"},
	api.TypeFiles:          {"Files with fixed content, owner and mode.", "library/system/files/"},
	api.TypeCertificates:   {"CA certificates added to the system trust store.", "library/system/certificates/"},
	api.TypeSysctl:         {"Kernel parameters (sysctl).", "library/system/sysctl-kernelmodules/"},
	api.TypeKernelModules:  {"Kernel modules that must not load.", "library/system/sysctl-kernelmodules/"},
	api.TypeDNS:            {"DNS servers and search domains.", "library/system/dns-ntp-proxy/"},
	api.TypeNTP:            {"Time servers.", "library/system/dns-ntp-proxy/"},
	api.TypeProxy:          {"System wide HTTP and HTTPS proxy.", "library/system/dns-ntp-proxy/"},
	api.TypeScripts:        {"Shell scripts the agent runs as root on an interval.", "library/system/scripts/"},
	api.TypeFirewall:       {"Host firewall: inbound traffic denied except the listed ports.", "library/security/firewall/"},
	api.TypeSSH:            {"SSH server options that cannot weaken the baseline.", "library/security/ssh-banner/"},
	api.TypeBanner:         {"Text shown before login on the console, over SSH and on the login screen.", "library/security/ssh-banner/"},
	api.TypeScreenLock:     {"Screen lock after idle time, and login screen privacy.", "library/security/screenlock/"},
	api.TypeSudo:           {"sudo rules for users and groups.", "library/security/sudo/"},
	api.TypePolkit:         {"polkit rules that allow or deny system actions to groups.", "library/security/polkit/"},
	api.TypeSoftwareStore:  {"What users may install from the software stores.", "library/security/softwarestore/"},
	api.TypeBootloader:     {"GRUB password against editing boot entries.", "library/security/bootloader/"},
	api.TypeDiskEncryption: {"Escrow of LUKS recovery keys with the server.", "library/security/diskencryption/"},
	api.TypeLogin:          {"Desktop login with the central identity provider (OIDC).", "library/security/login/"},
	api.TypeOSVersion:      {"Minimum operating system versions per distribution.", "library/security/osversion/"},
	api.TypeNetwork:        {"WLAN, wired 802.1X, WireGuard and OpenVPN profiles; secrets stay masked in the console.", "library/system/network/"},
	api.TypePrinters:       {"CUPS print queues, driverless IPP Everywhere or with a PPD.", "library/system/printers/"},
	api.TypeCustomChecks:   {"Own compliance checks: read only osquery queries or file, sysctl, package and service conditions.", "library/agent/customchecks/"},
	api.TypeDconf:          {"GNOME (dconf) defaults for every user, optionally locked.", "library/security/dconf/"},
	api.TypeLocalUsers:     {"Local accounts with groups, shell and SSH keys.", "library/security/localusers/"},
}

// statusHelp explains the device states (pill tooltips, glossary).
var statusHelp = map[string]string{
	"compliant":     "Every counted check passes.",
	"in grace":      "Checks fail, but the grace period of the compliance item is still running; no action is taken yet.",
	"non-compliant": "At least one check fails and the grace period is over; notification and automatic lock follow if the compliance item sets them.",
	"stale":         "Silent: no check in for longer than the stale threshold in the settings, so the shown state may be outdated.",
	"pending":       "No report: enrolled, but the device has not sent compliance results yet.",
	"retired":       "No longer managed; the certificate is revoked and the device cannot check in.",
	// check results
	"pass":     "The check passed at the last report.",
	"fail":     "The check failed at the last report.",
	"excepted": "Documented exception: excluded on purpose in the compliance item, never counted as passed.",
	"na":       "Not applicable on this device.",
}

// glossary lists the terms the console uses, with a documentation page.
var glossary = []struct{ Term, Text, Doc string }{
	{"Admin peer", "Personal WireGuard configuration that reaches the console through the hub, shown once in Settings, WireGuard. Needed when LIMDM_WG_CONSOLE_ONLY limits the console to the tunnel; it ends with the account and its sessions.", "wireguard/console-access/"},
	{"age recipient", "Public key (age1... or age1pq1...) the archives are encrypted to. Its private key stays offline and is needed for every restore.", "operations/backup/#setup"},
	{"Agent", "The service on each device. It enforces the configuration, runs the checks and reports back.", "installation/agent/"},
	{"Agent update", "New agent versions install automatically: every device gets the newest release within 6 hours after the server fetched it. Update agent on a device installs it at once. A version that fails on several devices is blocked.", "operations/releases/"},
	{"API token", "Bearer token for the admin REST API and the metrics endpoint, with a role, an expiry and optional device scope tags.", "api/authentication/#tokens"},
	{"Audit log", "Append only record of every change and every sensitive view, protected by a hash chain.", "concepts/audit-log/"},
	{"Backup archive", "Encrypted, signed file with the database, the CA directory and the locally stored packages of one moment, written to the backup targets. It covers the whole installation with every tenant.", "operations/backup/"},
	{"Blueprint", "Rule tree that decides which library items a device gets. Every device has exactly one blueprint; a blueprint can inherit from a parent.", "concepts/blueprints/"},
	{"Blueprint source", "Where the blueprint of a device comes from: set on the device (manually or by its enrollment token), else the directory group of its primary user with the lowest priority number, else default.", "concepts/blueprints/#which-blueprint-a-device-gets"},
	{"Bootstrap slot", "A WireGuard peer with its own key inside an enrollment bundle, one per token use. A new device enrolls through it and then uses its own tunnel; a slot works only with its own token and ends with it.", "wireguard/enrollment/"},
	{"Catalog", "A named set of apps, each with its mode (available, on request or required). The catalog reaches devices by its targets: all devices, single devices, blueprints and tags, or device users and directory groups, who get the app for themselves only. A catalog belongs to a tenant; shared catalogs of the default tenant reach every tenant.", "console/software/catalogs/"},
	{"Check", "One compliance test the agent runs, for example disk encryption. Results are pass, fail, excepted or not applicable.", "compliance/checks/"},
	{"Check in", "The agent contacting the server: it sends inventory and check results and fetches configuration and commands. The interval is set in the agent item.", "concepts/#agent-cycle"},
	{"CIDR", "Network notation of address and prefix length, for example 10.0.0.0/8 for every address starting with 10.", ""},
	{"Compliance history", "State of every check per device at any past day, kept 365 days; also as CSV report.", "compliance/evidence/#evidence"},
	{"Configuration", "The effective set of declarations of a device: its blueprint chain resolved and merged.", "concepts/blueprints/#merging"},
	{"Custom check", "A compliance check IT defines itself in a library item: a read only osquery query or a file, sysctl, package or service condition.", "compliance/custom-checks/"},
	{"Declaration", "One desired state the agent enforces, for example installed packages or a screen lock. A library item becomes a declaration on the device.", "concepts/declarations-and-library/#declarations"},
	{"Device scope", "Device tags or directory groups that limit a helpdesk or auditor account or API token to some devices; empty means every device.", "console/roles/#console-users-and-roles"},
	{"Enrollment bundle", "File that comes with an enrollment token while the hub runs: the token, the CA fingerprint and one bootstrap slot per use. Keep it like a password; the installer deletes it after enrolling unless --keep-bundle or LIMDM_KEEP_BUNDLE=true is set.", "wireguard/enrollment/"},
	{"Enrollment token", "One time secret that lets a new device join and receive its client certificate. It can set the blueprint of the device.", "installation/after-first-sign-in/"},
	{"Exception", "A check excluded on purpose (exclude in the compliance item); shown as excepted, never as passed.", "compliance/policy/#policy-comlimdmcompliance"},
	{"Four eyes approval", "A second administrator approves wipe, lost mode, scripts, role changes, settings changes that weaken four eyes, SSO or local login, required catalog apps and apps with a vendor repository (catalog.assign), and optionally recovery key views and remote shells before they run.", "concepts/four-eyes/"},
	{"Grace period", "How long a device with failing checks stays in grace before it counts as non-compliant (grace_hours). When it ends, the webhook is sent if notify is on; lock_after_hours locks the device that long after it became non-compliant (0 never locks).", "compliance/policy/#policy-comlimdmcompliance"},
	{"Hub", "The WireGuard interface of the server (default limdmhub0) that devices, enrolling installers and admin peers connect to. Off by default, turned on with LIMDM_WG_ENDPOINT; back up its key wg-hub.key with the CA directory.", "wireguard/server/"},
	{"L1 and L2", "Compliance levels. L1 is the baseline for every device (CIS Level 1, BSI basic). L2 adds strict checks (CIS Level 2) that can limit how a device is used.", "compliance/#levels"},
	{"Library item", "A named, reusable declaration: a type plus JSON settings. Blueprints assign library items to devices.", "concepts/declarations-and-library/#library"},
	{"Lock", "Blocks every new login and locks running sessions until the device is unlocked. Data stays. Reversible.", "concepts/commands/"},
	{"Lost mode", "Lock plus a message on the screen. With an escrowed recovery key the other disk key slots are removed, so after power off only IT can open the disk. Reversible with End lost mode.", "security/lost-devices/"},
	{"LUKS", "The Linux disk encryption. LiMDM escrows its recovery keys and wipes its headers on a wipe.", "security/disk-encryption/"},
	{"Management tunnel", "WireGuard tunnel limdm0 from the agent to the hub. With the hub on, agents reach the server only through it. The device makes its own key, which never leaves it.", "wireguard/"},
	{"mTLS", "Mutual TLS: server and agent both prove their identity with certificates. The agent endpoint accepts only devices with a valid client certificate.", "concepts/agent-channel/#agent-channel"},
	{"Network certificate", "EAP-TLS device certificate for WLAN and wired 802.1X from the separate network CA, revoked on retire and wipe.", "security/network/#device-certificates-for-eap-tls"},
	{"NSS", "Name Service Switch: how Linux finds users and groups, in local files or in directory services such as sssd, LDAP or winbind.", ""},
	{"OIDC", "OpenID Connect: sign in through an identity provider such as Google, Entra ID or Keycloak.", "security/sso/"},
	{"Outbound pause", "After a restore, or after limdm-server backup pause, the server sends no backups to targets, uploads and prunes no log archive, sends no notifications or reports, forwards nothing to syslog and does not write to an S3 package store, until a global admin resumes them in the console banner or with limdm-server backup resume. Notices raised during the pause are discarded.", "operations/backup/restore/#outbound-jobs-after-a-restore"},
	{"Recovery key", "LUKS key that opens an encrypted disk without the user's passphrase. Every view is recorded in the audit log.", "security/disk-encryption/"},
	{"Remediation", "The agent fixes a failing check automatically when the compliance item has remediate on.", "compliance/checks/"},
	{"Remote", "A Flatpak repository, for example Flathub, that apps are installed from.", "console/software/policy/#flatpak-remotes"},
	{"Remote shell", "Audited interactive terminal from the console to a device, off by default and allowed per device at enrollment.", "security/remote-shell/"},
	{"Restore test", "Restores an archive into a scratch database on the command line, opens its keys and checks the audit chain; the result appears in the backup history.", "operations/backup/restore/#restore-test"},
	{"Retire", "Ends management: the client certificate is revoked and the device can no longer check in. Data on the device and its history in the console stay. Not reversible; the device must enroll again.", "concepts/commands/"},
	{"SCIM", "Standard to sync users and groups from an identity provider into the directory.", "concepts/directory/"},
	{"Store lock", "Software store policy that makes the stores read only: users install through the catalog only, firmware comes through IT. Package manager guards stop sudo dnf, apt and pacman; installs outside LiMDM are reported as tamper attempts.", "console/software/policy/#store-lock"},
	{"Version history", "Every saved version of a library item or blueprint, with diff, roll back and restore after deletion.", "concepts/blueprints/#versions-and-preview"},
	{"Wipe", "Erases the device for good: the disk encryption headers, else a firmware erase of the root disk or, as a best effort, homes, secrets and keys.", "security/wipe/"},
}

// auditActions names audit log actions; command.<type> uses the command name.
var auditActions = map[string]string{ //nolint:gosec // action labels such as "Enrollment token created", no credentials
	"backup.verify_unpinned": "Backup verified with unpinned signer",
	"tenant.restored":        "Tenant restored from a backup",
	"agent.tamper":           "Tamper attempt", "agent.update": "Agent updated", "agent.update_failed": "Agent update failed",
	"agent_release.block": "Agent version blocked", "agent_release.fetch": "Agent version available", "agent_update.request": "Agent update requested", "agent_updates.policy": "Agent update policy changed",
	"blueprint.delete": "Blueprint deleted", "blueprint.save": "Blueprint saved",
	"catalog.delete": "Catalog app deleted", "catalog.import": "App added to the catalog", "catalog.save": "Catalog app saved", "catalog.settings": "Software settings changed",
	"catalog.assign": "Software catalog saved", "catalog.drop": "Software catalog deleted",
	"command.failed": "Command failed", "command.result": "Command result",
	"compliance.lock": "Locked by compliance policy", "compliance.unlock": "Unlocked by compliance policy", "compliance.notify": "Non-compliance notified",
	"device.assign": "Device details changed", "device.cert_activate": "Device certificate activated", "device.cert_renew": "Device certificate renewed",
	"device.duplicate": "Duplicate device", "device.enroll": "Device enrolled", "device.enrolled": "Device enrolled", "device.noncompliant": "Device non-compliant",
	"device.retire": "Device retired", "device.tamper": "Tamper attempt", "device.unknown": "Unknown device", "device.tag-add": "Tag added", "device.tag-remove": "Tag removed",
	"directory.google_configure": "Google directory configured", "directory.google_sync": "Google directory synced", "directory.group_assign": "Group blueprint assigned",
	"directory.scim_token": "SCIM token created", "directory.user_disabled": "Directory user disabled",
	"export": "Export downloaded", "library.delete": "Library item deleted", "library.save": "Library item saved",
	"login": "Signed in", "login.denied": "Sign in denied", "login.local.failed": "Local sign in failed", "logout": "Signed out",
	"profile.password": "Own password changed", "profile.password_check_failed": "Wrong current password", "profile.recovery_codes": "Recovery codes created",
	"profile.totp": "Authenticator changed", "recovery.escrow": "Recovery key escrowed", "recovery.view": "Recovery key viewed",
	"settings.save": "Settings saved", "token.create": "Enrollment token created", "token.revoke": "Enrollment token revoked",
	"user.add": "Console user added", "user.reset": "Console user credentials reset", "user.update": "Console user changed",
	"notification.channel_add": "Notification channel added",
	// v0.16.0 streams
	"api.auth_failed":             "API sign in failed",
	"api.denied":                  "API request denied",
	"api_token.create":            "API token created",
	"api_token.revoke":            "API token revoked",
	"approval.request":            "Approval requested",
	"approval.approve":            "Request approved",
	"approval.reject":             "Request rejected",
	"approval.expire":             "Request expired",
	"audit.keyed":                 "Keyed audit chain started",
	"audit.prune":                 "Old audit entries deleted",
	"audit.verify":                "Audit chain verified",
	"device.delete":               "Device deleted",
	"device.diagnostics.download": "Logs downloaded",
	"exception.add":               "Risk exception added",
	"exception.revoke":            "Risk exception revoked",
	"export.done":                 "Export finished",
	"login.failed":                "Sign in failed",
	"library.rollback":            "Library item rolled back",
	"blueprint.rollback":          "Blueprint rolled back",
	"network.cert_issue":          "Network certificate issued",
	"network.crl_token":           "Network CRL token rotated",
	"shell.start":                 "Remote shell started",
	"shell.end":                   "Remote shell ended",
	// labels of the remaining actions (i18n audit)
	"api.read":                    "API data read",
	"catalog.remote":              "Flatpak remote changed",
	"catalog.request":             "App requested by a user",
	"catalog.refresh":             "Catalog refreshed from Flathub",
	"directory.scim_group_delete": "SCIM group deleted",
	"directory.scim_group_write":  "SCIM group written",
	"directory.scim_user_delete":  "SCIM user deleted",
	"evidence.sign":               "Compliance evidence signed",
	"keys.finish":                 "Key rotation finished",
	"keys.reseal":                 "Keys sealed again",
	"keys.rotate":                 "Key rotation started",
	"profile.totp_start":          "Authenticator setup started",
	"tenant.add":                  "Tenant added",
	"tenant.shared":               "Shared tenant settings changed",
	"tenant.switch":               "Tenant view switched",
	"tenant.update":               "Tenant changed",
	"view.delete":                 "Saved view deleted",
	"view.save":                   "Saved view saved",
	"wg.peer.add":                 "WireGuard peer added",
	"wg.peer.revoke":              "WireGuard peer revoked",
}

// commandLabels name the command types (api.CommandTypes and the remote shell).
var commandLabels = map[string]string{
	"sync": "Sync", "update": "Install updates", "reboot": "Reboot", "shutdown": "Shut down", "lock": "Lock", "unlock": "Unlock",
	"script": "Script", "lost": "Lost mode", "found": "Lost mode ended", "wipe": "Wipe", "allow_uninstall": "Uninstall allowed",
	"message": "Message", "app_install": "Install app", "app_remove": "Remove app", "user_create": "Create user",
	"user_admin": "Change admin rights", "user_lock": "Lock account", "user_unlock": "Unlock account", "user_password": "Reset password",
	"user_delete": "Delete account", "software_remove": "Remove software", "diagnostics": "Collect diagnostics",
	"package_hold": "Hold package", "package_downgrade": "Downgrade package", "shell": "Remote shell",
	"workload_action": "Container or VM action", "firewall_remove_rule": "Discard firewall rule",
}

// auditLabel is the readable name of an audit action in lang; command.<type>
// names the command, anything unknown stays the code itself.
func auditLabel(lang, action string) string {
	if l, ok := auditActions[action]; ok {
		return translate(lang, l)
	}
	if typ, ok := strings.CutPrefix(action, "command."); ok {
		if l := commandLabels[typ]; l != "" {
			return translate(lang, "Command") + ": " + translate(lang, l)
		}
	}
	return action
}

// checkText is a check result of the agent in lang: title and the known
// detail texts translated, device data as sent.
func checkText(lang string, c *api.CheckResult) {
	c.Title = translate(lang, c.Title)
	c.Detail = checkDetailText(lang, c.Detail)
}

// checkDetailText translates a check detail that is a known text or starts
// with one of checkDetailPrefixes.
func checkDetailText(lang, d string) string {
	if t := translate(lang, d); t != d {
		return t
	}
	for _, p := range checkDetailPrefixes {
		if rest, ok := strings.CutPrefix(d, p); ok {
			return translate(lang, p) + rest
		}
	}
	return d
}

// eventText is an agent event in lang: its key and parameters
// (api.ParseEvent) and the translated format filled with them, or the
// text as sent when no format matches.
func eventText(lang, text string) (key string, params []string, out string) {
	key, params = api.ParseEvent(text)
	if key == "" {
		return "", nil, text
	}
	return key, params, api.FormatEvent(translate(lang, api.EventFormats[key]), params)
}

// checkDetailPrefixes are agent detail texts followed by device data.
var checkDetailPrefixes = []string{"not encrypted: ", "encrypted: ", "missing: ", "not enforced: ", "empty password: ",
	"other UID 0 accounts: ", "unapproved admins in ", "unapproved admins: ", "no recovery key escrowed for ", "update status unknown: ",
	"osquery is not packaged for ", "GRUB password set in ", "documented exception (risk accepted)",
	"neither AppArmor nor SELinux enabled, kernel security modules: ", "not synchronised: ", "clock offset to the server: "}

// bpSource says where the blueprint of a device comes from, in the order
// resolveDevice applies: set on the device (by an admin or the enrollment
// token), the primary user's directory group with the lowest priority
// number, or the default blueprint.
type bpSource struct {
	Kind     string // "device", "group" or "default"
	Group    string
	Priority int
}

func (s *Server) blueprintSource(ctx context.Context, deviceID string) (bpSource, error) {
	var direct bool
	var group *string
	var prio *int
	err := s.db.QueryRow(ctx, `SELECT d.blueprint_id IS NOT NULL,
		(SELECT g.name FROM dir_users u JOIN dir_members m ON m.user_id=u.id JOIN blueprint_group_assignments a ON a.group_id=m.group_id
		 JOIN dir_groups g ON g.id=a.group_id JOIN blueprints b ON b.id=a.blueprint_id AND (b.tenant_id=d.tenant_id OR b.tenant_id=1 AND b.shared) WHERE u.id=d.primary_user_id AND u.active ORDER BY a.priority, a.group_id LIMIT 1),
		(SELECT a.priority FROM dir_users u JOIN dir_members m ON m.user_id=u.id JOIN blueprint_group_assignments a ON a.group_id=m.group_id
		 JOIN blueprints b ON b.id=a.blueprint_id AND (b.tenant_id=d.tenant_id OR b.tenant_id=1 AND b.shared) WHERE u.id=d.primary_user_id AND u.active ORDER BY a.priority, a.group_id LIMIT 1)
		FROM devices d WHERE d.id=$1`, deviceID).Scan(&direct, &group, &prio)
	switch {
	case err != nil:
		return bpSource{}, err
	case direct:
		return bpSource{Kind: "device"}, nil
	case group != nil && prio != nil:
		return bpSource{Kind: "group", Group: *group, Priority: *prio}, nil
	}
	return bpSource{Kind: "default"}, nil
}

// bpAssignments are, per blueprint, the devices that have it set directly
// and the directory groups that assign it with their priority.
type bpAssignments struct {
	Direct int
	Groups []bpSource
}

func (s *Server) blueprintAssignments(ctx context.Context) (map[int64]*bpAssignments, error) {
	m := map[int64]*bpAssignments{}
	get := func(id int64) *bpAssignments {
		if m[id] == nil {
			m[id] = &bpAssignments{}
		}
		return m[id]
	}
	dcond, dargs := tenantDevices(ctx, 0)
	rows, err := s.db.Query(ctx, `SELECT blueprint_id, count(*) FROM devices d WHERE NOT retired AND blueprint_id IS NOT NULL AND `+dcond+` GROUP BY 1`, dargs...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			return nil, err
		}
		get(id).Direct = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// a tenant sees only groups with primary users of its devices: the
	// directory serves every tenant, its group names are not theirs
	gcond, gargs := "TRUE", []any(nil)
	if ctxTenant(ctx) != 0 {
		dcond, dargs := tenantDevices(ctx, 0)
		gcond, gargs = `EXISTS(SELECT 1 FROM dir_members m JOIN devices d ON d.primary_user_id=m.user_id WHERE m.group_id=a.group_id AND `+dcond+`)`, dargs
	}
	rows, err = s.db.Query(ctx, `SELECT a.blueprint_id, g.name, a.priority FROM blueprint_group_assignments a JOIN dir_groups g ON g.id=a.group_id
		WHERE `+gcond+` ORDER BY a.priority, g.name`, gargs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		src := bpSource{Kind: "group"}
		if err := rows.Scan(&id, &src.Group, &src.Priority); err != nil {
			return nil, err
		}
		get(id).Groups = append(get(id).Groups, src)
	}
	return m, rows.Err()
}

// onboardingCookie hides the first steps checklist in this browser.
const onboardingCookie = "limdm_onboarding"

// onboardingStep is one item of the first steps checklist on the overview.
type onboardingStep struct {
	Label, Hint, Link string
	Done              bool
}

// onboarding lists the first steps of a new installation for admins; nil
// once every step is done or the checklist was dismissed in this browser.
func (s *Server) onboarding(ctx context.Context, r *http.Request, sess session) ([]onboardingStep, error) {
	if sess.Role != "admin" {
		return nil, nil
	}
	if c, err := r.Cookie(onboardingCookie); err == nil && c.Value == "hidden" {
		return nil, nil
	}
	var tokens, blueprints, devices bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action='token.create'),
		EXISTS(SELECT 1 FROM blueprints WHERE name <> 'default'), EXISTS(SELECT 1 FROM devices)`).Scan(&tokens, &blueprints, &devices); err != nil {
		return nil, err
	}
	set := s.settings()
	steps := []onboardingStep{
		{"Company settings", "Name and logo shown in the console and on devices", "/settings?tab=branding", set.CompanyName != ""},
		{"Sign in method", "Connect the identity provider (OIDC) so admins sign in with their company account", "/settings?tab=sso", set.OIDCIssuer != "" && set.OIDCClientID != ""},
		{"First enrollment token", "A one time token lets the first device join", "/tokens", tokens || devices},
		{"First blueprint", "Decide which library items devices get", "/blueprints/new", blueprints},
		{"First device", "Install the agent with the token", "/tokens", devices},
	}
	for _, st := range steps {
		if !st.Done {
			return steps, nil
		}
	}
	return nil, nil
}
