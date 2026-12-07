package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Add software (0.49, api/software.go): the console's stepper saves an app
// with its catalog entries in one go (api.InstallerDraft). A root risk app
// (api.RootRisk: uploads, scripts, any hook) always waits for a second
// admin (S2), unless its tenant accepted the single admin risk and the
// author is an admin of that tenant (section 13). One approval binds the
// app, its entries and the SHA-256 of its signed definition (S3).

// installAction is the approval action of an installer save.
const installAction = "software.install"

func (s *Server) appConfigInstallerRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/v1/software/installers", s.need("software", s.catalogAPI(s.apiInstallerSave)))
	m.HandleFunc("PUT /api/v1/software/installers/{id}", s.need("software", s.catalogAPI(s.apiInstallerSave)))
	m.HandleFunc("POST /api/v1/software/installers/preview", s.need("software", s.catalogAPI(s.apiInstallerPreview)))
	m.HandleFunc("GET /api/v1/software/apps/{id}/secrets", s.need("software_read", s.catalogAPI(s.apiAppSecrets)))
}

// appHash is the SHA-256 of what decides what an app installs: its signed
// message without mode and seq, and whether it is enabled.
func appHash(a catalogRow) string {
	d := a.CatalogApp
	d.Mode, d.Seq = "", 0
	sum := sha256.Sum256(append(api.CatalogAppSigned(d), fmt.Sprint(a.Enabled)...))
	return hex.EncodeToString(sum[:])
}

// singleAdminApplies reports whether a root risk change of sess for tenant
// applies without a second admin: the tenant accepted the single admin
// risk and sess is an admin of it (tenant 1: a global admin). Never for a
// software manager (S9) or an API token: a person answers for it.
func singleAdminApplies(ctx context.Context, q querier, sess session, tenant int64) (bool, error) {
	if _, token := tokenActorID(sess.Email); token || sess.Role != api.RoleAdmin || sess.Tenant != tenant && (sess.Tenant != 0 || tenant != defaultTenant) {
		return false, nil
	}
	var on bool
	err := q.QueryRow(ctx, `SELECT single_admin_risk FROM tenants WHERE id=$1`, tenant).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// rootRiskApps reports which of the apps are root risk apps.
func (s *Server) rootRiskApps(ctx context.Context, q querier, apps []string) (map[string]bool, error) {
	return rootRiskOf(ctx, q, apps)
}

func rootRiskOf(ctx context.Context, q querier, apps []string) (map[string]bool, error) {
	rows, err := q.Query(ctx, `SELECT slug, sources FROM catalog_apps WHERE slug = ANY($1)`, apps)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var a api.CatalogApp
		var src []byte
		if err := rows.Scan(&a.ID, &src); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(src, &a.Sources); err != nil {
			return nil, err
		}
		if api.RootRisk(a) {
			out[a.ID] = true
		}
	}
	return out, rows.Err()
}

var (
	errRootRiskRequest = &userError{http.StatusUnprocessableEntity, "software with scripts or uploaded files cannot be offered on request"}
	errRootRiskUsers   = &userError{http.StatusUnprocessableEntity, "software with scripts or uploaded files cannot go to catalogs with user or group targets"}
)

// rootRiskEntries refuses root risk apps on request (D10) and in
// catalogs that reach users (C19): their scripts run as root.
func rootRiskEntries(ctx context.Context, q querier, t catalogTargets, entries []catalogEntry) error {
	apps := make([]string, len(entries))
	for i, e := range entries {
		apps[i] = e.App
	}
	risky, err := rootRiskOf(ctx, q, apps)
	if err != nil {
		return err
	}
	for _, e := range entries {
		switch {
		case !risky[e.App]:
		case e.Mode == api.AppOnRequest:
			return errRootRiskRequest
		case t.userLevel():
			return errRootRiskUsers
		}
	}
	return nil
}

// checkAppUploads: every upload a source of kind upload names exists in
// the app's tenant (or is a shared tenant 1 package, never kind file), is
// approved and matches kind and size. FOR SHARE holds off a deletion until
// the commit. A shared app names shared uploads only, as other tenants
// receive it.
func checkAppUploads(ctx context.Context, q querier, tenant int64, shared bool, sources []api.AppSource) error {
	for i, src := range sources {
		for _, u := range src.Uploads {
			var kind string
			var size int64
			var approved, sharedRow bool
			err := q.QueryRow(ctx, `SELECT kind, size, approved_by IS NOT NULL, shared FROM artifacts
				WHERE sha256=$2 AND (tenant_id=$1 OR tenant_id=1 AND shared AND kind <> 'file') ORDER BY tenant_id = $1 DESC LIMIT 1 FOR SHARE`,
				tenant, u.SHA256).Scan(&kind, &size, &approved, &sharedRow)
			field := fmt.Sprintf("app.sources.%d.uploads", i)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				return invalid(field, fmt.Errorf("upload %s: not found in this tenant (Software, Files)", u.SHA256[:12]))
			case err != nil:
				return err
			case !approved:
				return invalid(field, fmt.Errorf("upload %s waits for its four eyes approval", u.SHA256[:12]))
			case kind != u.Kind || size != u.Size:
				return invalid(field, fmt.Errorf("upload %s: kind and size must be %s and %d as uploaded", u.SHA256[:12], kind, size))
			case shared && !sharedRow:
				return invalid(field, fmt.Errorf("upload %s: a shared app names shared uploads only", u.SHA256[:12]))
			}
		}
	}
	return nil
}

// secretField is the sealing binding of a secret param value.
func secretField(app, name string) string { return "catalog-secret:" + app + ":" + name }

// writeSecrets stores the new sealed values of app's secret params, drops
// those its sources no longer name and checks that every SecretRef has a
// stored value of its version.
func writeSecrets(ctx context.Context, tx pgx.Tx, app catalogRow, sealed map[string]string) error {
	refs := map[string]int64{}
	for _, src := range app.Sources {
		for _, r := range src.Secrets {
			refs[r.Name] = r.Version
		}
	}
	names := make([]string, 0, len(refs))
	for n := range refs {
		names = append(names, n)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM catalog_app_secrets WHERE app=$1 AND name <> ALL($2)`, app.ID, names); err != nil {
		return err
	}
	for name, v := range sealed {
		if _, ok := refs[name]; !ok {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO catalog_app_secrets(app, name, value, version, updated_by) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (app, name) DO UPDATE SET value=EXCLUDED.value, version=EXCLUDED.version, updated_by=EXCLUDED.updated_by, updated_at=now()`,
			app.ID, name, v, refs[name], app.secretBy); err != nil {
			return err
		}
	}
	var ok int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM catalog_app_secrets s JOIN unnest($2::text[], $3::bigint[]) r(name, version)
		ON r.name = s.name AND r.version = s.version WHERE s.app=$1`, app.ID, names, versionsOf(names, refs)).Scan(&ok); err != nil {
		return err
	}
	if ok != len(refs) {
		return invalid("secret_values", errors.New("a secret param has no value of the version the app names; enter its value again"))
	}
	return nil
}

func versionsOf(names []string, refs map[string]int64) []int64 {
	out := make([]int64, len(names))
	for i, n := range names {
		out[i] = refs[n]
	}
	return out
}

// sealDraftSecrets sets the SecretRef versions of a draft: a name with a
// new value gets the stored version plus one and its sealed value, any
// other the stored version. A secret without a stored value needs one.
func (s *Server) sealDraftSecrets(ctx context.Context, q querier, app *catalogRow, values map[string]string) (map[string]string, error) {
	stored := map[string]int64{}
	rows, err := q.Query(ctx, `SELECT name, version FROM catalog_app_secrets WHERE app=$1`, app.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		var v int64
		if err := rows.Scan(&n, &v); err != nil {
			rows.Close()
			return nil, err
		}
		stored[n] = v
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	named := map[string]bool{}
	sealed := map[string]string{}
	for i := range app.Sources {
		for j := range app.Sources[i].Secrets {
			r := &app.Sources[i].Secrets[j]
			named[r.Name] = true
			v, has := values[r.Name]
			switch {
			case has && (v == "" || len(v) > 4096 || strings.ContainsRune(v, 0)):
				return nil, invalid(fmt.Sprintf("app.sources.%d.secrets", i), fmt.Errorf("secret %s: 1 to 4096 characters, no NUL", r.Name))
			case has:
				r.Version = stored[r.Name] + 1
				if sealed[r.Name], err = s.sealField(secretField(app.ID, r.Name), v); err != nil {
					return nil, err
				}
			case stored[r.Name] == 0:
				return nil, invalid(fmt.Sprintf("app.sources.%d.secrets", i), fmt.Errorf("secret %s: enter its value", r.Name))
			default:
				r.Version = stored[r.Name]
			}
		}
	}
	for n := range values {
		if !named[n] {
			return nil, invalid("secret_values", fmt.Errorf("secret %s is not named by the app", n))
		}
	}
	return sealed, nil
}

// installEntry is an entry of an installer approval with the state of its
// catalog the approver saw.
type installEntry struct {
	CatalogID int64     `json:"catalog_id"`
	Mode      string    `json:"mode"`
	UpdatedAt time.Time `json:"updated_at"`
}

// installApproval is the payload of an installer request: the app, its
// entries and the hashes that bind them (S3). Sealed holds new secret
// values sealed with the session key, never plain.
type installApproval struct {
	App     catalogRow        `json:"app"`
	New     bool              `json:"new"`
	Hash    string            `json:"hash"`           // appHash of App
	Base    string            `json:"base,omitempty"` // appHash of the stored app when filed
	Entries []installEntry    `json:"entries"`
	Removed []installEntry    `json:"removed,omitempty"` // stored entries the draft leaves out (planOmitted)
	Tenant  int64             `json:"tenant"`
	Global  bool              `json:"global"`
	Sealed  map[string]string `json:"sealed,omitempty"`
	Secrets []string          `json:"secrets,omitempty"` // names with a new value, for the approver
	Note    string            `json:"note,omitempty"`
	Icon    []byte            `json:"icon,omitempty"` // an uploaded PNG, validated
	NoIcon  bool              `json:"remove_icon,omitempty"`
}

// installerApp builds the app of a draft: id, texts trimmed, a new app
// enabled unless the draft says otherwise.
func installerApp(d api.InstallerDraft) catalogRow {
	in := d.App
	a := api.CatalogApp{ID: strings.TrimSpace(in.ID), Name: strings.TrimSpace(in.Name), Summary: strings.TrimSpace(in.Summary),
		Category: strings.TrimSpace(in.Category), Sources: in.Sources, Detect: in.Detect}
	for i := range a.Sources { // as the console form: a vendor key ends with a newline
		for j, rp := range a.Sources[i].Repos {
			if k := strings.TrimSpace(rp.Key); k != "" {
				a.Sources[i].Repos[j].Key = k + "\n"
			}
		}
	}
	return catalogRow{CatalogApp: a, Enabled: in.Enabled == nil || *in.Enabled, Shared: d.Shared || in.Shared}
}

var errSoftwareTenant = &userError{http.StatusForbidden, "a global software manager manages the default tenant only"}

// softwareTenant refuses a change of a global software manager outside
// the default tenant (it never acts for every tenant).
func softwareTenant(sess session, tenant int64) error {
	if sess.Role == api.RoleSoftware && !sess.TenantOnly() && tenant != defaultTenant {
		return errSoftwareTenant
	}
	return nil
}

// installerPlan is a checked draft: the app as it will be stored, its
// entries with their catalogs, and whether it needs approval.
type installerPlan struct {
	app      catalogRow
	isNew    bool
	base     string
	sealed   map[string]string
	entries  []installEntry
	catalogs []softwareCatalog
	// removed: stored entries the draft leaves out, in catalogs sess may
	// edit, with their catalogs; apply takes the app out of them
	removed     []installEntry
	removedCats []softwareCatalog
	icon        []byte // a new uploaded icon, validated
	noIcon      bool   // remove the icon
	rootRisk    bool
	// storedRisk: a software manager changes a stored root risk app
	storedRisk bool
	single     bool // applies under the tenant's accepted single admin risk
	need       bool
}

// planInstaller checks a draft as sess in tx: app, tenant, uploads,
// secrets and entries. Field errors are fieldErrors (draftErrors names
// the step).
func (s *Server) planInstaller(ctx context.Context, tx pgx.Tx, sess session, d api.InstallerDraft, isNew bool) (*installerPlan, error) {
	p := &installerPlan{app: installerApp(d), isNew: isNew}
	app := &p.app
	if err := validateApp(withSecretVersions(app.CatalogApp)); err != nil {
		f, _ := draftField(app.CatalogApp)
		return nil, invalid(f, err)
	}
	if !d.ConfirmSecretNames {
		for i, src := range app.Sources {
			for n := range src.Params {
				if secretLooking(n) {
					return nil, invalid(fmt.Sprintf("app.sources.%d.params", i), fmt.Errorf("param %s looks like a secret: use a secret param, or confirm that the value is not confidential", n))
				}
			}
		}
	}
	if d.App.Icon != nil {
		if err := validLogo(d.App.Icon); err != nil || len(d.App.Icon) == 0 {
			return nil, invalid("app.icon", errors.New("icon: PNG file required"))
		}
	}
	p.icon, p.noIcon = d.App.Icon, d.App.RemoveIcon
	if isNew {
		app.Tenant = cmpOr(sess.Tenant, defaultTenant)
		if t := d.App.Tenant; t != 0 && t != app.Tenant { // global accounts choose the tenant of a new app
			if sess.Tenant != 0 {
				return nil, errAppTenant
			}
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1)`, t).Scan(&ok); err != nil {
				return nil, err
			}
			if !ok {
				return nil, invalid("app.tenant_id", errors.New("unknown tenant"))
			}
			app.Tenant = t
		}
	} else {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM catalog_apps WHERE slug=$1 FOR UPDATE`, app.ID); err != nil {
			return nil, err
		}
		cond, args := appVisibleCond(sess, 1)
		stored, err := s.catalogApps(ctx, tx, `a WHERE slug=$1 AND `+cond, append([]any{app.ID}, args...)...)
		if err != nil {
			return nil, err
		}
		if len(stored) == 0 {
			return nil, errAppExists
		}
		if sess.Tenant != 0 && stored[0].Tenant != sess.Tenant {
			return nil, errAppGlobal
		}
		if d.App.Tenant != 0 && d.App.Tenant != stored[0].Tenant {
			return nil, errAppTenant
		}
		if stored[0].Shared && sess.Role != api.RoleAdmin { // it reaches every tenant
			return nil, errAppShared
		}
		app.Tenant, app.Enabled = stored[0].Tenant, stored[0].Enabled
		p.base = appHash(stored[0])
		// a software manager taking the root risk out of an app would then
		// remove it, running its approved uninstall hook, without a second person
		p.storedRisk = sess.Role == api.RoleSoftware && api.RootRisk(stored[0].CatalogApp)
		if err := checkAppChange(ctx, tx, *app); err != nil {
			return nil, err
		}
	}
	if err := softwareTenant(sess, app.Tenant); err != nil {
		return nil, err
	}
	cats := make([]int64, len(d.Entries))
	for i, e := range d.Entries {
		cats[i] = e.CatalogID
	}
	if !app.Shared && !sess.TenantOnly() { // a global account putting it into a shared catalog shares it
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalogs WHERE id = ANY($1) AND shared)`, cats).Scan(&app.Shared); err != nil {
			return nil, err
		}
	}
	if app.Shared && (app.Tenant != defaultTenant || sess.TenantOnly() || sess.Role != api.RoleAdmin) {
		return nil, errAppShared
	}
	var err error
	if p.sealed, err = s.sealDraftSecrets(ctx, tx, app, d.SecretValues); err != nil {
		return nil, err
	}
	if err := validateApp(app.CatalogApp); err != nil { // with the secret versions set
		return nil, invalid("app", err)
	}
	if err := checkAppUploads(ctx, tx, app.Tenant, app.Shared, app.Sources); err != nil {
		return nil, err
	}
	p.rootRisk = api.RootRisk(app.CatalogApp)
	seen := map[int64]bool{}
	for i, e := range d.Entries {
		field := fmt.Sprintf("entries.%d", i)
		switch {
		case seen[e.CatalogID]:
			return nil, invalid(field, errors.New("each catalog once"))
		case e.Mode != api.AppAvailable && e.Mode != api.AppRequired && e.Mode != api.AppOnRequest:
			return nil, invalid(field+".mode", errors.New("mode: available, required or request"))
		case p.rootRisk && e.Mode == api.AppOnRequest:
			return nil, invalid(field+".mode", errRootRiskRequest)
		}
		seen[e.CatalogID] = true
		cond, args := sharedCond(sess, "c", 1)
		list, err := loadCatalogs(ctx, tx, `WHERE c.id=$1 AND `+cond, append([]any{e.CatalogID}, args...)...)
		if err != nil {
			return nil, err
		}
		if len(list) == 0 {
			return nil, invalid(field, errCatalogNotFound)
		}
		c := list[0]
		switch {
		case sess.Tenant != 0 && c.Tenant != sess.Tenant:
			return nil, invalid(field, errCatalogGlobal)
		case c.Tenant != app.Tenant && (app.Tenant != defaultTenant || !app.Shared):
			return nil, invalid(field, errCatalogApps)
		case c.Shared && !app.Shared:
			return nil, invalid(field, errCatalogSharedApps)
		case c.Targets.userLevel() && p.rootRisk:
			return nil, invalid(field, errRootRiskUsers)
		case c.Targets.userLevel() && !slices.ContainsFunc(app.Sources, func(s api.AppSource) bool { return s.Kind == api.AppKindFlatpak }):
			return nil, invalid(field, errCatalogUserFlatpak)
		}
		p.entries = append(p.entries, installEntry{CatalogID: c.ID, Mode: e.Mode, UpdatedAt: c.UpdatedAt})
		p.catalogs = append(p.catalogs, c)
	}
	if !isNew { // the draft is the app's full set of entries: what it leaves out goes
		if err := planOmitted(ctx, tx, sess, p, seen); err != nil {
			return nil, err
		}
	}
	if p.single, err = singleAdminApplies(ctx, tx, sess, app.Tenant); err != nil {
		return nil, err
	}
	p.single = p.single && (p.rootRisk || p.storedRisk)
	p.need = (p.rootRisk || p.storedRisk) && !p.single
	if !p.need {
		four, err := s.fourEyesApp(ctx, tx, app.CatalogApp, sess.Role)
		if err != nil {
			return nil, err
		}
		p.need = four || s.settings().FourEyes && slices.ContainsFunc(p.entries, func(e installEntry) bool { return e.Mode == api.AppRequired })
	}
	return p, nil
}

// planOmitted handles the stored entries of the app that the draft leaves
// out. In a catalog sess may edit (as visibleCatalog) the entry is removed;
// a software manager removing a Required root risk entry needs a second
// person already (storedRisk). Any other entry stays and is listed as kept,
// so the approval shows and binds every catalog the app stays in.
func planOmitted(ctx context.Context, tx pgx.Tx, sess session, p *installerPlan, seen map[int64]bool) error {
	rows, err := tx.Query(ctx, `SELECT catalog_id, mode FROM catalog_entries WHERE app=$1 ORDER BY catalog_id`, p.app.ID)
	if err != nil {
		return err
	}
	var omitted []installEntry
	for rows.Next() {
		var e installEntry
		if err := rows.Scan(&e.CatalogID, &e.Mode); err != nil {
			rows.Close()
			return err
		}
		if !seen[e.CatalogID] {
			omitted = append(omitted, e)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, e := range omitted {
		list, err := loadCatalogs(ctx, tx, `WHERE c.id=$1`, e.CatalogID)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			continue
		}
		c := list[0]
		e.UpdatedAt = c.UpdatedAt
		if (sess.Tenant == 0 || c.Tenant == sess.Tenant) && (!c.Shared || sess.Role == api.RoleAdmin) && softwareTenant(sess, c.Tenant) == nil {
			p.removed, p.removedCats = append(p.removed, e), append(p.removedCats, c)
		} else {
			p.entries, p.catalogs = append(p.entries, e), append(p.catalogs, c)
		}
	}
	return nil
}

// withSecretVersions is a with every SecretRef version at least 1: a draft
// leaves them to the server (sealDraftSecrets).
func withSecretVersions(a api.CatalogApp) api.CatalogApp {
	a.Sources = slices.Clone(a.Sources)
	for i := range a.Sources {
		refs := slices.Clone(a.Sources[i].Secrets)
		for j := range refs {
			refs[j].Version = max(refs[j].Version, 1)
		}
		a.Sources[i].Secrets = refs
	}
	return a
}

// draftField names the field and step of a validation error of app.
func draftField(a api.CatalogApp) (string, string) {
	a = withSecretVersions(a)
	b := a
	b.Sources = []api.AppSource{{Kind: api.AppKindFlatpak, Flatpak: "org.limdm.Check"}}
	if validateApp(b) != nil {
		return "app", api.StepName
	}
	for i, src := range a.Sources {
		bare := src
		bare.Check, bare.Pre, bare.Post, bare.Uninstall, bare.Params, bare.Secrets, bare.AllowReboot = nil, nil, nil, nil, nil, nil, false
		b.Sources = []api.AppSource{bare}
		if validateApp(b) != nil {
			return fmt.Sprintf("app.sources.%d", i), api.StepSource
		}
		for _, phase := range []string{api.HookCheck, api.HookPre, api.HookPost, api.HookUninstall} {
			one := bare
			switch phase {
			case api.HookCheck:
				one.Check = src.Check
			case api.HookPre:
				one.Pre = src.Pre
			case api.HookPost:
				one.Post = src.Post
			case api.HookUninstall:
				one.Uninstall = src.Uninstall
			}
			b.Sources = []api.AppSource{one}
			if one.HookOf(phase) != nil && validateApp(b) != nil {
				return fmt.Sprintf("app.sources.%d.%s.body", i, phase), api.StepHooks
			}
		}
		b.Sources = []api.AppSource{src}
		if validateApp(b) != nil {
			return fmt.Sprintf("app.sources.%d.params", i), api.StepHooks
		}
	}
	return "app", api.StepSource
}

// stepOf is the stepper step a field of a draft belongs to.
func stepOf(field string) string {
	switch {
	case field == "app" || field == "app.name" || field == "app.id":
		return api.StepName
	case strings.HasPrefix(field, "entries"):
		return api.StepTargets
	case strings.HasSuffix(field, ".params"), strings.HasSuffix(field, ".secrets"), field == "secret_values",
		strings.Contains(field, ".check."), strings.Contains(field, ".pre."), strings.Contains(field, ".post."), strings.Contains(field, ".uninstall."):
		return api.StepHooks
	case strings.HasPrefix(field, "app.sources"):
		return api.StepSource
	}
	return api.StepReview
}

var secretNameRe = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|cred|auth)`)

// secretLooking reports a param name that looks like it holds a secret (C9).
func secretLooking(name string) bool { return secretNameRe.MatchString(name) }

// fourEyesApp is appNeedsApproval without the root risk rule: what four
// eyes (when on) asks of any app.
func (s *Server) fourEyesApp(ctx context.Context, q querier, a api.CatalogApp, role string) (bool, error) {
	b := a
	b.Sources = slices.Clone(a.Sources)
	for i := range b.Sources {
		b.Sources[i].Kind, b.Sources[i].Uploads, b.Sources[i].Install = api.AppKindPackage, nil, nil
		b.Sources[i].Check, b.Sources[i].Pre, b.Sources[i].Post, b.Sources[i].Uninstall = nil, nil, nil, nil
	}
	return s.appNeedsApproval(ctx, q, b, role)
}

// saveInstaller stores a draft as sess, or files it for approval.
func (s *Server) saveInstaller(ctx context.Context, sess session, d api.InstallerDraft, isNew bool) (api.InstallerSaved, error) {
	var out api.InstallerSaved
	var p *installerPlan
	var pending *installApproval
	tenant := cmpOr(sess.Tenant, defaultTenant)
	if !isNew {
		_ = s.db.QueryRow(ctx, `SELECT tenant_id FROM catalog_apps WHERE slug=$1`, d.App.ID).Scan(&tenant)
	}
	err := s.auditActionFn(withAuditTenant(ctx, tenant), func(tx pgx.Tx) (string, string, string, string, error) {
		var err error
		if p, err = s.planInstaller(ctx, tx, sess, d, isNew); err != nil {
			return "", "", "", "", err
		}
		out.ID = p.app.ID
		if p.need {
			pending = &installApproval{App: p.app, New: isNew, Hash: appHash(p.app), Base: p.base, Entries: p.entries, Removed: p.removed, Tenant: p.app.Tenant,
				Global: !sess.TenantOnly(), Sealed: p.sealed, Note: d.Reason, Icon: p.icon, NoIcon: p.noIcon}
			for n := range p.sealed {
				pending.Secrets = append(pending.Secrets, n)
			}
			slices.Sort(pending.Secrets)
			return "", "", "", "", nil // filed below, outside this transaction
		}
		p.app.secretBy = sess.Email
		if err := s.applyInstaller(ctx, tx, sess, p); err != nil {
			return "", "", "", "", err
		}
		out.Applied, out.SingleAdminRisk = true, p.single
		return sess.Email, "catalog.save", p.app.ID, installDetail(p.app, p.entries, p.removed, p.sealed, ""), nil
	})
	if err != nil || pending == nil {
		return out, err
	}
	out.ApprovalID, err = s.requestApproval(ctx, approvalSession(sess, pending.Tenant), installAction, pending.App.ID, *pending, d.Reason)
	return out, err
}

// applyInstaller writes a planned installer: the app (with new secret
// values) and its entries, each signed; under the single admin risk with
// its own audit entry.
func (s *Server) applyInstaller(ctx context.Context, tx pgx.Tx, sess session, p *installerPlan) error {
	if err := s.writeCatalogAppWith(ctx, tx, p.app, p.isNew, p.sealed); err != nil {
		return err
	}
	if err := setCatalogIcon(ctx, tx, p.app.ID, p.icon, p.noIcon); err != nil {
		return err
	}
	for i, e := range p.entries {
		c := p.catalogs[i]
		in, changed := catalogWith(&c, p.app.ID, e.Mode, false)
		if !changed { // the app is there already: set its mode
			for j := range in.Entries {
				if in.Entries[j].App == p.app.ID {
					changed = in.Entries[j].Mode != e.Mode
					in.Entries[j].Mode = e.Mode
				}
			}
		}
		if !changed {
			continue
		}
		if err := checkEntries(ctx, tx, c.Tenant, c.Shared, c.Targets, []string{p.app.ID}); err != nil {
			return err
		}
		if err := rootRiskEntries(ctx, tx, c.Targets, in.Entries); err != nil {
			return err
		}
		if _, err := s.writeCatalog(ctx, tx, c.ID, c.Tenant, in); err != nil {
			return err
		}
	}
	for _, c := range p.removedCats {
		in := catalogInput{Tenant: c.Tenant, Name: c.Name, Description: c.Description, Shared: c.Shared, Targets: c.Targets}
		for _, e := range c.Entries {
			if e.App != p.app.ID {
				in.Entries = append(in.Entries, catalogEntry{App: e.App, Mode: e.Mode})
			}
		}
		if _, err := s.writeCatalog(ctx, tx, c.ID, c.Tenant, in); err != nil {
			return err
		}
	}
	if p.single {
		return s.auditSingleAdmin(ctx, tx, sess, p.app.Tenant, p.app.ID, []string{p.app.ID})
	}
	return nil
}

// auditSingleAdmin records a root risk change applied without a second
// admin under the tenant's accepted risk, with the SHA-256 of each root
// risk app of apps as stored now and the reason the risk was accepted.
func (s *Server) auditSingleAdmin(ctx context.Context, tx pgx.Tx, sess session, tenant int64, target string, apps []string) error {
	var reason, by string
	if err := tx.QueryRow(ctx, `SELECT single_admin_risk_reason, single_admin_risk_by FROM tenants WHERE id=$1`, tenant).Scan(&reason, &by); err != nil {
		return err
	}
	rows, err := s.catalogApps(ctx, tx, `WHERE slug = ANY($1)`, apps)
	if err != nil {
		return err
	}
	var hashes []string
	for _, a := range rows {
		if api.RootRisk(a.CatalogApp) {
			hashes = append(hashes, a.ID+":"+appHash(a))
		}
	}
	return audit(withAuditTenant(ctx, tenant), tx, sess.Email, "catalog.single_admin_apply", target,
		fmt.Sprintf("sha256=%s risk accepted by %s: %s", strings.Join(hashes, ","), by, truncate(reason, 500)))
}

// installDetail is the audit detail of an installer save: hash, entries
// and the names of new secret values first, the sources last, so a long
// hook cuts the sources, never the hash (secret values never; their names
// and versions are in the sources).
func installDetail(app catalogRow, entries, removed []installEntry, sealed map[string]string, note string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "sha256=%s entries=", appHash(app))
	for i, e := range entries {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d:%s", e.CatalogID, e.Mode)
	}
	if len(removed) > 0 {
		b.WriteString(" removed=")
		for i, e := range removed {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%d", e.CatalogID)
		}
	}
	names := make([]string, 0, len(sealed))
	for n := range sealed {
		names = append(names, n)
	}
	slices.Sort(names)
	src, _ := json.Marshal(app.Sources)
	fmt.Fprintf(&b, " secrets=%s%s sources=", strings.Join(names, ","), note)
	b.Write(src)
	return truncate(b.String(), 4000)
}

// applyInstallApproval writes an approved installer request, unless the
// app or a catalog changed since it was filed (S3).
func (s *Server) applyInstallApproval(ctx context.Context, tx pgx.Tx, a approval, approver string) error {
	var c installApproval
	if err := json.Unmarshal(a.Payload, &c); err != nil {
		return err
	}
	if err := validateApp(c.App.CatalogApp); err != nil {
		return errApproval(err.Error())
	}
	if appHash(c.App) != c.Hash {
		return errApproval("the request does not match its hash; reject it")
	}
	p := &installerPlan{app: c.App, isNew: c.New, sealed: c.Sealed, entries: c.Entries, rootRisk: api.RootRisk(c.App.CatalogApp), icon: c.Icon, noIcon: c.NoIcon}
	p.app.secretBy = a.RequestedBy
	if !c.New {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM catalog_apps WHERE slug=$1 FOR UPDATE`, c.App.ID); err != nil {
			return err
		}
		stored, err := s.catalogApps(ctx, tx, `WHERE slug=$1`, c.App.ID)
		if err != nil {
			return err
		}
		if len(stored) == 0 {
			return errApproval("the app was deleted meanwhile")
		}
		if appHash(stored[0]) != c.Base {
			return errApproval("the app changed since the request; reject it and file it again")
		}
		if err := checkAppChange(ctx, tx, c.App); err != nil {
			return approvalErr(err)
		}
	}
	listed := make([]int64, 0, len(c.Entries)+len(c.Removed))
	for i, e := range slices.Concat(c.Entries, c.Removed) {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM catalogs WHERE id=$1 FOR UPDATE`, e.CatalogID); err != nil {
			return err
		}
		list, err := loadCatalogs(ctx, tx, `WHERE c.id=$1`, e.CatalogID)
		if err != nil {
			return err
		}
		if len(list) == 0 || !list[0].UpdatedAt.Equal(e.UpdatedAt) {
			return errApproval("a catalog of the request changed since; reject it and file it again")
		}
		if i < len(c.Entries) {
			p.catalogs = append(p.catalogs, list[0])
		} else {
			p.removed, p.removedCats = append(p.removed, e), append(p.removedCats, list[0])
		}
		listed = append(listed, e.CatalogID)
	}
	// the request binds every catalog of the app: one it does not list
	// would keep the app with the new definition unseen by the approver
	var unlisted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_entries WHERE app=$1 AND NOT catalog_id = ANY($2))`, c.App.ID, listed).Scan(&unlisted); err != nil {
		return err
	}
	if unlisted {
		return errApproval("a catalog of the request changed since; reject it and file it again")
	}
	sess := session{Email: a.RequestedBy, Tenant: c.Tenant}
	if c.Global {
		sess.Tenant = 0
	}
	note := fmt.Sprintf(" (approval #%d by %s)", a.ID, approver)
	if err := s.applyInstaller(ctx, tx, sess, p); err != nil {
		if errors.Is(err, errAppExists) {
			return errApproval("the app exists already or was deleted meanwhile")
		}
		return approvalErr(err)
	}
	return audit(withAuditTenant(ctx, c.Tenant), tx, a.RequestedBy, "catalog.save", c.App.ID, installDetail(c.App, c.Entries, c.Removed, c.Sealed, c.Note+note))
}

// approvalErr shows a refusal of a shared check to the deciding admin.
func approvalErr(err error) error {
	var ue *userError
	var fe *fieldError
	switch {
	case errors.As(err, &ue):
		return errApproval(ue.Msg)
	case errors.As(err, &fe):
		return errApproval(fe.Msg)
	}
	return err
}

// ---- console API ----

func (s *Server) apiInstallerSave(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var d api.InstallerDraft
	if !decodeJSON(w, r, &d) {
		return
	}
	isNew := r.Method == http.MethodPost
	if !isNew {
		d.App.ID = r.PathValue("id")
	}
	out, err := s.saveInstaller(r.Context(), c.sess(), d, isNew)
	switch {
	case errors.Is(err, errAppExists) && isNew:
		problem(w, http.StatusConflict, "An app with this ID exists already.")
	case errors.Is(err, errAppExists):
		problem(w, http.StatusNotFound, "Unknown app.")
	case err != nil:
		s.apiFail(w, err)
	case !out.Applied:
		writeJSONStatus(w, http.StatusAccepted, out)
	default:
		writeJSON(w, out)
	}
}

// apiInstallerPreview is the dry run of a save: errors with the first
// invalid step, the family matrix and counts of the caller's tenant.
func (s *Server) apiInstallerPreview(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var d api.InstallerDraft
	if !decodeJSON(w, r, &d) {
		return
	}
	out, err := s.previewInstaller(r.Context(), c.sess(), d)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	if lang := w.Header().Get("Content-Language"); lang != "" && lang != "en" { // as problemCode
		for k, v := range out.Errors {
			out.Errors[k] = friendlyError(lang, v).Text
		}
	}
	writeJSON(w, out)
}

func (s *Server) previewInstaller(ctx context.Context, sess session, d api.InstallerDraft) (api.InstallerPreview, error) {
	out := api.InstallerPreview{Families: []api.FamilyFit{}}
	// read write, as planInstaller locks rows (FOR UPDATE, FOR SHARE); never committed
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var isNew bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM catalog_apps WHERE slug=$1)`, strings.TrimSpace(d.App.ID)).Scan(&isNew); err != nil {
		return out, err
	}
	app := installerApp(d).CatalogApp
	out.RootRisk = api.RootRisk(app)
	// the tenant and shared refusals come before the draft checks: a draft
	// failing early in planInstaller must not count devices or show secret
	// state of a tenant the caller may not reach
	var p *installerPlan
	err = previewScope(sess, d)
	if err == nil {
		p, err = s.planInstaller(ctx, tx, sess, d, isNew)
	}
	var fe *fieldError
	var ue *userError
	switch {
	case errors.As(err, &fe):
		out.Errors = map[string]string{fe.Field: fe.Msg}
		out.FirstInvalidStep = stepOf(fe.Field)
		if fe.Field == "app" { // name or id, or a source the field search did not narrow
			_, out.FirstInvalidStep = draftField(app)
		}
	case errors.Is(err, errAppExists): // the ID is taken by an app the caller does not see: a new app needs another
		out.Errors, out.FirstInvalidStep = map[string]string{"app.id": "An app with this ID exists already."}, api.StepName
	case errors.As(err, &ue):
		out.Errors, out.FirstInvalidStep = map[string]string{"app": ue.Msg}, api.StepReview
	case err != nil:
		return out, err
	default:
		out.NeedsApproval, out.SingleAdminRisk = p.need, p.single
	}
	// a tenant, shared or ID refusal: no device counts and no secret state
	// of an app the caller may not reach
	for _, e := range []error{errSoftwareTenant, errAppShared, errAppGlobal, errAppTenant, errAppExists} {
		if errors.Is(err, e) {
			return out, nil
		}
	}
	var cats []int64
	for _, e := range d.Entries {
		cats = append(cats, e.CatalogID)
	}
	// the devices that may get the app: its tenant's, every tenant's when shared
	tenant, shared := cmpOr(cmpOr(sess.Tenant, d.App.Tenant), defaultTenant), d.App.Shared
	if p != nil {
		tenant, shared = p.app.Tenant, p.app.Shared
	}
	if sess.Role == api.RoleSoftware && !sess.TenantOnly() { // reads as catalogAPI binds a GET: the default tenant only
		sess.Tenant, sess.Super = defaultTenant, false
	}
	if err := s.previewTargets(ctx, tx, sess, app, tenant, shared, cats, &out); err != nil {
		return out, err
	}
	out.Warnings = lintApp(app, out.Families)
	if !isNew {
		if out.Secrets, err = secretStatus(ctx, tx, sess, app.ID); err != nil {
			return out, err
		}
	}
	return out, nil
}

// previewScope is the tenant and shared part of planInstaller on the
// draft as sent, checked before anything else of it.
func previewScope(sess session, d api.InstallerDraft) error {
	if t := d.App.Tenant; t != 0 {
		if sess.Tenant != 0 && t != sess.Tenant {
			return errAppTenant
		}
		if err := softwareTenant(sess, t); err != nil {
			return err
		}
	}
	if (d.Shared || d.App.Shared) && (sess.Role != api.RoleAdmin || sess.TenantOnly()) {
		return errAppShared
	}
	return nil
}

// previewDevice is what the preview reads of a device of the tenant.
type previewDevice struct {
	ID, Agent, OSID, OSLike, Arch, Libc string
	Tags                                []string
	Blueprint                           *int64
	ImageBased, Scripts                 bool
}

// previewTargets counts the devices of the app's tenant (every tenant's
// for a shared app) that the caller sees: per family all of them
// (FamilyFit.Devices), and those the catalogs reach (out.Targets: the
// ones that get the app). ponytail: blueprint targets match the device's own
// blueprint and its parents; a blueprint from a directory group mapping is
// not counted (resolveCatalogs is per device, too slow for a whole fleet).
func (s *Server) previewTargets(ctx context.Context, tx pgx.Tx, sess session, app api.CatalogApp, tenant int64, shared bool, cats []int64, out *api.InstallerPreview) error {
	cond, args := sharedCond(sess, "c", 1)
	catalogs, err := loadCatalogs(ctx, tx, `WHERE c.id = ANY($1) AND `+cond, append([]any{cats}, args...)...)
	if err != nil {
		return err
	}
	parents := map[int64]*int64{}
	var def int64
	rows, err := tx.Query(ctx, `SELECT id, parent_id FROM blueprints`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var parent *int64
		if err := rows.Scan(&id, &parent); err != nil {
			rows.Close()
			return err
		}
		parents[id] = parent
	}
	rows.Close()
	_ = tx.QueryRow(ctx, `SELECT id FROM blueprints WHERE name='default' AND tenant_id=1`).Scan(&def)
	tcond, targs := tenantCond(sess, "tenant_id", 2)
	rows, err = tx.Query(ctx, `SELECT id, agent_version, coalesce(inventory->>'os_id', ''), coalesce(inventory->>'os_like', ''),
		coalesce(inventory->>'arch', ''), coalesce(inventory->>'libc', ''), tags, blueprint_id, coalesce((inventory->>'image_based')::boolean, false),
		coalesce((inventory->>'allow_scripts')::boolean, false) FROM devices WHERE NOT retired AND (tenant_id = $1 OR $2) AND `+tcond,
		append([]any{tenant, shared}, targs...)...)
	if err != nil {
		return err
	}
	devices, err := pgx.CollectRows(rows, pgx.RowToStructByPos[previewDevice])
	if err != nil {
		return err
	}
	needV2 := appNeedsV2(app)
	fits := map[string]*api.FamilyFit{}
	for _, f := range api.Families {
		fit := familyOffer(app, f)
		fits[f] = &fit
	}
	// per family: targeted devices, those that can take the app, and why
	// the last one could not
	targeted, taking, why := map[string]int{}, map[string]int{}, map[string]string{}
	for _, dv := range devices {
		family := deviceFamily(dv.OSID, dv.OSLike)
		fit := fits[family]
		if fit != nil {
			fit.Devices++
		}
		bp := def
		if dv.Blueprint != nil {
			bp = *dv.Blueprint
		}
		var chain []int64
		for cur := &bp; cur != nil && len(chain) < 11; cur = parents[*cur] {
			chain = append(chain, *cur)
		}
		if !slices.ContainsFunc(catalogs, func(c softwareCatalog) bool {
			t := c.Targets
			return t.AllDevices || slices.Contains(t.Devices, dv.ID) || slices.ContainsFunc(t.Tags, func(x string) bool { return slices.Contains(dv.Tags, x) }) ||
				slices.ContainsFunc(t.Blueprints, func(b int64) bool { return slices.Contains(chain, b) })
		}) {
			continue
		}
		old := needV2 && !versionAtLeast(dv.Agent, api.CatalogV2Since)
		if old {
			out.AgentTooOld++
		}
		noScripts := out.RootRisk && !dv.Scripts
		if noScripts {
			out.TargetsWithoutScripts++
		}
		if fit == nil || !fit.Offered { // the family gets nothing (familyOffer)
			continue
		}
		targeted[family]++
		switch {
		case old:
			why[family] = api.FitAgentOld
		case dv.ImageBased && !slices.ContainsFunc(app.Sources, func(s api.AppSource) bool { return s.Kind == api.AppKindFlatpak }):
			why[family] = api.FitImageBased
		case !archFits(app, family, dv.Arch, dv.Libc):
			why[family] = api.FitArch
		default:
			taking[family]++
			if !noScripts {
				out.Targets++
			}
		}
	}
	for _, f := range api.Families {
		fit := fits[f]
		if targeted[f] > 0 && taking[f] == 0 { // no targeted device of the family can take it
			fit.Offered, fit.Reason = false, why[f]
		}
		out.Families = append(out.Families, *fit)
	}
	return nil
}

// familyOffer is whether a family gets the app at all, without devices.
func familyOffer(app api.CatalogApp, family string) api.FamilyFit {
	fit := api.FamilyFit{Family: family}
	reason := api.FitNoName
	for _, s := range app.Sources {
		switch s.Kind {
		case api.AppKindFlatpak, api.AppKindScript:
			fit.Offered = true
		case api.AppKindPackage:
			if len(s.Packages) > 0 {
				fit.Offered = fit.Offered || strings.TrimSpace(s.Packages[family]) != ""
			} else if family == "debian" { // legacy fallback (C6)
				fit.Offered = fit.Offered || s.Debian != ""
			} else {
				fit.Offered = fit.Offered || s.Fedora != ""
			}
		case api.AppKindUpload:
			reason = api.FitNoUpload
			fit.Offered = fit.Offered || slices.ContainsFunc(s.Uploads, func(u api.ArtifactRef) bool { return uploadFamily(u, family) })
		}
	}
	if !fit.Offered {
		fit.Reason = reason
	}
	return fit
}

// uploadFamily reports whether an upload installs on family.
func uploadFamily(u api.ArtifactRef, family string) bool {
	if len(u.Families) > 0 {
		return slices.Contains(u.Families, family)
	}
	return slices.Contains(api.UploadKindFamilies(u.Kind), family)
}

// archFits reports whether the app offers family something for a device
// of arch and libc (glibc, musl, "" unknown): any source but uploads, or
// an upload of "any" or of that arch built for that libc, as the agent
// decides it (fitRefs): <arch>-musl on musl only, a plain xbps on glibc only.
func archFits(app api.CatalogApp, family, arch, libc string) bool {
	for _, s := range app.Sources {
		if s.Kind != api.AppKindUpload {
			return true
		}
		if slices.ContainsFunc(s.Uploads, func(u api.ArtifactRef) bool {
			base, musl := strings.CutSuffix(u.Arch, "-musl")
			return uploadFamily(u, family) && (u.Arch == "any" || arch == "" ||
				base == arch && (libc == "" || musl == (libc == "musl") || !musl && u.Kind != "xbps"))
		}) {
			return true
		}
	}
	return false
}

// deviceFamily is the package family of an inventory's os-release ID and
// ID_LIKE, as the agent decides it (familyOf in internal/agent/system.go).
func deviceFamily(id, like string) string {
	l := " " + id + " " + like + " "
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return strings.Contains(l, " "+n+" ") })
	}
	switch {
	case has("debian", "ubuntu"):
		return "debian"
	case has("suse", "opensuse", "sles"):
		return "suse"
	case has("fedora", "rhel", "centos"):
		return "fedora"
	case has("arch", "manjaro"):
		return "arch"
	case has("alpine"):
		return "alpine"
	case has("void"):
		return "void"
	}
	return ""
}

func versionAtLeast(v, min string) bool {
	core, _, _ := strings.Cut(strings.TrimPrefix(v, "v"), "-")
	return core != "" && api.CompareVersions(core, min) >= 0
}

var (
	lintSystemctlRe = regexp.MustCompile(`\bsystemctl\b`)
	lintEvalRe      = regexp.MustCompile(`(^|[^A-Za-z0-9_])eval\b|\bsh -c "\$`)
	lintRemoveRe    = regexp.MustCompile(`\b(remove|purge|del)\b|\s-R\b`)
	lintVarRe       = regexp.MustCompile(`\$\{?(PARAM_|LIMDM_)`)
)

// lintApp is the hints on the hook bodies (api.LintWarning); they never
// block a save.
func lintApp(app api.CatalogApp, fams []api.FamilyFit) []api.LintWarning {
	noSystemd := slices.ContainsFunc(fams, func(f api.FamilyFit) bool { return f.Offered && (f.Family == "alpine" || f.Family == "void") })
	var out []api.LintWarning
	for i, src := range app.Sources {
		for n := range src.Params {
			if secretLooking(n) {
				out = append(out, api.LintWarning{Field: fmt.Sprintf("app.sources.%d.params", i), Code: api.LintSecretName})
			}
		}
		for _, phase := range api.HookPhases {
			h := src.HookOf(phase)
			if h == nil {
				continue
			}
			field := fmt.Sprintf("app.sources.%d.%s.body", i, phase)
			for n, line := range strings.Split(h.Body, "\n") {
				add := func(code string) { out = append(out, api.LintWarning{Field: field, Line: n + 1, Code: code}) }
				if n == 0 && noSystemd && (strings.Contains(line, "bash") || strings.Contains(line, "python")) {
					add(api.LintInterpreter)
				}
				if strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				if noSystemd && lintSystemctlRe.MatchString(line) {
					add(api.LintSystemctl)
				}
				if lintEvalRe.MatchString(line) {
					add(api.LintEval)
				}
				if phase == api.HookUninstall && lintRemoveRe.MatchString(line) {
					add(api.LintRemove)
				}
				if unquotedVar(line) {
					add(api.LintUnquotedVar)
				}
			}
		}
	}
	return out
}

// unquotedVar reports a $PARAM_ or $LIMDM_ outside double quotes.
func unquotedVar(line string) bool {
	for _, m := range lintVarRe.FindAllStringIndex(line, -1) {
		quotes := 0
		for i := 0; i < m[0]; i++ {
			if line[i] == '"' && (i == 0 || line[i-1] != '\\') {
				quotes++
			}
		}
		if quotes%2 == 0 {
			return true
		}
	}
	return false
}

// appNeedsV2 reports an app agents before CatalogV2Since do not get (forAgent).
func appNeedsV2(a api.CatalogApp) bool { return uses049(a) }
