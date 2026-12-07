package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Four eyes approval for declarations that act like a script: with the
// setting on, saving or rolling back a library item of a root effective
// type, a catalog app that is required or adds a package repository, and an
// API token with the admin role become requests like a script command.
// What is approved is signed and written in the approver's transaction.

// rootTypes are the library item types that run code as root, change who
// is root, or decide what root trusts. com.limdm.files counts when a path
// needs allow_scripts on the device (api.SafeFilePath).
var rootTypes = map[string]bool{
	api.TypeScripts: true, api.TypeSudo: true, api.TypeLocalUsers: true, api.TypeRepositories: true,
	api.TypeLogin: true, api.TypeSSH: true, api.TypePolkit: true, api.TypeCertificates: true,
	api.TypeArtifacts: true, // installs uploaded packages as root
}

// itemNeedsApproval reports whether saving it needs a second admin.
func (s *Server) itemNeedsApproval(it api.LibraryItem) bool {
	if !s.settings().FourEyes {
		return false
	}
	if rootTypes[it.Type] {
		return true
	}
	if it.Type == api.TypeLogging { // custom roots widen what the agent reads as root and ships
		var l api.Logging
		return json.Unmarshal(it.Payload, &l) != nil || len(l.Roots) > 0
	}
	if it.Type == api.TypeFirewall { // a remove list deletes rules on every device that gets the item
		var f api.Firewall
		return json.Unmarshal(it.Payload, &f) != nil || len(f.Remove) > 0
	}
	if it.Type == api.TypeCustomChecks { // a query reads as root on every device and reports a bit per row condition
		var c struct {
			Checks []api.CustomCheck `json:"checks"`
		}
		return json.Unmarshal(it.Payload, &c) != nil || slices.ContainsFunc(c.Checks, func(c api.CustomCheck) bool { return c.Query != nil })
	}
	if it.Type != api.TypeFiles {
		return false
	}
	var p struct {
		Files []api.File `json:"files"`
	}
	if json.Unmarshal(it.Payload, &p) != nil {
		return true
	}
	for _, f := range p.Files {
		if !api.SafeFilePath(f.Path) {
			return true
		}
	}
	return false
}

// approvalPending is returned instead of saving: the change waits as request #n.
type approvalPending int64

func (p approvalPending) Error() string {
	return fmt.Sprintf("four eyes approval: request #%d waits for another administrator under Approvals", int64(p))
}

// pendingApproval reports the request ID when err is approvalPending.
func pendingApproval(err error) (int64, bool) {
	var p approvalPending
	if errors.As(err, &p) {
		return int64(p), true
	}
	return 0, false
}

// requester is the session a request is stored under for actor in ctx.
func requester(ctx context.Context, actor string) session {
	return session{Email: actor, Tenant: ctxTenant(ctx)}
}

// itemApproval is the payload of a library item request: the validated,
// sealed and compact item; the signature is made when it is approved.
type itemApproval struct {
	Item    api.LibraryItem `json:"item"`
	Action  string          `json:"action"` // library.save | library.rollback
	Note    string          `json:"note"`
	Restore bool            `json:"restore,omitempty"`
	Tenant  int64           `json:"tenant,omitempty"` // tenant the requester acted for, 0 global
	// the policy library entry the item comes from (policylib.go)
	Upstream *upstreamRef `json:"upstream,omitempty"`
}

func (s *Server) requestItemApproval(ctx context.Context, actor, action, note string, it api.LibraryItem, restore bool, up *upstreamRef) error {
	id, err := s.requestApproval(ctx, requester(ctx, actor), "library.save", it.Name,
		itemApproval{Item: it, Action: action, Note: note, Restore: restore, Tenant: ctxTenant(ctx), Upstream: up}, "")
	if err != nil {
		return err
	}
	return approvalPending(id)
}

// applyItemApproval writes an approved item in the approver's transaction.
func applyItemApproval(ctx context.Context, tx pgx.Tx, a approval, approver string) error {
	var c itemApproval
	if err := json.Unmarshal(a.Payload, &c); err != nil {
		return err
	}
	if err := c.Item.Validate(); err != nil { // the request waited in the database
		return errApproval(err.Error())
	}
	ictx := withTenant(ctx, c.Tenant)
	note := c.Note + fmt.Sprintf(" (approval #%d by %s)", a.ID, approver)
	if err := writeItem(ictx, tx, a.RequestedBy, note, &c.Item, c.Restore); err != nil {
		var ue *userError
		if errors.As(err, &ue) || isUnique(err) || errors.As(err, new(*fieldError)) {
			return errApproval(firstNonEmpty(errMessage(err), "the item cannot be saved"))
		}
		return err
	}
	if err := setUpstream(ictx, tx, "library_items", c.Item.ID, c.Upstream, c.Item.Payload); err != nil {
		return err
	}
	if c.Tenant == 0 { // a global request: file the entry under the tenant of the row it changed
		t, err := rowTenant(ictx, tx, "library_items", c.Item.ID)
		if err != nil {
			return err
		}
		ictx = withAuditTenant(ictx, t)
	}
	return audit(ictx, tx, a.RequestedBy, c.Action, c.Item.Name, itemDetail(c.Item, note)) // filed under the item's tenant
}

// errMessage is the user facing text of a userError or unique violation.
func errMessage(err error) string {
	_, msg := errStatus(err)
	return msg
}

// catalogApproval is the payload of a catalog app request (without an
// uploaded icon; Flathub icons are fetched again after the approval).
type catalogApproval struct {
	App        catalogRow `json:"app"`
	New        bool       `json:"new"`
	Icon       []byte     `json:"icon,omitempty"` // an uploaded PNG, validated
	RemoveIcon bool       `json:"remove_icon,omitempty"`
	Tenant     int64      `json:"tenant"`         // the app's
	Base       string     `json:"base,omitempty"` // appHash of the stored app when filed (0.49)
}

// hasRepos reports an app that adds a vendor repository.
func hasRepos(a api.CatalogApp) bool {
	return slices.ContainsFunc(a.Sources, func(s api.AppSource) bool { return len(s.Repos) > 0 })
}

// appNeedsApproval: saving a root risk app (api.RootRisk: uploads, scripts,
// any hook) waits for a second admin in every mode, also with four eyes off
// (S2). With four eyes on so does an app definition that adds a vendor
// repository, that a catalog holds as required (it installs as root without
// a user asking, and enabling it installs it everywhere), or that a pending
// catalog request names. A vendor repository of a software manager's
// change always waits: its packages install as root (role is the actor's).
func (s *Server) appNeedsApproval(ctx context.Context, q querier, a api.CatalogApp, role string) (bool, error) {
	if api.RootRisk(a) || role == api.RoleSoftware && hasRepos(a) {
		return true, nil
	}
	if !s.settings().FourEyes {
		return false, nil
	}
	if hasRepos(a) {
		return true, nil
	}
	// a pending catalog request binds the app: the approver decides on the
	// definition it shows (catalogAssignApproval.Apps), which must not change;
	// a request without that list (development builds) binds all its apps
	var required bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_entries WHERE app=$1 AND mode='required')
		OR EXISTS(SELECT 1 FROM approvals WHERE action='catalog.assign' AND status='pending'
			AND CASE WHEN jsonb_typeof(payload->'apps') = 'array' THEN payload->'apps' @> jsonb_build_array(jsonb_build_object('app', $1::text))
				ELSE payload->'catalog'->'entries' @> jsonb_build_array(jsonb_build_object('app', $1::text)) END)`, a.ID).Scan(&required)
	return required, err
}

var errRepoNameTaken = &userError{http.StatusConflict, "A vendor repository with this name but other settings exists already; agents name its files by the name. Use another name."}

// repoNameClash reports two vendor repositories that agents would write to
// the same files (limdm-app-<name>): one name, both Debian or both rpm
// (Fedora repositories apply on openSUSE too), and other settings.
func repoNameClash(a, b api.Repository) bool {
	if a.Name != b.Name || (a.Family == "debian") != (b.Family == "debian") {
		return false
	}
	a.Family, b.Family = "", ""
	return a != b
}

// checkRepoNames refuses vendor repositories of app whose files would
// overwrite each other's or another catalog app's on devices.
func checkRepoNames(ctx context.Context, tx pgx.Tx, app catalogRow) error {
	var own []api.Repository
	for _, src := range app.Sources {
		own = append(own, src.Repos...)
	}
	if len(own) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT r FROM catalog_apps a, jsonb_array_elements(a.sources) src, jsonb_array_elements(coalesce(src->'repos', '[]'::jsonb)) r
		WHERE a.slug <> $1`, app.ID)
	if err != nil {
		return err
	}
	others, err := pgx.CollectRows(rows, pgx.RowTo[api.Repository])
	if err != nil {
		return err
	}
	for i, r := range own {
		if slices.ContainsFunc(own[i+1:], func(o api.Repository) bool { return o.Name == r.Name && r.Family != "debian" && o.Family != "debian" }) ||
			slices.ContainsFunc(others, func(o api.Repository) bool { return repoNameClash(r, o) }) {
			return errRepoNameTaken
		}
	}
	return nil
}

// writeCatalogApp inserts or updates an app and signs its entries; entries
// that no longer verify are removed first (dropBrokenEntries). The tenant
// of an app never changes; shared only for tenant 1 (table check).
func (s *Server) writeCatalogApp(ctx context.Context, tx pgx.Tx, app catalogRow, isNew bool) error {
	return s.writeCatalogAppWith(ctx, tx, app, isNew, nil)
}

// writeCatalogAppWith is writeCatalogApp that also stores new secret
// values (name to sealed value, the version is the source's SecretRef):
// every upload the app names must be usable by its tenant
// (checkAppUploads) and every secret it names stored with that version.
func (s *Server) writeCatalogAppWith(ctx context.Context, tx pgx.Tx, app catalogRow, isNew bool, sealed map[string]string) error {
	if err := checkRepoNames(ctx, tx, app); err != nil {
		return err
	}
	if err := checkAppUploads(ctx, tx, app.Tenant, app.Shared, app.Sources); err != nil {
		return err
	}
	src, _ := json.Marshal(app.Sources)
	detect := append([]string{}, app.Detect...)
	if !isNew { // signing below must not sign entries written into the database
		if err := s.dropBrokenEntries(ctx, tx, app.ID); err != nil {
			return err
		}
	}
	var tag interface{ RowsAffected() int64 }
	var err error
	if isNew {
		// scope {0}: a server rolled back to 0.45 delivers it to no device
		tag, err = tx.Exec(ctx, `INSERT INTO catalog_apps(slug, name, summary, category, enabled, sources, detect, tenant_id, shared, scope)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'{0}') ON CONFLICT (slug) DO NOTHING`,
			app.ID, app.Name, app.Summary, app.Category, app.Enabled, src, detect, cmpOr(app.Tenant, defaultTenant), app.Shared)
	} else {
		tag, err = tx.Exec(ctx, `UPDATE catalog_apps SET name=$2, summary=$3, category=$4, enabled=$5, sources=$6, detect=$7, shared=$8,
			icon_tried=NULL, updated_at=now() WHERE slug=$1`,
			app.ID, app.Name, app.Summary, app.Category, app.Enabled, src, detect, app.Shared)
	}
	if err == nil && tag.RowsAffected() == 0 {
		err = errAppExists
	}
	if err != nil {
		return err
	}
	if err := writeSecrets(ctx, tx, app, sealed); err != nil {
		return err
	}
	return s.signCatalogApp(ctx, tx, app.ID)
}

func (s *Server) applyCatalogApproval(ctx context.Context, tx pgx.Tx, a approval, approver string) error {
	var c catalogApproval
	if err := json.Unmarshal(a.Payload, &c); err != nil {
		return err
	}
	if c.App.Mode != "" { // filed before catalogs: mode and scope moved there
		return errApproval("mode and scope moved to catalogs; submit the change again")
	}
	if err := validateApp(c.App.CatalogApp); err != nil {
		return errApproval(err.Error())
	}
	if !c.New {
		if err := checkAppChange(ctx, tx, c.App); err != nil {
			return approvalErr(err)
		}
		// the approver decides on a change of the app as it was then
		stored, err := s.catalogApps(ctx, tx, `WHERE slug=$1`, c.App.ID)
		if err != nil {
			return err
		}
		if c.Base != "" && (len(stored) == 0 || appHash(stored[0]) != c.Base) {
			return errApproval("the app changed since the request; reject it and file it again")
		}
	}
	if err := s.writeCatalogApp(ctx, tx, c.App, c.New); errors.Is(err, errAppExists) {
		return errApproval("the app exists already or was deleted meanwhile")
	} else if err != nil {
		return approvalErr(err)
	}
	if err := setCatalogIcon(ctx, tx, c.App.ID, c.Icon, c.RemoveIcon); err != nil {
		return err
	}
	return audit(withAuditTenant(ctx, c.Tenant), tx, a.RequestedBy, "catalog.save", c.App.ID, appDetail(c.App, fmt.Sprintf(" (approval #%d by %s)", a.ID, approver)))
}

// appDetail is the audit detail of a catalog app save: its hash, the note,
// then the sources (cut first when long).
func appDetail(app catalogRow, note string) string {
	src, _ := json.Marshal(app.Sources)
	return truncate("sha256="+appHash(app)+note+" sources="+string(src), 4000)
}

// tokenApproval is the payload of an admin API token request. The token is
// created when approved and shown once to the approving admin, who hands it
// over (like new administrator credentials).
type tokenApproval struct {
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	ReadOnly bool     `json:"read_only"`
	Days     int      `json:"days"`
	Scope    []string `json:"scope,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
	Tenant   *int64   `json:"tenant,omitempty"`
}

// insertToken creates a token and returns it with its prefix and id.
// insertToken stores a new token of createdBy whose secret goes to holder.
func insertToken(ctx context.Context, tx pgx.Tx, t tokenApproval, createdBy, holder string) (string, string, int64, error) {
	token := "lma_" + randToken(32)
	prefix := token[:12]
	var id int64
	err := tx.QueryRow(ctx, `INSERT INTO api_tokens(name, prefix, token_hash, role, read_only, created_by, expires_at, scope_tags, tenant_id, scopes, handed_to)
		VALUES ($1,$2,$3,$4,$5,$6, now() + make_interval(days => $7), $8, $9, $10, $11) RETURNING id`,
		t.Name, prefix, sha(token), t.Role, t.ReadOnly, createdBy, t.Days, append([]string{}, t.Scope...), t.Tenant, append([]string{}, t.Scopes...), holder).Scan(&id)
	return token, prefix, id, err
}

func applyTokenApproval(ctx context.Context, tx pgx.Tx, a approval, approver string) (string, error) {
	var t tokenApproval
	if err := json.Unmarshal(a.Payload, &t); err != nil {
		return "", err
	}
	token, prefix, _, err := insertToken(ctx, tx, t, a.RequestedBy, approver)
	if err != nil {
		return "", err
	}
	err = audit(ctx, tx, a.RequestedBy, "api_token.create", t.Name, fmt.Sprintf("role=%s read_only=%t days=%d prefix=%s scope_tags=%s scopes=%s (approval #%d by %s)",
		t.Role, t.ReadOnly, t.Days, prefix, strings.Join(t.Scope, ","), strings.Join(t.Scopes, ","), a.ID, approver))
	return "API token " + t.Name + ": " + token, err
}
