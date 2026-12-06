package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Multi tenancy (Mandanten): an MSP or a group of companies runs one server
// for several companies. Every device, enrollment token, library item,
// blueprint, risk exception and approval belongs to one tenant; tenant 1
// ("Default") owns everything from before tenants existed. Console users,
// API tokens and notification channels belong to one tenant or are global
// (tenant NULL): global admins are super admins.
//
// Isolation is deny by default on two levels: a session bound to a tenant
// reaches only the routes in tenantRoutes (every other route answers 403),
// and those handlers filter by tenant through scopeCond (devices, the same
// central filter as the device scopes) or tenantCond and tenantOwns (the
// other tables).

const defaultTenant int64 = 1

type tenantKey struct{}

// withTenant records the tenant a request acts for (audit entries, new objects).
func withTenant(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, tenantKey{}, id)
}

// ctxTenant is the tenant a request acts for, 0 for global requests.
func ctxTenant(ctx context.Context) int64 {
	id, _ := ctx.Value(tenantKey{}).(int64)
	return id
}

type auditTenantKey struct{}

// withAuditTenant files the audit entries of a global request under the
// tenant whose object it changes. Unlike withTenant it grants and filters
// nothing: the request keeps acting for the whole installation.
func withAuditTenant(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, auditTenantKey{}, id)
}

// entryTenant is the tenant audit entries of a request belong to before any
// lookup: the tenant it acts for, else the one withAuditTenant named.
func entryTenant(ctx context.Context) int64 {
	if t := ctxTenant(ctx); t != 0 {
		return t
	}
	id, _ := ctx.Value(auditTenantKey{}).(int64)
	return id
}

// ownerTenant is the tenant new objects of a request belong to: its tenant,
// or the default tenant for global requests.
func ownerTenant(ctx context.Context) int64 {
	if id := ctxTenant(ctx); id != 0 {
		return id
	}
	return defaultTenant
}

// tenantCond limits rows to the tenant of sess (col is the tenant column),
// with its argument numbered after n existing ones.
func tenantCond(sess session, col string, n int) (string, []any) {
	if sess.Tenant == 0 {
		return "TRUE", nil
	}
	return col + " = $" + strconv.Itoa(n+1), []any{sess.Tenant}
}

// sharedCond is tenantCond plus the rows of the default tenant marked
// shared (library items, blueprints): readable by every tenant, never
// writable by one.
func sharedCond(sess session, alias string, n int) (string, []any) {
	if sess.Tenant == 0 {
		return "TRUE", nil
	}
	return fmt.Sprintf("(%[1]s.tenant_id = $%[2]d OR %[1]s.tenant_id = 1 AND %[1]s.shared)", alias, n+1), []any{sess.Tenant}
}

// tenantTables are the tables tenantOwns may look into, with their key column.
var tenantTables = map[string]string{
	"library_items": "id", "blueprints": "id", "risk_exceptions": "id", "approvals": "id",
	"notification_channels": "id", "api_tokens": "id", "enroll_tokens": "token_hash", "devices": "id",
}

// tenantOwns reports whether the row of table with the key id belongs to
// the tenant of sess; with shared, shared rows of the default tenant count
// too (read only use). Global sessions own every row. Unknown rows are
// not owned, so callers answer 404 either way.
func (s *Server) tenantOwns(ctx context.Context, sess session, table string, id any, shared bool) bool {
	if sess.Tenant == 0 {
		return true
	}
	key, ok := tenantTables[table]
	if !ok {
		return false
	}
	q := `SELECT EXISTS(SELECT 1 FROM ` + table + ` t WHERE t.` + key + `=$1 AND (t.tenant_id=$2`
	if shared {
		q += ` OR t.tenant_id=1 AND t.shared`
	}
	var owned bool
	err := s.db.QueryRow(ctx, q+`))`, id, sess.Tenant).Scan(&owned)
	if err != nil || !owned {
		return false
	}
	if !shared && sess.Tenant == defaultTenant { // for a change: never what other tenants receive
		wide, err := defaultWide(ctx, s.db, table, id)
		return err == nil && !wide
	}
	return true
}

// wideBlueprintsSQL selects the blueprints of the default tenant that other
// tenants receive: "default", the shared ones and every ancestor of those
// and of other tenants' blueprints.
const wideBlueprintsSQL = `WITH RECURSIVE wide(id) AS (
	SELECT id FROM blueprints WHERE tenant_id <> 1 OR shared OR name = 'default'
	UNION SELECT b.parent_id FROM blueprints b JOIN wide w ON b.id = w.id WHERE b.parent_id IS NOT NULL)
	SELECT w.id FROM wide w JOIN blueprints b ON b.id = w.id WHERE b.tenant_id = 1`

// wideRows lists the rows of table (blueprints or library_items) of the
// default tenant that other tenants receive: the wide blueprints, the
// shared items and the items those blueprints name. They are installation
// wide configuration, kept in the view of all tenants only.
func wideRows(ctx context.Context, q rowQuerier, table string) ([]int64, error) {
	var ids []int64
	if table == "blueprints" {
		err := q.QueryRow(ctx, `SELECT coalesce(array_agg(id), '{}') FROM (`+wideBlueprintsSQL+`) x`).Scan(&ids)
		return ids, err
	}
	var raw []byte
	if err := q.QueryRow(ctx, `SELECT coalesce((SELECT array_agg(id) FROM library_items WHERE tenant_id = 1 AND shared), '{}'),
		coalesce((SELECT jsonb_agg(tree) FROM blueprints WHERE id IN (`+wideBlueprintsSQL+`)), '[]')`).Scan(&ids, &raw); err != nil {
		return nil, err
	}
	var trees [][]api.Node
	if err := json.Unmarshal(raw, &trees); err != nil {
		return nil, err
	}
	for _, t := range trees {
		ids = treeItems(t, ids)
	}
	return ids, nil
}

// defaultWide reports whether row id of table is one of wideRows.
func defaultWide(ctx context.Context, q rowQuerier, table string, id any) (bool, error) {
	if table != "blueprints" && table != "library_items" {
		return false, nil
	}
	n, _ := id.(int64)
	ids, err := wideRows(ctx, q, table)
	return slices.Contains(ids, n), err
}

// errWide refuses a request bound to a tenant that would change wideRows.
var errWide = &userError{http.StatusForbidden, "only the all tenants view changes what other tenants receive"}

// loadTenant sets the tenant of a session on every request: tenant accounts
// get their tenant (a disabled tenant ends the session), global accounts are
// super admins and keep the tenant they switched to while it is active.
// sess.Role must already be the current role.
func (s *Server) loadTenant(ctx context.Context, sess *session) error {
	q, key := `SELECT tenant_id, from_group FROM console_users WHERE email=$1`, sess.Email
	if name, ok := strings.CutPrefix(sess.Email, localPrefix); ok {
		q, key = `SELECT tenant_id, false FROM local_admins WHERE name=$1`, name
	}
	var t *int64
	var fromGroup bool
	if err := s.db.QueryRow(ctx, q, key).Scan(&t, &fromGroup); err != nil {
		return err
	}
	// A group account created as admin has no tenant; once its derived role
	// drops below admin it must not stay a global helpdesk or auditor, so it
	// acts in the default tenant like a group account created that way.
	if t == nil && fromGroup && s.cfg.MultiTenant && sess.Role != "admin" {
		t = new(int64(1))
	}
	sess.Super = t == nil
	if t != nil {
		sess.Tenant = *t
	}
	// only a global admin switches the tenant view: a cookie switched
	// before a demotion, or by a global software manager, helpdesk or
	// auditor, acts globally again (each role's own limits then apply)
	if sess.Super && sess.Role != "admin" {
		sess.Tenant = 0
	}
	if sess.Tenant == 0 {
		return nil
	}
	var disabled bool
	// A failed lookup ends the request for everybody: falling back to the
	// global view would run the writes of a tab showing one tenant globally.
	if err := s.db.QueryRow(ctx, `SELECT disabled FROM tenants WHERE id=$1`, sess.Tenant).Scan(&disabled); err != nil {
		return err
	}
	switch {
	case disabled && sess.Super:
		sess.Tenant = 0 // back to the global view; the CSRF token of the old view no longer matches
	case disabled:
		return errors.New("tenant disabled")
	}
	return nil
}

// tenantRoutes are the console routes open to accounts bound to a tenant.
// Each handler filters what it reads and writes by the session tenant;
// every route missing here is global and answers 403 to them.
var tenantRoutes = map[string]bool{
	"GET /network/ca.pem": true, "GET /tenants/{id}/logo.png": true,
	"GET /devices/{id}/requests/{rid}/icon": true, // pageFor checks the device against tenant and scope
	"GET /software/icons/{id}":              true, // apps of the tenant and shared ones (catalogIcon)
	"GET /software/flathub/icon":            true, // Flathub search of the tenant's catalog admins
}

// tenantAllowed is the route gate of pageFor.
func tenantAllowed(sess session, pattern string) bool {
	return sess.Super || sess.Tenant == 0 || tenantRoutes[pattern]
}

// TenantOnly reports whether sess is bound to a tenant (not a super admin).
func (sess session) TenantOnly() bool { return !sess.Super && sess.Tenant != 0 }

type tenant struct {
	ID          int64
	Name        string
	Disabled    bool
	CompanyName string
	HasLogo     bool
	Color       string
	Devices     int
	CreatedAt   time.Time
	RequireTPM  bool // enrollment refused without a TPM bound key (tpmattest.go)
}

func (s *Server) tenantList(ctx context.Context) ([]tenant, error) {
	rows, err := s.db.Query(ctx, `SELECT t.id, t.name, t.disabled, t.company_name, length(t.logo) > 0, t.color,
		(SELECT count(*) FROM devices d WHERE d.tenant_id=t.id AND NOT d.retired)::int, t.created_at, t.require_tpm FROM tenants t ORDER BY t.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[tenant])
}

// setShared sets which blueprints and library items of the default tenant
// every tenant may read and use.
func (s *Server) setShared(ctx context.Context, sess session, bps, items []int64) error {
	bps, items = append([]int64{}, bps...), append([]int64{}, items...) // never NULL: NOT (id = ANY(NULL)) matches nothing
	return s.auditAction(ctx, sess.Email, "tenant.shared", "", fmt.Sprintf("blueprints=%v items=%v", bps, items), func(tx pgx.Tx) error {
		if err := lockBlueprints(ctx, tx); err != nil { // no new reference while this checks them
			return err
		}
		// a blueprint other tenants' devices, tokens, children or pilots point
		// at stays shared: their devices would keep receiving it unseen
		var refs []string
		if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(b.name ORDER BY b.name), '{}') FROM blueprints b
			WHERE b.tenant_id=1 AND b.shared AND b.name <> 'default' AND NOT (b.id = ANY($1)) AND `+foreignRefsSQL, bps).Scan(&refs); err != nil {
			return err
		}
		if len(refs) > 0 {
			return &userError{http.StatusConflict, "other tenants still use these blueprints: " + strings.Join(refs, ", ")}
		}
		// versions record the flag: tenants read only versions saved while shared
		rows, err := tx.Query(ctx, `UPDATE blueprints SET shared = true WHERE tenant_id=1 AND NOT shared AND (id = ANY($1) OR name = 'default') RETURNING id`, bps)
		if err != nil {
			return err
		}
		nowShared, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		for _, id := range nowShared {
			if err := recordBlueprintVersion(ctx, tx, id, sess.Email, "shared", false); err != nil {
				return err
			}
		}
		// default applies to every device by name: always shared
		if _, err := tx.Exec(ctx, `UPDATE blueprints SET shared = (id = ANY($1) OR name = 'default') WHERE tenant_id=1`, bps); err != nil {
			return err
		}
		// libraryItems delivers every item of the default tenant a blueprint
		// names: an item tenant blueprints use stays shared until they drop it
		rows, err = tx.Query(ctx, `SELECT b.name, b.tree, t.name FROM blueprints b JOIN tenants t ON t.id=b.tenant_id WHERE b.tenant_id<>1 ORDER BY t.name, b.name`)
		if err != nil {
			return err
		}
		type tenantBP struct {
			name, tenant string
			tree         []api.Node
		}
		bpList, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (tenantBP, error) {
			var b tenantBP
			var raw []byte
			if err := row.Scan(&b.name, &raw, &b.tenant); err != nil {
				return b, err
			}
			return b, json.Unmarshal(raw, &b.tree)
		})
		if err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT id FROM library_items WHERE tenant_id=1 AND shared AND NOT (id = ANY($1))`, items)
		if err != nil {
			return err
		}
		unshared, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		var used []string
		for _, b := range bpList {
			for _, id := range treeItems(b.tree, nil) {
				if slices.Contains(unshared, id) {
					used = append(used, fmt.Sprintf("item %d in %s/%s", id, b.tenant, b.name))
				}
			}
		}
		if len(used) > 0 {
			return &userError{http.StatusConflict, "tenant blueprints still use these items: " + strings.Join(used, ", ")}
		}
		rows, err = tx.Query(ctx, `UPDATE library_items SET shared = true WHERE tenant_id=1 AND NOT shared AND id = ANY($1) RETURNING id`, items)
		if err != nil {
			return err
		}
		if nowShared, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
		for _, id := range nowShared {
			if err := recordItemVersion(ctx, tx, id, sess.Email, "shared", false); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE library_items SET shared = (id = ANY($1)) WHERE tenant_id=1`, items)
		return err
	})
}

// foreignRefsSQL is true when rows of another tenant than that of
// blueprint b point at it: devices, enrollment tokens, child blueprints,
// or pilots that put a device back on it.
const foreignRefsSQL = `(EXISTS(SELECT 1 FROM devices d WHERE d.blueprint_id = b.id AND d.tenant_id <> b.tenant_id)
	OR EXISTS(SELECT 1 FROM enroll_tokens e WHERE e.blueprint_id = b.id AND e.tenant_id <> b.tenant_id)
	OR EXISTS(SELECT 1 FROM blueprints c WHERE c.parent_id = b.id AND c.tenant_id <> b.tenant_id)
	OR EXISTS(SELECT 1 FROM blueprint_pilots p JOIN devices d ON d.id = p.device_id WHERE p.prev_blueprint_id = b.id AND d.tenant_id <> b.tenant_id))`

// tenantName checks a tenant name: 1 to 100 characters, no control characters.
func tenantName(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" || utf8.RuneCountInString(v) > 100 || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", errors.New("tenant name: 1 to 100 characters")
	}
	return v, nil
}

// createTenant adds a tenant (console and admin API); a bad or taken name
// is a userError.
func (s *Server) createTenant(ctx context.Context, sess session, name string) (int64, error) {
	name, err := tenantName(name)
	if err != nil {
		return 0, &userError{http.StatusBadRequest, err.Error()}
	}
	var id int64
	err = s.auditAction(ctx, sess.Email, "tenant.add", name, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO tenants(name) VALUES ($1) RETURNING id`, name).Scan(&id)
	})
	if isUnique(err) {
		return 0, &userError{http.StatusConflict, "a tenant with this name exists already"}
	}
	return id, err
}

// loadTenantFor loads a tenant sess may edit: super admins every tenant,
// tenant admins only their own.
func (s *Server) loadTenantFor(ctx context.Context, sess session, id int64) (tenant, error) {
	notFound := &userError{http.StatusNotFound, "tenant not found"}
	if id == 0 || !s.cfg.MultiTenant || sess.TenantOnly() && id != sess.Tenant {
		return tenant{}, notFound
	}
	var t tenant
	err := s.db.QueryRow(ctx, `SELECT id, name, disabled, company_name, length(logo) > 0, color, 0, created_at, require_tpm FROM tenants WHERE id=$1`, id).
		Scan(&t.ID, &t.Name, &t.Disabled, &t.CompanyName, &t.HasLogo, &t.Color, &t.Devices, &t.CreatedAt, &t.RequireTPM)
	if errors.Is(err, pgx.ErrNoRows) {
		return tenant{}, notFound
	}
	return t, err
}

var colorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// updateTenant stores name and state (super admins only, the default
// tenant stays enabled) and the branding of tenant t from in; logo
// replaces the logo unless keepLogo (nil and !keepLogo removes it). The
// console form and the admin API both call it.
func (s *Server) updateTenant(ctx context.Context, sess session, t, in tenant, logo []byte, keepLogo bool) error {
	if sess.Super {
		name, err := tenantName(in.Name)
		if err != nil {
			return &userError{http.StatusUnprocessableEntity, err.Error()}
		}
		t.Name = name
		t.Disabled = in.Disabled && t.ID != defaultTenant
	}
	if sess.Super || in.RequireTPM { // a tenant's own admins may only make it stricter
		t.RequireTPM = in.RequireTPM
	}
	t.CompanyName = strings.TrimSpace(in.CompanyName)
	t.Color = strings.ToLower(strings.TrimSpace(in.Color))
	if t.Color == "#0f6e6e" { // the color picker's default: keep the console colors
		t.Color = ""
	}
	if utf8.RuneCountInString(t.CompanyName) > 100 {
		return &userError{http.StatusUnprocessableEntity, "company name: up to 100 characters"}
	}
	if t.Color != "" && !colorRe.MatchString(t.Color) {
		return &userError{http.StatusUnprocessableEntity, "color: #rrggbb"}
	}
	if !keepLogo && logo != nil {
		if err := validLogo(logo); err != nil {
			return &userError{http.StatusUnprocessableEntity, err.Error()}
		}
	}
	detail := fmt.Sprintf("name=%q disabled=%v company=%q color=%q logo_bytes=%d keep_logo=%v require_tpm=%v", t.Name, t.Disabled, t.CompanyName, t.Color, len(logo), keepLogo, t.RequireTPM)
	// filed under the edited tenant, not the one a super admin is viewing;
	// nothing after this depends on the request's tenant
	err := s.auditAction(withTenant(ctx, t.ID), sess.Email, "tenant.update", strconv.FormatInt(t.ID, 10), detail, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenants SET name=$2, disabled=$3, company_name=$4, color=$5, logo=CASE WHEN $7 THEN logo ELSE coalesce($6, ''::bytea) END, require_tpm=$8 WHERE id=$1`,
			t.ID, t.Name, t.Disabled, t.CompanyName, t.Color, logo, keepLogo, t.RequireTPM)
		return err
	})
	if isUnique(err) {
		return &userError{http.StatusConflict, "A tenant with this name exists already."}
	}
	if err == nil {
		s.brands.Delete(t.ID)
	}
	return err
}

func (s *Server) tenantLogo(w http.ResponseWriter, r *http.Request, sess session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || sess.TenantOnly() && id != sess.Tenant {
		s.notFound(w, r, sess)
		return
	}
	b, _ := s.tenantBrand(r.Context(), s.db, id)
	if len(b.Logo) == 0 {
		s.notFound(w, r, sess)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Write(b.Logo)
}

type brandEntry struct {
	b     api.Branding
	color string
	at    time.Time
}

// tenantBrand is the branding of a tenant with the global branding as
// fallback for name and logo; tenant 0 is the global branding. Cached for
// a minute: devices ask on every check in.
func (s *Server) tenantBrand(ctx context.Context, q rowQuerier, id int64) (api.Branding, string) {
	global := s.branding()
	if id == 0 {
		return global, ""
	}
	if v, ok := s.brands.Load(id); ok && time.Since(v.(brandEntry).at) < time.Minute {
		e := v.(brandEntry)
		return e.b, e.color
	}
	var name, color string
	var logo []byte
	if err := q.QueryRow(ctx, `SELECT company_name, logo, color FROM tenants WHERE id=$1`, id).Scan(&name, &logo, &color); err != nil {
		return global, ""
	}
	if name == "" && len(logo) == 0 {
		s.brands.Store(id, brandEntry{global, color, time.Now()})
		return global, color
	}
	if name == "" {
		name = global.Name
	}
	if len(logo) == 0 {
		logo = global.Logo
	}
	h := sha256.Sum256(bytes.Join([][]byte{[]byte(name), logo}, []byte{0}))
	b := api.Branding{Name: name, Logo: logo, Hash: hex.EncodeToString(h[:])[:16]}
	s.brands.Store(id, brandEntry{b, color, time.Now()})
	return b, color
}

// deviceBranding is what a device receives: the branding of its tenant.
func (s *Server) deviceBranding(ctx context.Context, q rowQuerier, deviceID string) api.Branding {
	var id int64
	if err := q.QueryRow(ctx, `SELECT tenant_id FROM devices WHERE id=$1`, deviceID).Scan(&id); err != nil {
		return s.branding()
	}
	b, _ := s.tenantBrand(ctx, q, id)
	return b
}

// consoleBrand fills the branding of the sign in page.
func (s *Server) consoleBrand(ctx context.Context, sess session, data map[string]any) {
	b, _ := s.tenantBrand(ctx, s.db, sess.Tenant)
	logo := ""
	if len(b.Logo) > 0 {
		logo = "/branding/logo.png?v=" + b.Hash
		if sess.Tenant != 0 && b.Hash != s.branding().Hash {
			logo = fmt.Sprintf("/tenants/%d/logo.png?v=%s", sess.Tenant, b.Hash)
		}
	}
	data["Brand"] = map[string]any{"Name": b.Name, "Logo": logo != "", "LogoURL": logo}
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// tenantGuard refuses, as not found, a row of table that does not belong to
// the tenant the request acts for (ctxTenant); global requests pass. The
// shared save and delete functions of the console and the admin API call it.
func tenantGuard(ctx context.Context, q rowQuerier, table string, id any) error {
	t := ctxTenant(ctx)
	if t == 0 {
		return nil
	}
	key, ok := tenantTables[table]
	if !ok {
		return errors.New("tenantGuard: unknown table " + table)
	}
	var owned bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE `+key+`=$1 AND tenant_id=$2)`, id, t).Scan(&owned); err != nil {
		return err
	}
	if !owned {
		return &userError{http.StatusNotFound, "not found"}
	}
	// only the default tenant owns rows other tenants receive (its own
	// accounts and a super admin viewing it): those change globally only
	if t == defaultTenant {
		wide, err := defaultWide(ctx, q, table, id)
		if err != nil {
			return err
		}
		if wide {
			return errWide
		}
	}
	return nil
}

// visibleCond is sharedCond for the tenant a request acts for.
func visibleCond(ctx context.Context, alias string, n int) (string, []any) {
	return sharedCond(session{Tenant: ctxTenant(ctx)}, alias, n)
}

// tenantDevices limits devices d to the tenant a request acts for.
func tenantDevices(ctx context.Context, n int) (string, []any) {
	return tenantCond(session{Tenant: ctxTenant(ctx)}, "d.tenant_id", n)
}

// ---- single admin risk (section 13 of the 0.49 design) ----

func (s *Server) tenantRiskRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/tenants/{id}/single-admin-risk", s.need("software_read", s.apiSingleAdminRisk))
	m.HandleFunc("PUT /api/v1/tenants/{id}/single-admin-risk", s.need("admin", unscopedAPI(s.apiSingleAdminRiskSave)))
}

var errRiskTenant = &userError{http.StatusNotFound, "tenant not found"}

// singleAdminRisk reads a tenant's opt out; tenant accounts read their own.
func (s *Server) singleAdminRisk(ctx context.Context, sess session, id int64) (api.SingleAdminRisk, error) {
	var out api.SingleAdminRisk
	if sess.TenantOnly() && sess.Tenant != id {
		return out, errRiskTenant
	}
	err := s.db.QueryRow(ctx, `SELECT single_admin_risk, single_admin_risk_reason, single_admin_risk_by, single_admin_risk_at FROM tenants WHERE id=$1`, id).
		Scan(&out.Accepted, &out.Reason, &out.By, &out.At)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, errRiskTenant
	}
	return out, err
}

// saveSingleAdminRisk switches a tenant's opt out; only a global admin
// signed in (no API token), and
// switching on needs a reason. Audited with the old and new state.
func (s *Server) saveSingleAdminRisk(ctx context.Context, sess session, id int64, in api.SingleAdminRisk) (api.SingleAdminRisk, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	_, token := tokenActorID(sess.Email)
	switch {
	case sess.Role != api.RoleAdmin || sess.TenantOnly() || deviceScoped(sess) || token: // a person decides it, not a script
		return api.SingleAdminRisk{}, &userError{http.StatusForbidden, "only global administrators accept the single admin risk"}
	case in.Accepted && in.Reason == "":
		return api.SingleAdminRisk{}, invalid("reason", errors.New("reason: say why this tenant accepts the risk"))
	case utf8.RuneCountInString(in.Reason) > 500 || strings.ContainsFunc(in.Reason, unicode.IsControl):
		return api.SingleAdminRisk{}, invalid("reason", errors.New("reason: up to 500 characters on one line"))
	}
	if !in.Accepted {
		in.Reason = ""
	}
	err := s.auditActionFn(withAuditTenant(ctx, id), func(tx pgx.Tx) (string, string, string, string, error) {
		var old bool
		err := tx.QueryRow(ctx, `SELECT single_admin_risk FROM tenants WHERE id=$1 FOR UPDATE`, id).Scan(&old)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", "", "", errRiskTenant
		}
		if err != nil {
			return "", "", "", "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET single_admin_risk=$2, single_admin_risk_reason=$3, single_admin_risk_by=$4, single_admin_risk_at=now() WHERE id=$1`,
			id, in.Accepted, in.Reason, sess.Email); err != nil {
			return "", "", "", "", err
		}
		return sess.Email, "tenant.single_admin_risk", strconv.FormatInt(id, 10), fmt.Sprintf("accepted %t -> %t reason=%q", old, in.Accepted, in.Reason), nil
	})
	if err != nil {
		return api.SingleAdminRisk{}, err
	}
	return s.singleAdminRisk(ctx, sess, id)
}

func (s *Server) apiSingleAdminRisk(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	out, err := s.singleAdminRisk(r.Context(), c.sess(), id)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) apiSingleAdminRiskSave(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in api.SingleAdminRisk
	if !decodeJSON(w, r, &in) {
		return
	}
	out, err := s.saveSingleAdminRisk(r.Context(), c.sess(), id, in)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, out)
}
