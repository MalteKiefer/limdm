package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Software catalogs: a tenant keeps several catalogs. Each holds entries
// (an app and its mode) and reaches devices by its targets: all devices,
// devices, blueprints, tags (device level) and device users or directory
// groups (per local user, installed with flatpak --user). Apps and catalogs
// belong to a tenant; tenant 1 rows may be shared with every tenant.
//
// An entry is signed with the app's message (api.CatalogAppSigned) built
// with the entry's mode and the app's seq: every change of an app or of
// one of its entries signs all its entries again (signCatalogApp), so
// agents verify the same bytes as before catalogs existed.

// userCatalogsSince is the first agent version that handles user sections
// (api.Catalog.Users); older agents get the catalog without them.
const userCatalogsSince = "0.46.0"

var modeRank = map[string]int{api.AppAvailable: 1, api.AppOnRequest: 2, api.AppRequired: 3}

// appVisibleCond limits catalog apps (alias a) to those of the session's
// tenant and the shared ones of tenant 1.
func appVisibleCond(sess session, n int) (string, []any) {
	return sharedCond(sess, "a", n)
}

// ---- resolution ----

// entryHit is the entry an app comes from on a device.
type entryHit struct {
	Catalog   int64
	Name      string
	Mode      string
	Signature string
}

// catalogResolution is what a device and its users get.
type catalogResolution struct {
	Device map[string]entryHit            // app slug -> winning entry
	Users  map[string]map[string]entryHit // local username -> app slug -> entry stronger than Device
}

// catalogRule is one eligible catalog with its entries.
type catalogRule struct {
	ID                 int64
	Name               string
	All                bool
	Devices, Tags      []string
	Users              []string
	Blueprints, Groups []int64
	Entries            []entryHit // Catalog and Name filled, app in entryApps
	Apps               []string
}

func (c catalogRule) deviceMatch(id string, tags []string, chain []int64) bool {
	return c.All || slices.Contains(c.Devices, id) ||
		slices.ContainsFunc(c.Tags, func(t string) bool { return slices.Contains(tags, t) }) ||
		slices.ContainsFunc(c.Blueprints, func(b int64) bool { return slices.Contains(chain, b) })
}

// stronger keeps the entry with the stronger mode; on a tie the first one
// (the lower catalog ID, rows come ordered).
func stronger(m map[string]entryHit, app string, h entryHit) {
	if cur, ok := m[app]; !ok || modeRank[h.Mode] > modeRank[cur.Mode] {
		m[app] = h
	}
}

// deviceChain is the device's blueprint chain as resolveDevice finds it,
// without composing its declarations.
func deviceChain(ctx context.Context, tx pgx.Tx, deviceID string) ([]blueprintRec, error) {
	var bp *int64
	if err := tx.QueryRow(ctx, `SELECT blueprint_id FROM devices WHERE id=$1`, deviceID).Scan(&bp); err != nil {
		return nil, err
	}
	var err error
	if bp == nil {
		if bp, err = groupBlueprint(ctx, tx, deviceID); err != nil {
			return nil, err
		}
	}
	if bp == nil {
		var def int64
		if err := tx.QueryRow(ctx, `SELECT id FROM blueprints WHERE name='default' AND tenant_id=1`).Scan(&def); err != nil {
			return nil, err
		}
		bp = &def
	}
	return blueprintChain(ctx, tx, *bp)
}

// resolveCatalogs finds the entries a device gets from the catalogs of its
// tenant and the shared ones: per app the strongest mode of the catalogs
// that match the device; with withUsers also per device user the entries of
// catalogs that match only the user, where they are stronger.
func (s *Server) resolveCatalogs(ctx context.Context, tx pgx.Tx, deviceID string, chain []blueprintRec, withUsers bool) (catalogResolution, error) {
	res := catalogResolution{Device: map[string]entryHit{}, Users: map[string]map[string]entryHit{}}
	tenant := defaultTenant
	var tags []string
	var rawUsers []byte
	err := tx.QueryRow(ctx, `SELECT tenant_id, tags, coalesce(users, '[]') FROM devices WHERE id=$1`, deviceID).Scan(&tenant, &tags, &rawUsers)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return res, err
	}
	inChain, err := chainIDs(ctx, tx, chain)
	if err != nil {
		return res, err
	}
	rules, err := eligibleCatalogs(ctx, tx, tenant, "")
	if err != nil {
		return res, err
	}
	var userRules []catalogRule
	for _, c := range rules {
		if c.deviceMatch(deviceID, tags, inChain) {
			for i, h := range c.Entries {
				stronger(res.Device, c.Apps[i], h)
			}
		} else if len(c.Users) > 0 || len(c.Groups) > 0 {
			userRules = append(userRules, c)
		}
	}
	if !withUsers || len(userRules) == 0 {
		return res, nil
	}
	var users []api.User
	if err := json.Unmarshal(rawUsers, &users); err != nil {
		return res, err
	}
	if users, err = activeUsers(ctx, tx, deviceID, users); err != nil || len(users) == 0 {
		return res, err
	}
	emails := make([]string, len(users))
	for i, u := range users {
		emails[i] = api.LowerEmail(u.Email)
	}
	// groups of the person an entry is bound to, never of whoever holds the
	// address now (directory.go)
	groups := map[string][]int64{}
	if slices.ContainsFunc(userRules, func(c catalogRule) bool { return len(c.Groups) > 0 }) {
		rows, err := tx.Query(ctx, `SELECT e, coalesce((SELECT array_agg(m.group_id) FROM dir_members m
				WHERE m.user_id = CASE WHEN dir_identity_active(d.users_bind->>e) THEN split_part(d.users_bind->>e, ':', 1)::bigint END), '{}')
			FROM unnest($2::text[]) e JOIN devices d ON d.id=$1`, deviceID, emails)
		if err != nil {
			return res, err
		}
		for rows.Next() {
			var e string
			var g []int64
			if err := rows.Scan(&e, &g); err != nil {
				rows.Close()
				return res, err
			}
			groups[e] = g
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return res, err
		}
	}
	for i, u := range users {
		if u.Username == "" {
			continue
		}
		for _, c := range userRules {
			if !slices.Contains(c.Users, emails[i]) && !slices.ContainsFunc(c.Groups, func(g int64) bool { return slices.Contains(groups[emails[i]], g) }) {
				continue
			}
			m := res.Users[u.Username]
			if m == nil {
				m = map[string]entryHit{}
				res.Users[u.Username] = m
			}
			for j, h := range c.Entries {
				stronger(m, c.Apps[j], h)
			}
		}
	}
	for u, m := range res.Users {
		for app, h := range m {
			if d, ok := res.Device[app]; ok && modeRank[h.Mode] <= modeRank[d.Mode] {
				delete(m, app)
			}
		}
		if len(m) == 0 {
			delete(res.Users, u)
		}
	}
	return res, nil
}

// chainIDs are the blueprint IDs a catalog target matches on a device: its
// chain, and for a pilot copy its original blueprint (app_config_pilot.go).
func chainIDs(ctx context.Context, tx pgx.Tx, chain []blueprintRec) ([]int64, error) {
	ids := make([]int64, 0, len(chain))
	for _, b := range chain {
		ids = append(ids, b.ID)
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT blueprint_id FROM blueprint_pilots WHERE pilot_id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	orig, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	return append(ids, orig...), err
}

// eligibleCatalogs loads the catalogs that may reach devices of tenant (its
// own and the shared ones) with their entries of enabled apps the catalog
// may hold; where narrows them further (alias c, e).
func eligibleCatalogs(ctx context.Context, q querier, tenant int64, where string, args ...any) ([]catalogRule, error) {
	rows, err := q.Query(ctx, `SELECT c.id, c.name, c.all_devices, c.devices, c.blueprints, c.tags, c.groups, c.users, e.app, e.mode, e.signature
		FROM catalogs c JOIN catalog_entries e ON e.catalog_id = c.id
		JOIN catalog_apps a ON a.slug = e.app AND a.enabled AND (a.tenant_id = c.tenant_id OR a.tenant_id = 1 AND a.shared)
		WHERE (c.tenant_id = $1 OR c.tenant_id = 1 AND c.shared)`+where+`
		ORDER BY c.id, e.app`, append([]any{tenant}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []catalogRule
	for rows.Next() {
		var c catalogRule
		var app string
		var h entryHit
		if err := rows.Scan(&c.ID, &c.Name, &c.All, &c.Devices, &c.Blueprints, &c.Tags, &c.Groups, &c.Users, &app, &h.Mode, &h.Signature); err != nil {
			return nil, err
		}
		h.Catalog, h.Name = c.ID, c.Name
		if n := len(out); n > 0 && out[n-1].ID == c.ID {
			out[n-1].Entries = append(out[n-1].Entries, h)
			out[n-1].Apps = append(out[n-1].Apps, app)
			continue
		}
		c.Entries, c.Apps = []entryHit{h}, []string{app}
		out = append(out, c)
	}
	return out, rows.Err()
}

// catalogHash is the hash of what the device receives (without the hash).
func catalogHash(c *api.Catalog) string {
	cp := *c
	cp.Hash = ""
	b, _ := json.Marshal(cp)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// forAgent leaves out the user sections for agents that do not handle them,
// and apps using 0.49 source fields for agents before api.CatalogV2Since
// (they decode an app without those fields, so its signature would fail
// and a hook would never run under the agent's checks), and hashes what
// they get, so an upgrade of the agent brings them at once.
func forAgent(c *api.Catalog, agentVersion string) {
	changed := false
	if len(c.Users) > 0 && !userCatalogsOK(agentVersion) {
		c.Users, changed = nil, true
	}
	if !versionAtLeast(agentVersion, api.CatalogV2Since) {
		old := func(a api.CatalogApp) bool { return uses049(a) }
		n := len(c.Apps)
		c.Apps = slices.DeleteFunc(c.Apps, old)
		changed = changed || n != len(c.Apps)
		for i := range c.Users {
			n := len(c.Users[i].Apps)
			c.Users[i].Apps = slices.DeleteFunc(c.Users[i].Apps, old)
			changed = changed || n != len(c.Users[i].Apps)
		}
	}
	if changed {
		c.Hash = catalogHash(c)
	}
}

// uses049 reports an app with a source field of 0.49 (api/software.go).
func uses049(a api.CatalogApp) bool {
	return slices.ContainsFunc(a.Sources, func(s api.AppSource) bool {
		return s.Kind != api.AppKindFlatpak && s.Kind != api.AppKindPackage || len(s.Packages) > 0 || len(s.Uploads) > 0 ||
			s.Install != nil || s.Check != nil || s.Pre != nil || s.Post != nil || s.Uninstall != nil ||
			len(s.Params) > 0 || len(s.Secrets) > 0 || s.AllowReboot
	})
}

// userCatalogsOK reports whether an agent handles user sections. Only the
// version core counts, so release candidates and test builds of that
// release (0.46.0-rc1) get them; a git describe build of the release before
// (0.45.0-7-gabc) does not.
func userCatalogsOK(agentVersion string) bool {
	core, _, _ := strings.Cut(strings.TrimPrefix(agentVersion, "v"), "-")
	return api.CompareVersions(core, userCatalogsSince) >= 0
}

// olderServerLogged holds the apps logged once as changed by an older server.
var olderServerLogged sync.Map

// entryApp builds the app a device gets from an entry; ok is false when the
// entry's signature does not verify.
func entryApp(a catalogRow, h entryHit) (api.CatalogApp, bool) {
	app := a.CatalogApp
	app.Mode, app.Signature, app.Catalog, app.CatalogID = h.Mode, h.Signature, h.Name, h.Catalog
	if dataSigOK(api.CatalogAppSigned(app), app.Signature) {
		return app, true
	}
	old := a.CatalogApp
	old.Mode = a.LegacyMode
	// an older server writes a new legacy signature; an entry that still
	// carries the one migration copied was changed in the database instead
	if a.LegacySig != "" && h.Signature != a.LegacySig && dataSigOK(api.CatalogAppSigned(old), a.LegacySig) {
		if _, seen := olderServerLogged.LoadOrStore(a.ID, true); !seen {
			slog.Error("catalog app changed by an older server, save it again", "app", a.ID)
		}
	}
	slog.Error("catalog app signature invalid, app not delivered", "app", a.ID, "catalog", h.Name)
	return app, false
}

// ---- catalogs: model and validation ----

type catalogEntry struct {
	App  string `json:"app"`
	Name string `json:"name,omitempty"` // response only
	Mode string `json:"mode"`
}

type catalogTargets struct {
	AllDevices bool     `json:"all_devices"`
	Devices    []string `json:"devices"`
	Blueprints []int64  `json:"blueprints"`
	Tags       []string `json:"tags"`
	Groups     []int64  `json:"groups"`
	Users      []string `json:"users"`
	Redacted   bool     `json:"redacted,omitempty"` // response only: a shared catalog seen by another tenant
}

func (t catalogTargets) MarshalJSON() ([]byte, error) {
	if t.Redacted {
		return []byte(`{"redacted":true}`), nil
	}
	type plain catalogTargets
	p := plain(t)
	p.Devices, p.Blueprints, p.Tags, p.Groups, p.Users = nonNilSlice(p.Devices), nonNilSlice(p.Blueprints), nonNilSlice(p.Tags), nonNilSlice(p.Groups), nonNilSlice(p.Users)
	return json.Marshal(p)
}

func (t catalogTargets) userLevel() bool { return len(t.Users) > 0 || len(t.Groups) > 0 }

func (t catalogTargets) equal(o catalogTargets) bool {
	return t.AllDevices == o.AllDevices && sameSet(t.Devices, o.Devices) && sameSet(t.Blueprints, o.Blueprints) &&
		sameSet(t.Tags, o.Tags) && sameSet(t.Groups, o.Groups) && sameSet(t.Users, o.Users)
}

func sameSet[T comparable](a, b []T) bool {
	return !slices.ContainsFunc(a, func(x T) bool { return !slices.Contains(b, x) }) &&
		!slices.ContainsFunc(b, func(x T) bool { return !slices.Contains(a, x) })
}

// softwareCatalog is a catalog as the console API shows it.
type softwareCatalog struct {
	ID          int64          `json:"id"`
	Tenant      int64          `json:"tenant_id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Shared      bool           `json:"shared"`
	Entries     []catalogEntry `json:"entries"`
	Targets     catalogTargets `json:"targets"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

// catalogInput is a catalog as the console saves it.
type catalogInput struct {
	Tenant      int64          `json:"tenant_id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Shared      bool           `json:"shared"`
	Entries     []catalogEntry `json:"entries"`
	Targets     catalogTargets `json:"targets"`
}

const catalogSelect = `SELECT c.id, c.tenant_id, c.name, c.description, c.shared, c.all_devices, c.devices, c.blueprints, c.tags, c.groups, c.users, c.updated_at,
	coalesce((SELECT jsonb_agg(jsonb_build_object('app', e.app, 'name', a.name, 'mode', e.mode) ORDER BY lower(a.name), e.app)
		FROM catalog_entries e JOIN catalog_apps a ON a.slug = e.app WHERE e.catalog_id = c.id), '[]')
	FROM catalogs c `

func loadCatalogs(ctx context.Context, q querier, where string, args ...any) ([]softwareCatalog, error) {
	rows, err := q.Query(ctx, catalogSelect+where+` ORDER BY c.tenant_id, lower(c.name), c.id`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (softwareCatalog, error) {
		var c softwareCatalog
		var entries []byte
		t := &c.Targets
		err := row.Scan(&c.ID, &c.Tenant, &c.Name, &c.Description, &c.Shared, &t.AllDevices, &t.Devices, &t.Blueprints, &t.Tags, &t.Groups, &t.Users, &c.UpdatedAt, &entries)
		if err == nil {
			err = json.Unmarshal(entries, &c.Entries)
		}
		return c, err
	})
}

// redactFor hides the targets of another tenant's (shared) catalog.
func (c *softwareCatalog) redactFor(sess session) {
	if sess.Tenant != 0 && c.Tenant != sess.Tenant {
		c.Targets = catalogTargets{Redacted: true}
	}
}

var (
	errCatalogNotFound    = &userError{http.StatusNotFound, "catalog not found"}
	errCatalogGlobal      = &userError{http.StatusForbidden, "catalogs of the default tenant are managed by global administrators"}
	errImportGlobal       = &userError{http.StatusForbidden, "the fleet import spans every tenant: only global administrators import"}
	errCatalogTenant      = &userError{http.StatusBadRequest, "the tenant of a catalog cannot change"}
	errCatalogShared      = &userError{http.StatusBadRequest, "only global administrators share catalogs, and only those of the default tenant"}
	errCatalogSharedAdmin = &userError{http.StatusForbidden, "a shared catalog reaches every tenant: only global administrators change it"}
	errCatalogSharedReach = &userError{http.StatusBadRequest, "a shared catalog targets all devices, shared blueprints and tags only"}
	errCatalogSharedApps  = &userError{http.StatusBadRequest, "a shared catalog holds shared apps only"}
	errCatalogApps        = &userError{http.StatusBadRequest, "a catalog holds apps of its tenant and shared apps only"}
	errCatalogBlueprints  = &userError{http.StatusBadRequest, "blueprints: blueprints of the catalog's tenant or shared ones"}
	errCatalogDevices     = &userError{http.StatusBadRequest, "devices: devices of the catalog's tenant"}
	errCatalogGroups      = &userError{http.StatusBadRequest, "groups: unknown directory group"}
	errCatalogGroupScope  = &userError{http.StatusForbidden, "directory groups without members in your tenant cannot be targeted"}
	errCatalogUserFlatpak = &userError{http.StatusBadRequest, "every app of a catalog with user or group targets needs a Flatpak source"}
	errCatalogNeedsOne    = &userError{http.StatusBadRequest, "choose a catalog"}
	errCatalogChanged     = &userError{http.StatusPreconditionFailed, "catalog changed, reload"}
)

// catalogETag is the entity tag of a catalog: its updated_at in unix
// microseconds. PUT and DELETE compare it with If-Match (visibleCatalog).
func catalogETag(at time.Time) string { return `"` + strconv.FormatInt(at.UnixMicro(), 10) + `"` }

// ifMatchOK compares the If-Match of the request in ctx (withIfMatch) with
// the catalog's tag; without one the change goes ahead (API clients).
func ifMatchOK(ctx context.Context, at time.Time) bool {
	want, _ := ctx.Value(ifMatchKey{}).(string)
	if want = strings.TrimSpace(want); want == "" || want == "*" {
		return true
	}
	tag := catalogETag(at)
	for _, w := range strings.Split(want, ",") {
		if w = strings.TrimSpace(w); w == tag || w == strings.Trim(tag, `"`) {
			return true
		}
	}
	return false
}

// normalize checks what needs no database and brings lists into one form.
func (in *catalogInput) normalize() error {
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	if n := utf8.RuneCountInString(in.Name); n < 1 || n > 100 || strings.ContainsAny(in.Name, "\r\n\t") {
		return invalid("name", errors.New("name: 1 to 100 characters on one line"))
	}
	if utf8.RuneCountInString(in.Description) > 1000 {
		return invalid("description", errors.New("description: up to 1000 characters"))
	}
	t := &in.Targets
	t.Redacted = false
	tags := []string{}
	for _, tag := range t.Tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if !identOK(tag) || len(tag) > 32 {
			return invalid("targets.tags", errors.New("tags: up to 32 letters, digits, dot, dash, underscore"))
		}
		if !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	users := []string{}
	for _, u := range t.Users {
		u = api.LowerEmail(strings.TrimSpace(u))
		if a, err := mail.ParseAddress(u); err != nil || a.Address != u || len(u) > 254 {
			return invalid("targets.users", errors.New("users: email addresses"))
		}
		if !slices.Contains(users, u) {
			users = append(users, u)
		}
	}
	devices := []string{}
	for _, d := range t.Devices {
		if d = strings.TrimSpace(d); d == "" || len(d) > 100 {
			return invalid("targets.devices", errors.New("devices: device IDs"))
		}
		if !slices.Contains(devices, d) {
			devices = append(devices, d)
		}
	}
	t.Tags, t.Users, t.Devices = tags, users, devices
	t.Blueprints, t.Groups = uniq(t.Blueprints), uniq(t.Groups)
	if len(t.Tags)+len(t.Users)+len(t.Devices)+len(t.Blueprints)+len(t.Groups) > 200 {
		return invalid("targets", errors.New("targets: at most 200"))
	}
	if len(in.Entries) > 500 {
		return invalid("entries", errors.New("entries: at most 500"))
	}
	seen := map[string]bool{}
	for i, e := range in.Entries {
		e.App, e.Name = strings.TrimSpace(e.App), ""
		if _, ok := modeRank[e.Mode]; !ok || e.App == "" {
			return invalid("entries", errors.New("entries: an app and its mode (available, request or required)"))
		}
		if seen[e.App] {
			return invalid("entries", errors.New("entries: each app once"))
		}
		seen[e.App] = true
		in.Entries[i] = e
	}
	in.Entries = nonNilSlice(in.Entries)
	if in.Shared && (len(t.Devices) > 0 || len(t.Users) > 0 || len(t.Groups) > 0) {
		return errCatalogSharedReach
	}
	return nil
}

// addedTo lists the elements of v that are not in old.
func addedTo[T comparable](v, old []T) []T {
	out := []T{}
	for _, x := range v {
		if !slices.Contains(old, x) {
			out = append(out, x)
		}
	}
	return out
}

func uniq[T comparable](v []T) []T {
	out := []T{}
	for _, x := range v {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// tenantGroupCond limits directory groups (alias g) to those with an active
// member bound to a device user entry of the tenant in argument n.
func tenantGroupCond(n int) string {
	return fmt.Sprintf(`EXISTS (SELECT 1 FROM dir_members m JOIN devices d ON d.tenant_id = $%d AND NOT d.retired
		JOIN LATERAL jsonb_each_text(d.users_bind) b ON TRUE
		WHERE m.group_id = g.id AND split_part(b.value, ':', 1) = m.user_id::text AND dir_identity_active(b.value))`, n)
}

// checkCatalog validates a normalized input for a catalog of tenant against
// the database, as sess (old is the stored catalog, nil for a new one).
func checkCatalog(ctx context.Context, tx pgx.Tx, sess session, tenant int64, in *catalogInput, old *softwareCatalog) error {
	t := in.Targets
	if in.Shared && (tenant != defaultTenant || sess.TenantOnly() || sess.Role != api.RoleAdmin) {
		return errCatalogShared
	}
	count := func(q string, args ...any) (int, error) {
		var n int
		err := tx.QueryRow(ctx, q, args...).Scan(&n)
		return n, err
	}
	// only added targets are checked: one stored already stays, also when
	// its device or blueprint was deleted meanwhile (it targets nothing)
	var oldT catalogTargets
	if old != nil {
		oldT = old.Targets
		if in.Shared && !old.Shared { // sharing checks every blueprint again
			oldT.Blueprints = nil
		}
	}
	bps, devices, groups := addedTo(t.Blueprints, oldT.Blueprints), addedTo(t.Devices, oldT.Devices), addedTo(t.Groups, oldT.Groups)
	n, err := count(`SELECT count(*) FROM blueprints WHERE id = ANY($1) AND (tenant_id = 1 AND shared OR tenant_id = $2 AND NOT $3)`, bps, tenant, in.Shared)
	if err != nil {
		return err
	}
	if n != len(bps) {
		return errCatalogBlueprints
	}
	if n, err = count(`SELECT count(*) FROM devices WHERE id = ANY($1) AND tenant_id = $2`, devices, tenant); err != nil {
		return err
	}
	if n != len(devices) {
		return errCatalogDevices
	}
	if sess.TenantOnly() { // never tells a tenant which groups exist elsewhere
		if n, err = count(`SELECT count(*) FROM dir_groups g WHERE g.id = ANY($1) AND `+tenantGroupCond(2), groups, tenant); err != nil {
			return err
		}
		if n != len(groups) {
			return errCatalogGroupScope
		}
	} else {
		if n, err = count(`SELECT count(*) FROM dir_groups WHERE id = ANY($1)`, groups); err != nil {
			return err
		}
		if n != len(groups) {
			return errCatalogGroups
		}
	}
	apps := make([]string, len(in.Entries))
	for i, e := range in.Entries {
		apps[i] = e.App
	}
	if err := checkEntries(ctx, tx, tenant, in.Shared, t, apps); err != nil {
		return err
	}
	return rootRiskEntries(ctx, tx, t, in.Entries)
}

// checkEntries checks apps for a catalog of tenant: apps of the tenant or
// shared ones, shared ones only in a shared catalog, and Flatpak sources
// when the catalog reaches users.
func checkEntries(ctx context.Context, tx pgx.Tx, tenant int64, shared bool, t catalogTargets, apps []string) error {
	var visible, sharedApps, flatpak int
	if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE tenant_id = 1 AND shared),
			count(*) FILTER (WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(sources) s WHERE s->>'kind' = 'flatpak'))
		FROM catalog_apps WHERE slug = ANY($1) AND (tenant_id = $2 OR tenant_id = 1 AND shared)`, apps, tenant).Scan(&visible, &sharedApps, &flatpak); err != nil {
		return err
	}
	switch {
	case visible != len(apps):
		return errCatalogApps
	case shared && sharedApps != len(apps):
		return errCatalogSharedApps
	case t.userLevel() && flatpak != len(apps):
		return errCatalogUserFlatpak
	}
	return nil
}

// catalogNeedsApproval: adding a root risk app or changing its mode, or
// changing the reach of a catalog holding one, waits for a second admin in
// every mode (S3), unless the tenant accepted the single admin risk and sess
// is its admin (single). With four eyes on so does adding or raising an
// entry to required, adding an app with a vendor repository, or changing
// the targets of a catalog that then holds either.
func (s *Server) catalogNeedsApproval(ctx context.Context, q querier, sess session, tenant int64, old *softwareCatalog, in catalogInput) (need, single bool, err error) {
	before := map[string]string{}
	if old != nil {
		for _, e := range old.Entries {
			before[e.App] = e.Mode
		}
	}
	apps := make([]string, 0, len(in.Entries))
	for _, e := range in.Entries {
		apps = append(apps, e.App)
	}
	risky, err := s.rootRiskApps(ctx, q, apps)
	if err != nil {
		return false, false, err
	}
	if sess.Role == api.RoleSoftware { // a software manager's vendor repository counts as root risk
		repos, err := appsWithRepos(ctx, q, apps)
		if err != nil {
			return false, false, err
		}
		for a := range repos {
			risky[a] = true
		}
	}
	reach := old == nil || old.Shared != in.Shared || !old.Targets.equal(in.Targets)
	root := slices.ContainsFunc(in.Entries, func(e catalogEntry) bool {
		mode, had := before[e.App]
		return risky[e.App] && (!had || mode != e.Mode || reach)
	})
	if sess.Role == api.RoleSoftware && old != nil && !root { // lowering or removing a Required entry uninstalls it fleet wide
		after := map[string]string{}
		for _, e := range in.Entries {
			after[e.App] = e.Mode
		}
		var lowered []string
		for _, e := range old.Entries {
			if e.Mode == api.AppRequired && after[e.App] != api.AppRequired {
				lowered = append(lowered, e.App)
			}
		}
		un, err := s.uninstallingApps(ctx, q, lowered)
		if err != nil {
			return false, false, err
		}
		root = slices.ContainsFunc(lowered, func(a string) bool { return un[a] })
	}
	four, err := s.fourEyesCatalog(ctx, q, old, in)
	if err != nil || !root {
		return four, false, err
	}
	if single, err = singleAdminApplies(ctx, q, sess, tenant); err != nil || !single {
		return true, false, err
	}
	return four, true, nil
}

var errAdminRemoves = &userError{http.StatusForbidden, "An admin removes this: it uninstalls software with scripts or uploaded files from devices."}

// uninstalls reports a root risk app whose removal from a Required entry
// uninstalls it on devices: an uninstall hook or package names (owner
// decision 5).
func uninstalls(a api.CatalogApp) bool {
	return api.RootRisk(a) && slices.ContainsFunc(a.Sources, func(s api.AppSource) bool {
		return s.Uninstall != nil || len(s.Packages) > 0 || s.Debian != "" || s.Fedora != "" ||
			slices.ContainsFunc(s.Uploads, func(u api.ArtifactRef) bool { return u.PkgName != "" })
	})
}

// uninstallingApps reports which of the apps uninstalls (uninstalls).
func (s *Server) uninstallingApps(ctx context.Context, q querier, apps []string) (map[string]bool, error) {
	rows, err := s.catalogApps(ctx, q, `WHERE slug = ANY($1)`, apps)
	out := map[string]bool{}
	for _, a := range rows {
		out[a.ID] = uninstalls(a.CatalogApp)
	}
	return out, err
}

// entryApps are the apps of entries.
func entryApps(entries []catalogEntry) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.App
	}
	return out
}

// fourEyesCatalog is what four eyes (when on) asks of a catalog change.
func (s *Server) fourEyesCatalog(ctx context.Context, q querier, old *softwareCatalog, in catalogInput) (bool, error) {
	if !s.settings().FourEyes {
		return false, nil
	}
	before := map[string]string{}
	if old != nil {
		for _, e := range old.Entries {
			before[e.App] = e.Mode
		}
	}
	apps := make([]string, 0, len(in.Entries))
	for _, e := range in.Entries {
		apps = append(apps, e.App)
	}
	repos, err := appsWithRepos(ctx, q, apps)
	if err != nil {
		return false, err
	}
	risky := false
	for _, e := range in.Entries {
		mode, had := before[e.App]
		if e.Mode == api.AppRequired && mode != api.AppRequired || !had && repos[e.App] {
			return true, nil
		}
		risky = risky || e.Mode == api.AppRequired || repos[e.App]
	}
	// sharing a catalog widens its reach to every tenant like a target change
	return risky && (old == nil || old.Shared != in.Shared || !old.Targets.equal(in.Targets)), nil
}

// appsWithRepos reports which of the apps add a vendor repository.
func appsWithRepos(ctx context.Context, q querier, apps []string) (map[string]bool, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT a.slug FROM catalog_apps a, jsonb_array_elements(a.sources) src
		WHERE a.slug = ANY($1) AND jsonb_array_length(coalesce(src->'repos', '[]'::jsonb)) > 0`, apps)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := map[string]bool{}
	for _, a := range list {
		out[a] = true
	}
	return out, err
}

// writeCatalog stores a catalog (id 0: a new one) with its entries and
// signs the entries of every app whose entry was added, changed or removed.
func (s *Server) writeCatalog(ctx context.Context, tx pgx.Tx, id, tenant int64, in catalogInput) (int64, error) {
	t := in.Targets
	var err error
	if id == 0 {
		err = tx.QueryRow(ctx, `INSERT INTO catalogs(tenant_id, name, description, shared, all_devices, devices, blueprints, tags, groups, users)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`, tenant, in.Name, in.Description, in.Shared,
			t.AllDevices, t.Devices, t.Blueprints, t.Tags, t.Groups, t.Users).Scan(&id)
	} else {
		_, err = tx.Exec(ctx, `UPDATE catalogs SET name=$2, description=$3, shared=$4, all_devices=$5, devices=$6, blueprints=$7, tags=$8, groups=$9, users=$10,
			updated_at=now() WHERE id=$1`, id, in.Name, in.Description, in.Shared, t.AllDevices, t.Devices, t.Blueprints, t.Tags, t.Groups, t.Users)
	}
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `SELECT app, mode FROM catalog_entries WHERE catalog_id=$1`, id)
	if err != nil {
		return 0, err
	}
	before := map[string]string{}
	for rows.Next() {
		var app, mode string
		if err := rows.Scan(&app, &mode); err != nil {
			rows.Close()
			return 0, err
		}
		before[app] = mode
	}
	rows.Close()
	changed := map[string]bool{}
	var upsert []catalogEntry
	for _, e := range in.Entries {
		if mode, ok := before[e.App]; ok && mode == e.Mode {
			delete(before, e.App)
			continue
		}
		delete(before, e.App)
		changed[e.App] = true
		upsert = append(upsert, e)
	}
	for app := range before { // removed
		changed[app] = true
	}
	// signing the changed apps again signs their stored fields: refuse when
	// an entry no longer verifies (changed outside the console)
	if err := s.appsIntact(ctx, tx, changed, tenant); err != nil {
		return 0, err
	}
	for _, e := range upsert {
		if _, err := tx.Exec(ctx, `INSERT INTO catalog_entries(catalog_id, app, mode) VALUES ($1,$2,$3)
			ON CONFLICT (catalog_id, app) DO UPDATE SET mode=EXCLUDED.mode`, id, e.App, e.Mode); err != nil {
			return 0, err
		}
	}
	for app := range before {
		if _, err := tx.Exec(ctx, `DELETE FROM catalog_entries WHERE catalog_id=$1 AND app=$2`, id, app); err != nil {
			return 0, err
		}
	}
	return id, s.signApps(ctx, tx, changed)
}

// appsIntact is appIntact for every app of the set, named for tenant.
func (s *Server) appsIntact(ctx context.Context, tx pgx.Tx, apps map[string]bool, tenant int64) error {
	for a := range apps {
		if err := s.appIntact(ctx, tx, a, tenant); err != nil {
			return err
		}
	}
	return nil
}

// signApps signs the entries of the apps in a fixed order.
func (s *Server) signApps(ctx context.Context, tx pgx.Tx, apps map[string]bool) error {
	list := make([]string, 0, len(apps))
	for a := range apps {
		list = append(list, a)
	}
	sort.Strings(list)
	for _, a := range list {
		if err := s.signCatalogApp(ctx, tx, a); err != nil {
			return err
		}
	}
	return nil
}

func catalogDetail(id int64, in catalogInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#%d shared=%t all=%t devices=%v blueprints=%v tags=%v groups=%v users=%v entries=", id, in.Shared, in.Targets.AllDevices,
		in.Targets.Devices, in.Targets.Blueprints, in.Targets.Tags, in.Targets.Groups, in.Targets.Users)
	for i, e := range in.Entries {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(e.App + ":" + e.Mode)
	}
	return truncate(b.String(), 2000)
}

// catalogAssignApproval is the payload of a catalog request (four eyes):
// the full catalog after the change.
type catalogAssignApproval struct {
	Catalog   catalogInput `json:"catalog"`
	ID        int64        `json:"id"`     // 0: a new catalog
	Tenant    int64        `json:"tenant"` // the catalog's
	UpdatedAt time.Time    `json:"updated_at"`
	Global    bool         `json:"global"` // requested by a global administrator
	Apps      []boundApp   `json:"apps"`   // the definitions the approver decides on
}

// boundApp is an app of a catalog request that is required or adds a
// vendor repository, as it was defined when the request was filed: the
// approval applies only while its definition is the same (Hash).
type boundApp struct {
	App     string          `json:"app"`
	Name    string          `json:"name"`
	Sources []api.AppSource `json:"sources"`
	Hash    string          `json:"hash"`
}

// boundApps lists the apps of in that are required there or add a vendor
// repository, with the hash of what decides what gets installed.
func (s *Server) boundApps(ctx context.Context, q querier, in catalogInput) ([]boundApp, error) {
	slugs := make([]string, 0, len(in.Entries))
	required := map[string]bool{}
	for _, e := range in.Entries {
		slugs = append(slugs, e.App)
		required[e.App] = e.Mode == api.AppRequired
	}
	apps, err := s.catalogApps(ctx, q, `WHERE slug = ANY($1)`, slugs)
	if err != nil {
		return nil, err
	}
	out := []boundApp{}
	for _, a := range apps {
		if !required[a.ID] && !hasRepos(a.CatalogApp) && !api.RootRisk(a.CatalogApp) {
			continue
		}
		out = append(out, boundApp{App: a.ID, Name: a.Name, Sources: a.Sources, Hash: appHash(a)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].App < out[j].App })
	return out, nil
}

// sameApps reports whether two boundApps lists hold the same definitions.
func sameApps(a, b []boundApp) bool {
	return slices.EqualFunc(a, b, func(x, y boundApp) bool { return x.App == y.App && x.Hash == y.Hash })
}

// needsAssign carries a catalog change out of its transaction to file it
// for approval.
type needsAssign struct{ p catalogAssignApproval }

func (needsAssign) Error() string { return "four eyes approval needed" }

// approvalSession is the session a catalog or app request is filed under:
// tenant 1 requests are global (no tenant), others belong to the tenant.
func approvalSession(sess session, tenant int64) session {
	sess.Tenant = tenant
	if tenant == defaultTenant {
		sess.Tenant = 0
	}
	return sess
}

// fileCatalogApproval files a catalog change for approval and returns its ID.
func (s *Server) fileCatalogApproval(ctx context.Context, sess session, p catalogAssignApproval) (int64, error) {
	return s.requestApproval(ctx, approvalSession(sess, p.Tenant), "catalog.assign", p.Catalog.Name, p, "")
}

// saveSoftwareCatalog creates (id 0) or changes a catalog as sess, or files
// it for approval (the request ID).
func (s *Server) saveSoftwareCatalog(ctx context.Context, sess session, id int64, in catalogInput) (int64, int64, error) {
	if err := in.normalize(); err != nil {
		return 0, 0, err
	}
	tenant := sess.Tenant
	if tenant == 0 {
		tenant = cmpOr(in.Tenant, defaultTenant)
		if id != 0 { // audit entries go to the catalog's tenant
			_ = s.db.QueryRow(ctx, `SELECT tenant_id FROM catalogs WHERE id=$1`, id).Scan(&tenant)
		}
	}
	var saved int64
	err := s.auditActionFn(withAuditTenant(ctx, tenant), func(tx pgx.Tx) (string, string, string, string, error) {
		var old *softwareCatalog
		if id != 0 {
			o, err := visibleCatalog(ctx, tx, sess, id)
			if err != nil {
				return "", "", "", "", err
			}
			if in.Tenant != 0 && in.Tenant != o.Tenant {
				return "", "", "", "", errCatalogTenant
			}
			old, tenant = &o, o.Tenant
		} else if sess.TenantOnly() && in.Tenant != 0 && in.Tenant != sess.Tenant {
			return "", "", "", "", errCatalogTenant
		}
		if err := softwareTenant(sess, tenant); err != nil {
			return "", "", "", "", err
		}
		if err := checkCatalog(ctx, tx, sess, tenant, &in, old); err != nil {
			return "", "", "", "", err
		}
		need, single, err := s.catalogNeedsApproval(ctx, tx, sess, tenant, old, in)
		if err != nil {
			return "", "", "", "", err
		}
		if need {
			p := catalogAssignApproval{Catalog: in, ID: id, Tenant: tenant, Global: !sess.TenantOnly()}
			if old != nil {
				p.UpdatedAt = old.UpdatedAt
			}
			if p.Apps, err = s.boundApps(ctx, tx, in); err != nil {
				return "", "", "", "", err
			}
			return "", "", "", "", needsAssign{p}
		}
		in.Tenant = tenant
		if saved, err = s.writeCatalog(ctx, tx, id, tenant, in); err != nil {
			return "", "", "", "", err
		}
		if single {
			if err := s.auditSingleAdmin(ctx, tx, sess, tenant, in.Name, entryApps(in.Entries)); err != nil {
				return "", "", "", "", err
			}
		}
		return sess.Email, "catalog.assign", in.Name, catalogDetail(saved, in), nil
	})
	var na needsAssign
	if errors.As(err, &na) {
		aid, err := s.fileCatalogApproval(ctx, sess, na.p)
		return 0, aid, err
	}
	return saved, 0, err
}

// auditIn files the audit entries of a global session under the tenant of
// the object q finds by arg, as saveSoftwareCatalog does.
func (s *Server) auditIn(ctx context.Context, sess session, q string, arg any) context.Context {
	var t int64
	if sess.Tenant == 0 && s.db.QueryRow(ctx, q, arg).Scan(&t) == nil {
		return withAuditTenant(ctx, t)
	}
	return ctx
}

func cmpOr(v, def int64) int64 {
	if v != 0 {
		return v
	}
	return def
}

// visibleCatalog finds a catalog sess may read (404 otherwise) and must
// own (403 for shared catalogs of tenant 1, and for any shared catalog
// unless sess is an admin; 403 outside the default tenant for a global
// software manager). It locks the row for the
// transaction and refuses a stale If-Match in ctx (412).
func visibleCatalog(ctx context.Context, tx pgx.Tx, sess session, id int64) (softwareCatalog, error) {
	// lock first, so the catalog read below is the one this transaction changes
	if _, err := tx.Exec(ctx, `SELECT 1 FROM catalogs WHERE id=$1 FOR UPDATE`, id); err != nil {
		return softwareCatalog{}, err
	}
	cond, args := sharedCond(sess, "c", 1)
	list, err := loadCatalogs(ctx, tx, `WHERE c.id=$1 AND `+cond, append([]any{id}, args...)...)
	if err != nil {
		return softwareCatalog{}, err
	}
	if len(list) == 0 {
		return softwareCatalog{}, errCatalogNotFound
	}
	if sess.Tenant != 0 && list[0].Tenant != sess.Tenant {
		return softwareCatalog{}, errCatalogGlobal
	}
	if list[0].Shared && sess.Role != api.RoleAdmin { // it reaches every tenant
		return softwareCatalog{}, errCatalogSharedAdmin
	}
	if err := softwareTenant(sess, list[0].Tenant); err != nil {
		return softwareCatalog{}, err
	}
	if !ifMatchOK(ctx, list[0].UpdatedAt) { // an editor that read an older state
		return softwareCatalog{}, errCatalogChanged
	}
	return list[0], nil
}

// deleteSoftwareCatalog removes a catalog; its apps' remaining entries are
// signed again (no four eyes: it only takes apps away). A software manager
// cannot remove a catalog whose removal uninstalls root risk apps.
func (s *Server) deleteSoftwareCatalog(ctx context.Context, sess session, id int64) error {
	ctx = s.auditIn(ctx, sess, `SELECT tenant_id FROM catalogs WHERE id=$1`, id)
	return s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		c, err := visibleCatalog(ctx, tx, sess, id)
		if err != nil {
			return "", "", "", "", err
		}
		if err := softwareTenant(sess, c.Tenant); err != nil {
			return "", "", "", "", err
		}
		apps := map[string]bool{}
		var required []string
		for _, e := range c.Entries {
			apps[e.App] = true
			if e.Mode == api.AppRequired {
				required = append(required, e.App)
			}
		}
		if sess.Role == api.RoleSoftware { // it would uninstall them fleet wide without a second person
			un, err := s.uninstallingApps(ctx, tx, required)
			if err != nil {
				return "", "", "", "", err
			}
			if slices.ContainsFunc(required, func(a string) bool { return un[a] }) {
				return "", "", "", "", errAdminRemoves
			}
		}
		if err := s.appsIntact(ctx, tx, apps, c.Tenant); err != nil {
			return "", "", "", "", err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM catalogs WHERE id=$1`, id); err != nil {
			return "", "", "", "", err
		}
		if err := s.signApps(ctx, tx, apps); err != nil {
			return "", "", "", "", err
		}
		return sess.Email, "catalog.drop", c.Name, fmt.Sprintf("#%d", id), nil
	})
}

// applyCatalogAssignApproval writes an approved catalog change, unless the
// catalog changed since the request.
// role is the requester's current role (requesterRefusal).
func (s *Server) applyCatalogAssignApproval(ctx context.Context, tx pgx.Tx, a approval, approver, role string) error {
	var p catalogAssignApproval
	if err := json.Unmarshal(a.Payload, &p); err != nil {
		return err
	}
	sess := session{Email: a.RequestedBy, Role: role, Tenant: p.Tenant}
	if p.Global {
		sess.Tenant = 0
	}
	var old *softwareCatalog
	if p.ID != 0 {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM catalogs WHERE id=$1 FOR UPDATE`, p.ID); err != nil {
			return err
		}
		list, err := loadCatalogs(ctx, tx, `WHERE c.id=$1 AND c.tenant_id=$2`, p.ID, p.Tenant)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return errApproval("the catalog was deleted meanwhile")
		}
		if !list[0].UpdatedAt.Equal(p.UpdatedAt) {
			return errApproval("catalog changed since the request")
		}
		old = &list[0]
	}
	in := p.Catalog
	if err := in.normalize(); err != nil {
		return errApproval(err.Error())
	}
	if err := checkCatalog(ctx, tx, sess, p.Tenant, &in, old); err != nil {
		var ue *userError
		if errors.As(err, &ue) {
			return errApproval(ue.Msg)
		}
		return err
	}
	// the approver saw these definitions: an app saved meanwhile (for
	// example with other packages) is not what was approved
	now, err := s.boundApps(ctx, tx, in)
	if err != nil {
		return err
	}
	if !sameApps(p.Apps, now) {
		return errApproval("an app of the catalog changed since the request")
	}
	id, err := s.writeCatalog(ctx, tx, p.ID, p.Tenant, in)
	if isUnique(err) {
		return errApproval("a catalog with this name exists already")
	}
	if err != nil {
		return err
	}
	return audit(withAuditTenant(ctx, p.Tenant), tx, a.RequestedBy, "catalog.assign", in.Name, catalogDetail(id, in)+fmt.Sprintf(" (approval #%d by %s)", a.ID, approver))
}

// ---- console API ----

func (s *Server) appConfigCatalogRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/software/catalogs", s.need("software_read", s.catalogAPI(s.apiCatalogs)))
	m.HandleFunc("GET /api/v1/software/catalogs/{id}", s.need("software_read", s.catalogAPI(s.apiCatalogGet)))
	m.HandleFunc("POST /api/v1/software/catalogs", s.need("software", s.catalogAPI(s.apiCatalogSave)))
	m.HandleFunc("PUT /api/v1/software/catalogs/{id}", s.need("software", s.catalogAPI(s.apiCatalogSave)))
	m.HandleFunc("DELETE /api/v1/software/catalogs/{id}", s.need("software", s.catalogAPI(s.apiCatalogDelete)))
	m.HandleFunc("GET /api/v1/software/groups", s.need("software_read", s.catalogAPI(s.apiCatalogGroups)))
}

// catalogAPI serves the tenant aware software routes: accounts bound to a
// tenant act in their tenant, device scoped ones are refused.
// catalogAPI serves the software routes to unscoped callers. A global
// software manager manages the default tenant only (softwareTenant): it
// reads as that tenant, so it never sees another tenant's catalogs, apps,
// requests or uploads.
func (s *Server) catalogAPI(h apiHandlerFunc) apiHandlerFunc {
	return unscopedAPI(func(w http.ResponseWriter, r *http.Request, c apiCaller) {
		if sess := c.sess(); r.Method == http.MethodGet && sess.Role == api.RoleSoftware && sess.Tenant == 0 {
			if c.Sess != nil {
				sess.Tenant, sess.Super = defaultTenant, false
				c.Sess = &sess
			} else {
				c.Tenant = defaultTenant
			}
		}
		h(w, r, c)
	})
}

func (s *Server) apiCatalogs(w http.ResponseWriter, r *http.Request, c apiCaller) {
	sess := c.sess()
	cond, args := sharedCond(sess, "c", 0)
	list, err := loadCatalogs(r.Context(), s.db, `WHERE `+cond, args...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	for i := range list {
		list[i].redactFor(sess)
	}
	writeJSON(w, listPage{Items: nonNilSlice(list)})
}

func (s *Server) apiCatalogGet(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	sess := c.sess()
	cond, args := sharedCond(sess, "c", 1)
	list, err := loadCatalogs(r.Context(), s.db, `WHERE c.id=$1 AND `+cond, append([]any{id}, args...)...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	if len(list) == 0 {
		s.apiFail(w, errCatalogNotFound)
		return
	}
	list[0].redactFor(sess)
	w.Header().Set("ETag", catalogETag(list[0].UpdatedAt))
	writeJSON(w, list[0])
}

func (s *Server) apiCatalogSave(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var in catalogInput
	if !decodeJSON(w, r, &in) {
		return
	}
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		if id, ok = pathID(w, r); !ok {
			return
		}
	}
	saved, aid, err := s.saveSoftwareCatalog(withIfMatch(r), c.sess(), id, in)
	switch {
	case isUnique(err):
		problemField(w, http.StatusConflict, "name", "a catalog with this name exists already")
	case err != nil:
		s.apiFail(w, err)
	case aid != 0:
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"approval": aid, "status": "pending"})
	default:
		list, err := loadCatalogs(r.Context(), s.db, `WHERE c.id=$1`, saved)
		if err != nil || len(list) == 0 {
			s.apiFail(w, errors.Join(err, errCatalogNotFound))
			return
		}
		status := http.StatusOK
		if id == 0 {
			status = http.StatusCreated
		}
		w.Header().Set("ETag", catalogETag(list[0].UpdatedAt))
		writeJSONStatus(w, status, list[0])
	}
}

func (s *Server) apiCatalogDelete(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.deleteSoftwareCatalog(withIfMatch(r), c.sess(), id); err != nil {
		s.apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiCatalogGroups lists the directory groups a catalog may target: every
// group for global administrators, for a tenant those with an active member
// bound to a device user of the tenant.
func (s *Server) apiCatalogGroups(w http.ResponseWriter, r *http.Request, c apiCaller) {
	type group struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	cond, args := "TRUE", []any{}
	if sess := c.sess(); sess.TenantOnly() {
		cond, args = tenantGroupCond(1), []any{sess.Tenant}
	}
	list, err := collect(r.Context(), s.db, pgx.RowToStructByPos[group], `SELECT g.id, g.name FROM dir_groups g WHERE `+cond+` ORDER BY lower(g.name), g.id`, args...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, listPage{Items: nonNilSlice(list)})
}

// ---- migration 15 ----

// migrateCatalogs moves the apps' mode and scope into catalogs (migration
// 15): unscoped apps into the shared catalog Standard for all devices,
// scoped ones into one catalog per owner of the blueprints in their scope
// (tenant 1 shared, tenant 1 private, each other tenant), so every device
// gets exactly the apps and modes it got before. A private tenant 1
// blueprint that is an ancestor of shared or tenant blueprints reaches
// other tenants' devices through them: those blueprints join the shared or
// tenant catalog. An app whose scope spans several tenants without a
// shared blueprint is not shared with every tenant: it stays a private app
// of tenant 1 for tenant 1 devices, logged, until an admin decides. Entries take the app's
// signature: the signed message is the same bytes. Pending app approvals
// with a mode or scope run out at once (expireApprovals audits them).
// Icons stored with apps from Flathub count as Flathub's from now on.
func migrateCatalogs(ctx context.Context, tx pgx.Tx) error {
	var standard int64
	if err := tx.QueryRow(ctx, `INSERT INTO catalogs(tenant_id, name, shared, all_devices) VALUES (1, 'Standard', true, true) RETURNING id`).Scan(&standard); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO catalog_entries(catalog_id, app, mode, signature)
		SELECT $1, slug, CASE WHEN mode IN ('available', 'request', 'required') THEN mode ELSE 'available' END, signature
		FROM catalog_apps WHERE cardinality(scope) = 0`, standard); err != nil {
		return err
	}
	type bp struct {
		tenant int64
		shared bool
		name   string
		parent *int64
	}
	bps := map[int64]bp{}
	var bpIDs []int64
	rows, err := tx.Query(ctx, `SELECT id, tenant_id, shared, name, parent_id FROM blueprints ORDER BY id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var b bp
		if err := rows.Scan(&id, &b.tenant, &b.shared, &b.name, &b.parent); err != nil {
			rows.Close()
			return err
		}
		bps[id] = b
		bpIDs = append(bpIDs, id)
	}
	rows.Close()
	sharedT1 := func(id int64) bool { b, ok := bps[id]; return ok && b.tenant == 1 && b.shared }
	// below lists the blueprints other tenants' devices use whose chain holds
	// the private tenant 1 blueprint a: shared ones, and tenant blueprints
	// with no shared one between them and a. A catalog that targets a reaches
	// tenant 1 devices only, so these stand for a there (wideBlueprintsSQL).
	below := func(a int64) []int64 {
		var out []int64
		for _, id := range bpIDs {
			b := bps[id]
			if id == a || b.tenant == 1 && !b.shared {
				continue
			}
			via := false // a shared or tenant blueprint between them stands for a already
			p := b.parent
			for n := 0; p != nil && n < len(bps); n++ {
				if *p == a {
					if !via {
						out = append(out, id)
					}
					break
				}
				via = via || sharedT1(*p) || bps[*p].tenant != 1
				p = bps[*p].parent
			}
		}
		return out
	}
	type scoped struct {
		slug, mode, sig string
		scope           []int64
	}
	rows, err = tx.Query(ctx, `SELECT slug, CASE WHEN mode IN ('available', 'request', 'required') THEN mode ELSE 'available' END, signature, scope
		FROM catalog_apps WHERE cardinality(scope) > 0 ORDER BY slug`)
	if err != nil {
		return err
	}
	var apps []scoped
	for rows.Next() {
		var a scoped
		if err := rows.Scan(&a.slug, &a.mode, &a.sig, &a.scope); err != nil {
			rows.Close()
			return err
		}
		apps = append(apps, a)
	}
	rows.Close()
	names := map[int64]map[string]bool{1: {"Standard": true}}
	made := map[string]int64{}      // kind/tenant/ids -> catalog
	tenantOf := map[int64]int64{}   // catalog -> tenant
	privateT1 := map[int64]bool{}   // catalog -> tenant 1 not shared
	appCats := map[string][]int64{} // app -> its catalogs
	var withheld []string           // apps of several tenants: tenant 1 private
	for _, a := range apps {
		groups := map[string][]int64{} // "kind/tenant" -> blueprint ids
		add := func(key string, id int64) {
			if !slices.Contains(groups[key], id) {
				groups[key] = append(groups[key], id)
			}
		}
		own := map[int64]bool{} // tenants whose blueprints the admin scoped the app to
		var dead []int64
		for _, id := range uniq(a.scope) {
			b, ok := bps[id]
			switch {
			case !ok: // deleted: targets nothing and counts for no tenant
				dead = append(dead, id)
			case b.tenant == 1 && b.shared:
				own[1] = true
				add("t1s/1", id)
			case b.tenant != 1:
				own[b.tenant] = true
				add("tx/"+strconv.FormatInt(b.tenant, 10), id)
			default:
				own[1] = true
				add("t1/1", id)
				for _, d := range below(id) { // other tenants' devices whose chain holds it
					if sharedT1(d) {
						add("t1s/1", d)
					} else {
						add("tx/"+strconv.FormatInt(bps[d].tenant, 10), d)
					}
				}
			}
		}
		if len(groups) == 0 { // only deleted blueprints: a private app of tenant 1 that reaches nothing
			for _, id := range dead {
				add("t1/1", id)
			}
		}
		// an app the admin scoped to several tenants and no shared blueprint
		// would become visible to every tenant as a shared app: it stays a
		// private app of tenant 1, delivered to tenant 1 devices only, until
		// an admin decides. Tenant devices below a private tenant 1 blueprint
		// (below) do not count: that blueprint reaches them already, so its
		// apps become shared like those of a shared child (SRV-1).
		if len(groups["t1s/1"]) == 0 {
			if len(own) > 1 {
				var dropped []string
				for k := range groups {
					if strings.HasPrefix(k, "tx/") {
						dropped = append(dropped, strings.TrimPrefix(k, "tx/"))
						delete(groups, k)
					}
				}
				sort.Strings(dropped)
				slog.Warn("migration 15: app of several tenants kept private to the default tenant, add it to the tenants' catalogs again",
					"app", a.slug, "tenants", strings.Join(dropped, ","))
				withheld = append(withheld, a.slug)
			}
		}
		keys := make([]string, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ids := groups[k]
			slices.Sort(ids)
			key := fmt.Sprint(k, ids)
			cat, ok := made[key]
			if !ok {
				kind, ts, _ := strings.Cut(k, "/")
				live := []int64{} // a deleted blueprint is in no chain: it targets nothing
				tenant, _ := strconv.ParseInt(ts, 10, 64)
				var parts []string
				for _, id := range ids {
					if b, ok := bps[id]; ok {
						parts = append(parts, b.name)
						live = append(live, id)
					} else {
						parts = append(parts, strconv.FormatInt(id, 10))
					}
				}
				base := migratedName(parts)
				if names[tenant] == nil {
					names[tenant] = map[string]bool{}
				}
				name := base
				for i := 2; names[tenant][name]; i++ {
					name = fmt.Sprintf("%s (%d)", base, i)
				}
				names[tenant][name] = true
				if err := tx.QueryRow(ctx, `INSERT INTO catalogs(tenant_id, name, shared, blueprints) VALUES ($1,$2,$3,$4) RETURNING id`,
					tenant, name, kind == "t1s", live).Scan(&cat); err != nil {
					return err
				}
				made[key], tenantOf[cat], privateT1[cat] = cat, tenant, kind == "t1"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO catalog_entries(catalog_id, app, mode, signature) VALUES ($1,$2,$3,$4)`, cat, a.slug, a.mode, a.sig); err != nil {
				return err
			}
			appCats[a.slug] = append(appCats[a.slug], cat)
		}
	}
	// an app belongs to the one tenant whose catalogs hold it; one only in
	// tenant 1 private catalogs stays private; every other one is shared
	if _, err := tx.Exec(ctx, `UPDATE catalog_apps SET tenant_id = 1, shared = true`); err != nil {
		return err
	}
	for slug, cats := range appCats {
		t, priv := tenantOf[cats[0]], true
		for _, c := range cats {
			priv = priv && privateT1[c]
			if tenantOf[c] != t {
				t = 0
			}
		}
		switch {
		case t > 1:
			_, err = tx.Exec(ctx, `UPDATE catalog_apps SET tenant_id = $2, shared = false WHERE slug = $1`, slug, t)
		case t == 1 && priv:
			_, err = tx.Exec(ctx, `UPDATE catalog_apps SET shared = false WHERE slug = $1`, slug)
		}
		if err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE catalog_apps SET shared = false WHERE slug = ANY($1)`, withheld); err != nil {
		return err
	}
	// app approvals filed with a mode or scope: run out now, audited by expireApprovals
	if _, err := tx.Exec(ctx, `UPDATE approvals SET expires_at = now() - interval '1 second'
		WHERE action = 'catalog.save' AND status = 'pending' AND (coalesce(payload->'app'->>'mode', '') <> ''
			OR jsonb_typeof(payload->'app'->'Scope') = 'array' AND jsonb_array_length(payload->'app'->'Scope') > 0)`); err != nil {
		return err
	}
	// icons of Flathub apps stored before Flathub metadata was tracked: a refresh may replace them
	_, err = tx.Exec(ctx, `UPDATE catalog_apps a SET meta_icon_hash = a.icon_hash
		WHERE a.icon IS NOT NULL AND a.icon_hash <> '' AND a.meta_icon_hash = ''
		AND EXISTS (SELECT 1 FROM jsonb_array_elements(a.sources) s WHERE s->>'kind' = 'flatpak' AND coalesce(s->>'remote', '') IN ('', 'flathub'))`)
	return err
}

// migratedName names a migrated catalog after its blueprints, short enough
// that the name with a " (n)" suffix still saves (at most 100 characters):
// "Blueprint: a, b and 7 more".
func migratedName(parts []string) string {
	const room = 92
	for n := len(parts); n > 0; n-- {
		name := "Blueprint: " + strings.Join(parts[:n], ", ")
		if n < len(parts) {
			name += fmt.Sprintf(" and %d more", len(parts)-n)
		}
		if utf8.RuneCountInString(name) <= room {
			return name
		}
	}
	r := []rune("Blueprint: " + parts[0])
	return string(r[:room-1]) + "…"
}
