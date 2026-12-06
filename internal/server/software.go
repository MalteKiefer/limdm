package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Console pages of the software catalog.

// foundRemote is a remote on devices that IT does not manage yet.
type foundRemote struct {
	Name, URL, Title string
	Devices          int
}

// saveCatalogApp validates and stores a catalog app with its audit entry,
// or files it for four eyes approval (pending; an uploaded or removed icon
// goes with the request). The console and the admin API both save through
// here. A new app belongs to the session's tenant (global sessions pick
// one, tenant 1 by default); an existing one keeps its tenant.
func (s *Server) saveCatalogApp(ctx context.Context, sess session, app catalogRow, isNew bool, icon []byte, removeIcon bool) (bool, error) {
	if err := validateApp(app.CatalogApp); err != nil {
		return false, invalid("app", err)
	}
	var base string     // the stored app this change starts from (S3)
	var shared bool     // the stored app is shared
	var storedRisk bool // the stored app is root risk (api.RootRisk)
	if isNew {
		if sess.Tenant != 0 && app.Tenant != 0 && app.Tenant != sess.Tenant {
			return false, errAppTenant
		}
		app.Tenant = cmpOr(cmpOr(sess.Tenant, app.Tenant), defaultTenant)
	} else {
		tx, err := s.db.Begin(ctx)
		if err != nil {
			return false, err
		}
		defer tx.Rollback(ctx)
		var tenant int64
		cond, args := appVisibleCond(sess, 1)
		err = tx.QueryRow(ctx, `SELECT tenant_id, shared FROM catalog_apps a WHERE slug=$1 AND `+cond, append([]any{app.ID}, args...)...).Scan(&tenant, &shared)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return false, errAppExists
		case err != nil:
			return false, err
		case sess.Tenant != 0 && tenant != sess.Tenant:
			return false, errAppGlobal
		}
		if app.Tenant != 0 && app.Tenant != tenant {
			return false, errAppTenant
		}
		app.Tenant = tenant
		if err := checkAppChange(ctx, tx, app); err != nil {
			return false, err
		}
		stored, err := s.catalogApps(ctx, tx, `WHERE slug=$1`, app.ID)
		if err != nil || len(stored) == 0 {
			return false, cmpErr(err, errAppExists)
		}
		base, storedRisk = appHash(stored[0]), api.RootRisk(stored[0].CatalogApp)
		_ = tx.Rollback(ctx) // read only
	}
	if (app.Shared || shared) && (app.Tenant != defaultTenant || sess.TenantOnly() || sess.Role != api.RoleAdmin) {
		return false, errAppShared
	}
	if err := softwareTenant(sess, app.Tenant); err != nil {
		return false, err
	}
	need, err := s.appNeedsApproval(ctx, s.db, app.CatalogApp, sess.Role)
	if err != nil {
		return false, err
	}
	// a software manager taking the root risk out of an app would then
	// remove it, running its approved uninstall hook, without a second person
	storedRisk = storedRisk && sess.Role == api.RoleSoftware
	need = need || storedRisk
	single := false
	if need && (api.RootRisk(app.CatalogApp) || storedRisk) { // the tenant's accepted single admin risk (section 13)
		if single, err = singleAdminApplies(ctx, s.db, sess, app.Tenant); err != nil {
			return false, err
		}
		if single {
			if need, err = s.fourEyesApp(ctx, s.db, app.CatalogApp, sess.Role); err != nil {
				return false, err
			}
		}
	}
	if need { // four eyes (foureyes.go)
		_, err := s.requestApproval(ctx, approvalSession(sess, app.Tenant), "catalog.save", app.ID,
			catalogApproval{App: app, New: isNew, Icon: icon, RemoveIcon: removeIcon, Tenant: app.Tenant, Base: base}, "")
		return err == nil, err
	}
	return false, s.auditAction(withAuditTenant(ctx, app.Tenant), sess.Email, "catalog.save", app.ID, appDetail(app, ""), func(tx pgx.Tx) error {
		if !isNew {
			if err := checkAppChange(ctx, tx, app); err != nil {
				return err
			}
		}
		err := s.writeCatalogApp(ctx, tx, app, isNew)
		if err == nil {
			err = setCatalogIcon(ctx, tx, app.ID, icon, removeIcon)
		}
		if err == nil && single {
			err = s.auditSingleAdmin(ctx, tx, sess, app.Tenant, app.ID, []string{app.ID})
		}
		return err
	})
}

var (
	errAppTenant      = &userError{http.StatusBadRequest, "the tenant of an app cannot change"}
	errAppShared      = &userError{http.StatusBadRequest, "only global administrators share apps, and only those of the default tenant"}
	errAppGlobal      = &userError{http.StatusForbidden, "shared apps are managed by global administrators"}
	errAppUnshare     = &userError{http.StatusConflict, "the app is in catalogs of other tenants or in shared catalogs; remove it there first"}
	errAppLastFlatpak = &userError{http.StatusBadRequest, "the app is in catalogs with user or group targets and needs a Flatpak source"}
)

// validateApp checks an app definition; the mode lives in catalog entries.
func validateApp(a api.CatalogApp) error {
	a.Mode = api.AppAvailable
	return a.Validate()
}

// checkAppChange refuses a change of a stored app that would break the
// catalogs holding it: no longer shared while a shared catalog or one of
// another tenant holds it, or no Flatpak source while a catalog with user
// or group targets holds it.
func checkAppChange(ctx context.Context, tx pgx.Tx, app catalogRow) error {
	var tenant int64
	var others, userLevel, onRequest int
	err := tx.QueryRow(ctx, `SELECT a.tenant_id,
			(SELECT count(*) FROM catalog_entries e JOIN catalogs c ON c.id = e.catalog_id WHERE e.app = a.slug AND (c.shared OR c.tenant_id <> a.tenant_id))::int,
			(SELECT count(*) FROM catalog_entries e JOIN catalogs c ON c.id = e.catalog_id WHERE e.app = a.slug AND (cardinality(c.users) > 0 OR cardinality(c.groups) > 0))::int,
			(SELECT count(*) FROM catalog_entries e WHERE e.app = a.slug AND e.mode = 'request')::int
		FROM catalog_apps a WHERE a.slug = $1 FOR UPDATE OF a`, app.ID).Scan(&tenant, &others, &userLevel, &onRequest)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return errAppExists
	case err != nil:
		return err
	case app.Tenant != tenant:
		return errAppTenant
	case !app.Shared && others > 0:
		return errAppUnshare
	case userLevel > 0 && !slices.ContainsFunc(app.Sources, func(s api.AppSource) bool { return s.Kind == "flatpak" }):
		return errAppLastFlatpak
	case userLevel > 0 && api.RootRisk(app.CatalogApp):
		return errRootRiskUsers
	case onRequest > 0 && api.RootRisk(app.CatalogApp):
		return errRootRiskRequest
	}
	return nil
}

// setCatalogIcon stores an uploaded icon of an app, or removes its icon.
func setCatalogIcon(ctx context.Context, tx pgx.Tx, id string, icon []byte, remove bool) error {
	var err error
	if icon != nil {
		_, err = tx.Exec(ctx, `UPDATE catalog_apps SET icon=$2 WHERE slug=$1`, id, icon)
	} else if remove {
		_, err = tx.Exec(ctx, `UPDATE catalog_apps SET icon=NULL, icon_tried=now() WHERE slug=$1`, id)
	}
	return err
}

var errAppExists = errors.New("app exists or is unknown")

// cmpErr is err, or def when err is nil.
func cmpErr(err, def error) error {
	if err != nil {
		return err
	}
	return def
}

var (
	errRequestOtherRemote  = &userError{http.StatusConflict, "The catalog has this Flatpak from another remote; change the catalog app or deny the request."}
	errRequestNotDelivered = &userError{http.StatusConflict, "The app is paused or no catalog with it reaches the device; change the app or its catalogs first."}
)

// remoteOrFlathub names the remote of a Flatpak source or request, flathub
// when none is given.
func remoteOrFlathub(r string) string {
	if r == "" {
		return "flathub"
	}
	return r
}

// deleteCatalogApp removes an app and its catalog entries; installed
// copies stay. Tenant sessions delete only their tenant's apps.
func (s *Server) deleteCatalogApp(ctx context.Context, sess session, id string) error {
	ctx = s.auditIn(ctx, sess, `SELECT tenant_id FROM catalog_apps WHERE slug=$1`, id)
	return s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		cond, args := appVisibleCond(sess, 1)
		var tenant int64
		var shared bool
		err := tx.QueryRow(ctx, `SELECT tenant_id, shared FROM catalog_apps a WHERE slug=$1 AND `+cond, append([]any{id}, args...)...).Scan(&tenant, &shared)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return "", "", "", "", errAppUnknown
		case err != nil:
			return "", "", "", "", err
		case sess.Tenant != 0 && tenant != sess.Tenant:
			return "", "", "", "", errAppGlobal
		case shared && sess.Role != api.RoleAdmin: // it reaches every tenant
			return "", "", "", "", errAppShared
		}
		if err := softwareTenant(sess, tenant); err != nil {
			return "", "", "", "", err
		}
		if sess.Role == api.RoleSoftware { // removing a Required root risk app uninstalls it fleet wide
			var required bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_entries WHERE app=$1 AND mode='required')`, id).Scan(&required); err != nil {
				return "", "", "", "", err
			}
			un, err := s.uninstallingApps(ctx, tx, []string{id})
			if err != nil {
				return "", "", "", "", err
			}
			if required && un[id] {
				return "", "", "", "", errAdminRemoves
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM catalog_apps WHERE slug=$1`, id)
		return sess.Email, "catalog.delete", id, "", err
	})
}

var errAppUnknown = &userError{http.StatusNotFound, "Unknown app."}

// decideCatalog is the catalog a request decision writes to: one sess may
// edit that reaches the request's device or its requesting user.
func decideCatalog(ctx context.Context, tx pgx.Tx, sess session, id, deviceTenant int64, device, user string) (*softwareCatalog, error) {
	c, err := visibleCatalog(ctx, tx, sess, id)
	if err != nil {
		return nil, err
	}
	if c.Tenant != deviceTenant && (c.Tenant != defaultTenant || !c.Shared) {
		return nil, errCatalogReach
	}
	reach, err := reachingCatalogs(ctx, tx, sess, device, user)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(reach, c.ID) { // checked before a catalog request is filed
		return nil, errCatalogReach
	}
	return &c, nil
}

// reachingCatalogs lists the IDs of the catalogs sess may edit that reach
// the device by a device target, or its local user (an active one, as
// resolveCatalogs counts them) by a user or group target (the request
// list's reaching_catalogs).
func reachingCatalogs(ctx context.Context, tx pgx.Tx, sess session, device, user string) ([]int64, error) {
	d, err := loadReachDevice(ctx, tx, device)
	if errors.Is(err, pgx.ErrNoRows) {
		return []int64{}, nil
	}
	if err != nil {
		return nil, err
	}
	cats, err := editableCatalogs(ctx, tx, sess, d.tenant)
	if err != nil {
		return nil, err
	}
	return d.reaching(cats, user), nil
}

// editableCatalogs are the target rules of the catalogs sess may edit that
// may reach devices of tenant.
func editableCatalogs(ctx context.Context, tx pgx.Tx, sess session, tenant int64) ([]catalogRule, error) {
	rows, err := tx.Query(ctx, `SELECT c.id, c.all_devices, c.devices, c.blueprints, c.tags, c.groups, c.users FROM catalogs c
		WHERE (c.tenant_id = $1 OR c.tenant_id = 1 AND c.shared) AND ($2::bigint = 0 OR c.tenant_id = $2) ORDER BY c.id`, tenant, sess.Tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (catalogRule, error) {
		var c catalogRule
		return c, row.Scan(&c.ID, &c.All, &c.Devices, &c.Blueprints, &c.Tags, &c.Groups, &c.Users)
	})
}

var errCatalogReach = &userError{http.StatusForbidden, "the catalog does not reach the device of the request"}

// catalogWith is the input of a stored catalog with app at mode: added,
// raised from request to available (open), or as it is. changed reports
// whether the entries differ.
func catalogWith(c *softwareCatalog, app, mode string, open bool) (catalogInput, bool) {
	in := catalogInput{Tenant: c.Tenant, Name: c.Name, Description: c.Description, Shared: c.Shared, Targets: c.Targets}
	found, changed := false, false
	for _, e := range c.Entries {
		if e.App == app {
			found = true
			if open && e.Mode == api.AppOnRequest {
				e.Mode, changed = api.AppAvailable, true
			}
		}
		in.Entries = append(in.Entries, catalogEntry{App: e.App, Mode: e.Mode})
	}
	if !found {
		in.Entries, changed = append(in.Entries, catalogEntry{App: app, Mode: mode}), true
	}
	return in, changed
}

// addEntry puts app into the catalog c (catalogWith) as sess: the new
// entry is checked like a catalog save, four eyes per catalogNeedsApproval
// (needsAssign), then written and signed.
func (s *Server) addEntry(ctx context.Context, tx pgx.Tx, sess session, c *softwareCatalog, app, mode string, open bool) error {
	in, changed := catalogWith(c, app, mode, open)
	if !changed {
		return nil
	}
	if err := checkEntries(ctx, tx, c.Tenant, c.Shared, c.Targets, []string{app}); err != nil {
		return err
	}
	if err := rootRiskEntries(ctx, tx, c.Targets, in.Entries); err != nil {
		return err
	}
	need, single, err := s.catalogNeedsApproval(ctx, tx, sess, c.Tenant, c, in)
	if err != nil {
		return err
	}
	if need {
		p := catalogAssignApproval{Catalog: in, ID: c.ID, Tenant: c.Tenant, UpdatedAt: c.UpdatedAt, Global: !sess.TenantOnly()}
		if p.Apps, err = s.boundApps(ctx, tx, in); err != nil {
			return err
		}
		return needsAssign{p}
	}
	if _, err = s.writeCatalog(ctx, tx, c.ID, c.Tenant, in); err == nil && single {
		err = s.auditSingleAdmin(ctx, tx, sess, c.Tenant, c.Name, entryApps(in.Entries))
	}
	return err
}

// decideAppRequest approves (op approve or approve-all) or denies (deny) a
// pending app request of a device sess may see; pgx.ErrNoRows when it is
// unknown, decided or outside. With install an approval has the agent
// install the app at once; without, the user may install it. The audit
// action names which one. With a catalog (required for approve-all and for
// a Flatpak outside the catalog) the app joins that catalog: "on request"
// (approve) or available (approve-all); an app outside the catalog is
// created in the catalog's tenant. A change that needs four eyes files a
// catalog request (its ID returned) and leaves the request pending.
// Approving never changes whether an app is paused.
func (s *Server) decideAppRequest(ctx context.Context, sess session, id int64, op string, install bool, catalogID int64) (int64, error) {
	status := map[string]string{"approve": "approved", "approve-all": "approved", "deny": "denied"}[op]
	if status == "" {
		return 0, pgx.ErrNoRows
	}
	actor := sess.Email
	install = install && status == "approved"
	action := "catalog.request." + op
	if install {
		action += "+install"
	}
	err := s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		var device, app, flatpak, remote, name, summary, user string
		var icon []byte
		var deviceTenant int64
		tcond, targs := tenantCond(sess, "d.tenant_id", 1)
		// a new app is named after what Flathub knows of it
		// (lookupRequestMeta), else after its Flatpak ID: never after the
		// name the device sent, which anyone on the device can choose
		err := tx.QueryRow(ctx, `SELECT q.device_id, coalesce(q.app, ''), q.flatpak, q.remote,
				CASE WHEN q.meta_state='found' AND q.meta_name <> '' THEN q.meta_name ELSE coalesce(nullif(q.flatpak, ''), q.app_name) END,
				CASE WHEN q.meta_state='found' THEN q.meta_summary ELSE '' END, CASE WHEN q.meta_state='found' THEN q.meta_icon END, q.username, d.tenant_id
			FROM catalog_requests q JOIN devices d ON d.id = q.device_id WHERE q.id=$1 AND q.status='pending' AND `+tcond+` FOR UPDATE OF q`,
			append([]any{id}, targs...)...).Scan(&device, &app, &flatpak, &remote, &name, &summary, &icon, &user, &deviceTenant)
		if err != nil {
			return "", "", "", "", err
		}
		if err := softwareTenant(sess, deviceTenant); err != nil {
			return "", "", "", "", err
		}
		if status == "denied" {
			_, err := tx.Exec(ctx, `UPDATE catalog_requests SET status='denied', decided_by=$2, decided_at=now(), install=false WHERE id=$1`, id, actor)
			return actor, action, device, app + flatpak, err
		}
		var cat *softwareCatalog
		if catalogID != 0 {
			if cat, err = decideCatalog(ctx, tx, sess, catalogID, deviceTenant, device, user); err != nil {
				return "", "", "", "", err
			}
		}
		if cat == nil && (op == "approve-all" || flatpak != "") {
			return "", "", "", "", errCatalogNeedsOne
		}
		detail := app
		if flatpak != "" {
			var appRemote string
			err := tx.QueryRow(ctx, `SELECT a.slug, coalesce(src->>'remote', '') FROM catalog_apps a, jsonb_array_elements(a.sources) src
				WHERE src->>'flatpak'=$1 AND (a.tenant_id=$2 OR a.tenant_id=1 AND a.shared) ORDER BY a.tenant_id=$2 DESC, a.slug LIMIT 1`,
				flatpak, cat.Tenant).Scan(&app, &appRemote)
			switch {
			case errors.Is(err, pgx.ErrNoRows): // joins the catalog's tenant
				if app, err = s.slugFor(ctx, tx, name); err != nil {
					return "", "", "", "", err
				}
				src := api.AppSource{Kind: "flatpak", Flatpak: flatpak}
				if remote != "" && remote != "flathub" {
					src.Remote = remote
				}
				doc, _ := json.Marshal([]api.AppSource{src})
				if _, err := tx.Exec(ctx, `INSERT INTO catalog_apps(slug, name, summary, sources, icon, meta_summary, meta_icon_hash, tenant_id, shared, scope)
					VALUES ($1,$2,$3,$4,$5,$3,coalesce(encode(sha256($5::bytea), 'hex'), ''),$6,$7,'{0}')`,
					app, truncate(name, 80), summary, doc, icon, cat.Tenant, cat.Shared); err != nil {
					return "", "", "", "", err
				}
				if err := s.signCatalogApp(ctx, tx, app); err != nil {
					return "", "", "", "", err
				}
			case err != nil:
				return "", "", "", "", err
			case remoteOrFlathub(appRemote) != remoteOrFlathub(remote):
				return "", "", "", "", errRequestOtherRemote
			default:
				if err := s.appIntact(ctx, tx, app, cat.Tenant); err != nil {
					return "", "", "", "", err
				}
			}
			detail = flatpak + " -> " + app
		} else if cat != nil {
			if err := s.appIntact(ctx, tx, app, cat.Tenant); err != nil {
				return "", "", "", "", err
			}
		}
		if cat != nil {
			mode := api.AppOnRequest
			if op == "approve-all" {
				mode = api.AppAvailable
			}
			if err := s.addEntry(ctx, tx, sess, cat, app, mode, op == "approve-all"); err != nil {
				return "", "", "", "", err
			}
			detail += fmt.Sprintf(" catalog #%d", cat.ID)
		}
		var catID *int64
		if cat != nil {
			catID = &cat.ID
		}
		if _, err := tx.Exec(ctx, `UPDATE catalog_requests SET status='approved', decided_by=$2, decided_at=now(), install=$3, app=$4,
			catalog_id=coalesce($5, catalog_id) WHERE id=$1`, id, actor, install, app, catID); err != nil {
			return "", "", "", "", err
		}
		if flatpak != "" || cat != nil {
			// the device (or the requesting user) must get the app: paused,
			// out of reach or not delivered otherwise, the approval would be
			// one it cannot use
			chain, err := deviceChain(ctx, tx, device)
			if err != nil {
				return "", "", "", "", err
			}
			c, err := s.deviceCatalog(ctx, tx, device, chain, nil)
			if err != nil {
				return "", "", "", "", err
			}
			_, ok := findApp(c.Apps, app)
			if sec := userSection(c, user); !ok && sec != nil {
				_, ok = findApp(sec.Apps, app)
			}
			if !ok {
				return "", "", "", "", errRequestNotDelivered
			}
		}
		return actor, action, device, detail, nil
	})
	var na needsAssign
	if errors.As(err, &na) {
		return s.fileCatalogApproval(ctx, sess, na.p)
	}
	return 0, err
}

// saveSoftwareSettings stores the store settings with their audit entry.
func (s *Server) saveSoftwareSettings(ctx context.Context, actor string, set SoftwareSettings) error {
	doc, _ := json.Marshal(set)
	return s.auditAction(ctx, actor, "catalog.settings", "software", string(doc), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('software', $1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, string(doc))
		return err
	})
}

// fleetFlatpak is a Flatpak app installed somewhere in the fleet.
type fleetFlatpak struct {
	ID, Name, Origin string
	Devices          int
}

// fleetFlatpaks lists installed Flatpak apps that no catalog app covers
// yet, with the name and origin most devices report (one device does not
// decide them; importFleetFlatpaks skips an app whose origin differs).
func (s *Server) fleetFlatpaks(ctx context.Context) ([]fleetFlatpak, error) {
	rows, err := s.db.Query(ctx, `SELECT f->>'id', mode() WITHIN GROUP (ORDER BY coalesce(nullif(f->>'name', ''), f->>'id')),
		mode() WITHIN GROUP (ORDER BY coalesce(f->>'origin', '')), count(DISTINCT d.id)
		FROM devices d, jsonb_array_elements(coalesce(d.inventory->'flatpaks', '[]'::jsonb)) f
		WHERE NOT d.retired AND f->>'id' IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM catalog_apps a, jsonb_array_elements(a.sources) src WHERE src->>'flatpak' = f->>'id')
		GROUP BY 1 ORDER BY 4 DESC, 2`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[fleetFlatpak])
}

// slugFor turns an app name into a free catalog ID.
func (s *Server) slugFor(ctx context.Context, tx pgx.Tx, name string) (string, error) {
	base := strings.Trim(nonName.ReplaceAllString(strings.ToLower(name), "-"), "-._")
	base = strings.ReplaceAll(strings.ReplaceAll(base, ".", "-"), "_", "-")
	if len(base) > 40 {
		base = strings.Trim(base[:40], "-")
	}
	if base == "" {
		base = "app"
	}
	slug := base
	for i := 2; ; i++ {
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_apps WHERE slug=$1)`, slug).Scan(&taken); err != nil {
			return "", err
		}
		if !taken {
			return slug, nil
		}
		slug = base + "-" + strconv.Itoa(i)
	}
}

// importFleetFlatpaks adds installed Flatpaks (IDs from fleetFlatpaks) to
// the catalog (default Standard) as apps of its tenant, mode available; devices
// that have them count them as installed and managed from then on. Unknown
// IDs are skipped.
func (s *Server) importFleetFlatpaks(ctx context.Context, sess session, ids []string, catalogID int64) ([]string, error) {
	if sess.TenantOnly() { // the fleet and the duplicate check span every tenant
		return nil, errImportGlobal
	}
	fleet, err := s.fleetFlatpaks(ctx)
	if err != nil {
		return nil, err
	}
	names, origins := map[string]string{}, map[string]string{}
	for _, f := range fleet {
		names[f.ID], origins[f.ID] = f.Name, f.Origin
	}
	var added []string
	err = s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		// one import or app write at a time: the checks below see what a
		// concurrent one added
		if _, err := tx.Exec(ctx, `LOCK TABLE catalog_apps IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return "", "", "", "", err
		}
		if catalogID == 0 {
			if err := tx.QueryRow(ctx, `SELECT id FROM catalogs WHERE tenant_id=1 AND name='Standard'`).Scan(&catalogID); errors.Is(err, pgx.ErrNoRows) {
				return "", "", "", "", errCatalogNeedsOne
			} else if err != nil {
				return "", "", "", "", err
			}
		}
		cat, err := visibleCatalog(ctx, tx, sess, catalogID)
		if err != nil {
			return "", "", "", "", err
		}
		in := catalogInput{Tenant: cat.Tenant, Name: cat.Name, Description: cat.Description, Shared: cat.Shared, Targets: cat.Targets}
		for _, e := range cat.Entries {
			in.Entries = append(in.Entries, catalogEntry{App: e.App, Mode: e.Mode})
		}
		var slugs []string
		for _, id := range ids {
			name, ok := names[id]
			if !ok {
				continue // unknown, already in the catalog or repeated
			}
			delete(names, id)
			var skip bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_apps a, jsonb_array_elements(a.sources) src WHERE src->>'flatpak'=$1)
				OR (SELECT count(DISTINCT coalesce(f->>'origin', '')) FROM devices d, jsonb_array_elements(coalesce(d.inventory->'flatpaks', '[]'::jsonb)) f
					WHERE NOT d.retired AND f->>'id'=$1) > 1`, id).Scan(&skip); err != nil {
				return "", "", "", "", err
			}
			if skip { // added meanwhile, or devices disagree where it comes from
				continue
			}
			src := api.AppSource{Kind: "flatpak", Flatpak: id}
			if o := origins[id]; o != "" && o != "flathub" {
				src.Remote = o // keeps installing from where it came from
			}
			app := api.CatalogApp{Name: truncate(name, 80), Sources: []api.AppSource{src}}
			slug, err := s.slugFor(ctx, tx, name)
			if err != nil {
				return "", "", "", "", err
			}
			app.ID = slug
			if err := validateApp(app); err != nil {
				continue
			}
			doc, _ := json.Marshal(app.Sources)
			// the catalog's tenant, shared only when the catalog is (as addFlathubApp)
			if _, err := tx.Exec(ctx, `INSERT INTO catalog_apps(slug, name, sources, tenant_id, shared, scope) VALUES ($1,$2,$3,$4,$5,'{0}')`, app.ID, app.Name, doc, cat.Tenant, cat.Shared); err != nil {
				return "", "", "", "", err
			}
			if err := s.signCatalogApp(ctx, tx, slug); err != nil {
				return "", "", "", "", err
			}
			in.Entries = append(in.Entries, catalogEntry{App: slug, Mode: api.AppAvailable})
			slugs = append(slugs, slug)
			added = append(added, id)
		}
		if len(slugs) > 0 {
			if err := checkEntries(ctx, tx, cat.Tenant, cat.Shared, cat.Targets, slugs); err != nil {
				return "", "", "", "", err
			}
			if _, err := s.writeCatalog(ctx, tx, cat.ID, cat.Tenant, in); err != nil {
				return "", "", "", "", err
			}
		}
		return sess.Email, "catalog.import", "catalog", strings.Join(added, " ") + fmt.Sprintf(" into catalog #%d", cat.ID), nil
	})
	if err != nil {
		return nil, err
	}
	go s.fetchIcons(context.WithoutCancel(ctx)) // icon, summary and category from Flathub
	return added, nil
}

// saveCatalogRemote validates and stores a managed remote, signed and audited.
func (s *Server) saveCatalogRemote(ctx context.Context, actor string, rem api.CatalogRemote) error {
	if err := rem.Validate(); err != nil {
		return invalid("remote", err)
	}
	doc, _ := json.Marshal(rem)
	return s.auditAction(ctx, actor, "catalog.remote", rem.Name, string(doc), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO catalog_remotes(name, url, title, state, catalog_only) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (name) DO UPDATE SET url=EXCLUDED.url, title=EXCLUDED.title, state=EXCLUDED.state, catalog_only=EXCLUDED.catalog_only, updated_at=now()`,
			rem.Name, rem.URL, rem.Title, rem.State, rem.CatalogOnly)
		if err == nil {
			err = s.signCatalogRemote(ctx, tx, rem.Name)
		}
		return err
	})
}

var errRemoteNotHTTPS = &userError{http.StatusUnprocessableEntity, "Only remotes with an https URL can be allowed."}

// catalogRemoteOp allows, blocks, switches the catalog filter of (filter),
// or stops managing (unmanage) a remote; pgx.ErrNoRows when unknown.
func (s *Server) catalogRemoteOp(ctx context.Context, actor, name, op string) error {
	q := map[string]string{
		// only https remotes may be allowed; a blocked one may have any URL
		"allow":    `UPDATE catalog_remotes SET state='allowed', updated_at=now() WHERE name=$1 AND (url LIKE 'https://%' OR url LIKE 'oci+https://%')`,
		"block":    `UPDATE catalog_remotes SET state='blocked', updated_at=now() WHERE name=$1`,
		"filter":   `UPDATE catalog_remotes SET catalog_only=NOT catalog_only, updated_at=now() WHERE name=$1`,
		"unmanage": `DELETE FROM catalog_remotes WHERE name=$1`,
	}[op]
	if q == "" {
		return pgx.ErrNoRows
	}
	if op == "allow" {
		var u string
		if err := s.db.QueryRow(ctx, `SELECT url FROM catalog_remotes WHERE name=$1`, name).Scan(&u); err == nil &&
			!strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "oci+https://") {
			return errRemoteNotHTTPS
		}
	}
	return s.auditAction(ctx, actor, "catalog.remote."+op, name, "", func(tx pgx.Tx) error {
		if err := s.catalogRemoteIntact(ctx, tx, name); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, q, name)
		if err == nil && tag.RowsAffected() == 0 {
			err = pgx.ErrNoRows
		}
		if err == nil {
			err = s.signCatalogRemote(ctx, tx, name)
		}
		return err
	})
}

var errFlathubDown = &userError{http.StatusBadGateway, "Flathub did not answer; try again later."}

// addFlathubApp puts a Flathub app with its name, summary, category and
// icon into a catalog sess may edit (mode request or required, else
// available). The app belongs to the catalog's tenant, shared when the
// catalog is. An entry that needs four eyes (catalogNeedsApproval) is filed
// as a catalog request after the app was created (pending). errAppExists
// when an app of that tenant has the Flatpak already.
func (s *Server) addFlathubApp(ctx context.Context, sess session, id, mode string, catalogID int64) (string, bool, error) {
	if catalogID == 0 {
		return "", false, errCatalogNeedsOne
	}
	info, err := s.flathubApp(ctx, id)
	app, icon := info.App, info.Icon
	if err != nil {
		s.log.Warn("flathub app lookup failed") // no details: they carry the requested ID
		return "", false, errFlathubDown
	}
	if mode != api.AppOnRequest && mode != api.AppRequired {
		mode = api.AppAvailable
	}
	var slug string
	var assign *catalogAssignApproval
	ctx = s.auditIn(ctx, sess, `SELECT tenant_id FROM catalogs WHERE id=$1`, catalogID)
	err = s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		cat, err := visibleCatalog(ctx, tx, sess, catalogID)
		if err != nil {
			return "", "", "", "", err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_apps a, jsonb_array_elements(a.sources) src
			WHERE src->>'flatpak'=$1 AND (a.tenant_id=$2 OR a.tenant_id=1 AND a.shared))`, id, cat.Tenant).Scan(&exists); err != nil || exists {
			return "", "", "", "", errors.Join(err, errAppExists)
		}
		if slug, err = s.slugFor(ctx, tx, app.Name); err != nil {
			return "", "", "", "", err
		}
		app.ID = slug
		if err := validateApp(app); err != nil {
			return "", "", "", "", err
		}
		doc, _ := json.Marshal(app.Sources)
		// the texts and the icon count as Flathub's (meta_*): a refresh updates them until an admin changes them
		if _, err = tx.Exec(ctx, `INSERT INTO catalog_apps(slug, name, summary, category, sources, icon, icon_tried, meta_summary, meta_category, meta_icon_hash, meta_at, tenant_id, shared, scope)
			VALUES ($1,$2,$3,$4,$5,$6,now(),$3,$4,coalesce(encode(sha256($6::bytea), 'hex'), ''),now(),$7,$8,'{0}')`,
			slug, app.Name, app.Summary, app.Category, doc, icon, cat.Tenant, cat.Shared); err != nil {
			return "", "", "", "", err
		}
		if err := s.signCatalogApp(ctx, tx, slug); err != nil {
			return "", "", "", "", err
		}
		err = s.addEntry(ctx, tx, sess, &cat, slug, mode, false)
		var na needsAssign
		if errors.As(err, &na) { // the app stays without the entry until approved
			assign, err = &na.p, nil
		}
		return sess.Email, "catalog.save", slug, fmt.Sprintf("from Flathub %s into catalog #%d", id, cat.ID), err
	})
	if err == nil && assign != nil {
		_, err = s.fileCatalogApproval(ctx, sess, *assign)
	}
	return slug, assign != nil, err
}
