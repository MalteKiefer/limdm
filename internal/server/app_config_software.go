package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// API of the software catalog and the package repository for the console
// app (/app/config?tab=software, ?tab=packages). Apps, catalogs and
// requests belong to tenants (catalogAPI, catalogs.go); remotes, settings,
// the import of fleet Flatpaks and the Flathub refresh serve the whole
// installation and are managed globally (softwareAPI); packages belong to
// a tenant.

func (s *Server) appConfigSoftwareRoutes(m *http.ServeMux) {
	s.appConfigCatalogRoutes(m)
	s.appConfigInstallerRoutes(m) // installers.go
	s.appConfigUploadRoutes(m)    // uploads.go
	m.HandleFunc("GET /api/v1/software/catalog", s.need("software_read", s.catalogAPI(s.apiCatalog)))
	m.HandleFunc("POST /api/v1/software/apps", s.need("software", s.catalogAPI(s.apiCatalogAppSave)))
	m.HandleFunc("PUT /api/v1/software/apps/{id}", s.need("software", s.catalogAPI(s.apiCatalogAppSave)))
	m.HandleFunc("DELETE /api/v1/software/apps/{id}", s.need("software", s.catalogAPI(s.apiCatalogAppDelete)))
	m.HandleFunc("POST /api/v1/software/import", s.need("admin", s.softwareAPI(s.apiCatalogImport)))
	m.HandleFunc("POST /api/v1/software/refresh", s.need("admin", s.softwareAPI(s.apiCatalogRefresh)))
	m.HandleFunc("GET /api/v1/software/flathub/search", s.need("software_read", s.catalogAPI(func(w http.ResponseWriter, r *http.Request, c apiCaller) { s.flathubSearchJSON(w, r, c.sess().Tenant) })))
	m.HandleFunc("POST /api/v1/software/flathub", s.need("software", s.catalogAPI(s.apiFlathubAdd)))
	m.HandleFunc("GET /api/v1/software/requests", s.need("software_read", s.catalogAPI(s.apiAppRequests)))
	m.HandleFunc("POST /api/v1/software/requests/{id}/{op}", s.need("software", s.catalogAPI(s.apiAppRequestDecide)))
	m.HandleFunc("GET /api/v1/software/remotes", s.need("audit", s.softwareAPI(s.apiRemotes)))
	m.HandleFunc("PUT /api/v1/software/remotes/{name}", s.need("admin", s.softwareAPI(s.apiRemoteSave)))
	m.HandleFunc("POST /api/v1/software/remotes/{name}/{op}", s.need("admin", s.softwareAPI(s.apiRemoteOp)))
	m.HandleFunc("GET /api/v1/software/settings", s.need("audit", s.softwareAPI(s.apiSoftwareSettings)))
	m.HandleFunc("PUT /api/v1/software/settings", s.need("admin", s.softwareAPI(s.apiSoftwareSettingsSave)))
	m.HandleFunc("GET /api/v1/packages", s.need("software_read", s.catalogAPI(s.apiPackages)))
	m.HandleFunc("POST /api/v1/packages", s.need("software", unscopedAPI(s.apiPackageUpload)))
	m.HandleFunc("DELETE /api/v1/packages/{id}", s.need("software", unscopedAPI(s.apiPackageDelete)))
	m.HandleFunc("PUT /api/v1/packages/settings", s.need("admin", unscopedAPI(s.asGlobal(s.apiPackageSettings))))
}

// softwareAPI refuses accounts bound to a tenant and device scoped ones, as
// the console's software pages do (not tenant routes, unscoped).
func (s *Server) softwareAPI(h apiHandlerFunc) apiHandlerFunc {
	return unscopedAPI(func(w http.ResponseWriter, r *http.Request, c apiCaller) {
		if c.sess().TenantOnly() {
			problem(w, http.StatusForbidden, "the software catalog is managed by global administrators")
			return
		}
		// the catalog serves the whole installation: a super admin viewing a
		// tenant acts globally, like globalOnly
		h(w, r.WithContext(withTenant(r.Context(), 0)), c)
	})
}

// deviceScoped reports an account or token limited to some devices: the
// console's scope rule (scoped), and also an admin token that carries scope
// tags. Such callers never change fleet wide configuration.
func deviceScoped(sess session) bool {
	return sess.scoped() || len(sess.Tags) > 0 || len(sess.Groups) > 0
}

// unscopedAPI refuses device scoped callers before the handler reads the
// request body, as the console's unscoped wrapper does for its pages.
func unscopedAPI(h apiHandlerFunc) apiHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, c apiCaller) {
		if deviceScoped(c.sess()) {
			problem(w, http.StatusForbidden, "not available for accounts limited to a device scope")
			return
		}
		h(w, r, c)
	}
}

// apiBodyLimit is the request size the admin API accepts: a package upload
// gets the upload limit and more time, every other request 1 MiB.
func (s *Server) apiBodyLimit(w http.ResponseWriter, r *http.Request) int64 {
	if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/packages/uploads/") { // one chunk (uploads.go)
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Minute))
		return api.UploadChunk
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/policy-library/bundle" { // bundle, sums and signature
		return api.MaxPolicyBundle + 128<<10
	}
	if r.Method != http.MethodPost || r.URL.Path != "/api/v1/packages" {
		return 1 << 20
	}
	c, err := s.packageConfig(r.Context())
	if err != nil {
		return 1 << 20
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(time.Hour))
	_ = rc.SetWriteDeadline(time.Now().Add(time.Hour))
	return int64(c.MaxUploadMB)<<20 + 1<<20
}

// ---- catalog ----

// apiCatalogRef is a catalog holding an app, with the entry's mode.
type apiCatalogRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Mode string `json:"mode"`
}

type apiCatalogApp struct {
	api.CatalogApp
	Mode     string          `json:"-"` // per catalog entry: Catalogs
	Enabled  bool            `json:"enabled"`
	Tenant   int64           `json:"tenant_id"`
	Shared   bool            `json:"shared"`
	Catalogs []apiCatalogRef `json:"catalogs"`
	HasIcon  bool            `json:"has_icon"`
	Updated  time.Time       `json:"updated_at"`
	Installs int             `json:"installs"`
}

type apiFleetFlatpak struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Origin  string `json:"origin"`
	Devices int    `json:"devices"`
}

func (s *Server) apiCatalog(w http.ResponseWriter, r *http.Request, c apiCaller) {
	ctx, sess := r.Context(), c.sess()
	acond, aargs := appVisibleCond(sess, 0)
	apps, err := s.catalogApps(ctx, s.db, `a WHERE `+acond, aargs...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	refs := map[string][]apiCatalogRef{}
	ccond, cargs := sharedCond(sess, "c", 0)
	rows, err := s.db.Query(ctx, `SELECT e.app, c.id, c.name, e.mode FROM catalog_entries e JOIN catalogs c ON c.id = e.catalog_id
		WHERE `+ccond+` ORDER BY lower(c.name), c.id`, cargs...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	for rows.Next() {
		var app string
		var ref apiCatalogRef
		if err := rows.Scan(&app, &ref.ID, &ref.Name, &ref.Mode); err != nil {
			rows.Close()
			s.apiFail(w, err)
			return
		}
		refs[app] = append(refs[app], ref)
	}
	rows.Close()
	counts := map[string]int{}
	dcond, dargs := tenantCond(sess, "d.tenant_id", 0)
	rows, err = s.db.Query(ctx, `SELECT a->>'id', count(*)::int FROM devices d, jsonb_array_elements(coalesce(d.inventory->'apps', '[]'::jsonb)) a
		WHERE NOT d.retired AND (a->>'installed')::boolean AND `+dcond+` GROUP BY 1`, dargs...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			s.apiFail(w, err)
			return
		}
		counts[id] = n
	}
	rows.Close()
	out := []apiCatalogApp{}
	for _, a := range apps {
		a.Signature, a.Seq = "", 0
		if a.Sources == nil {
			a.Sources = []api.AppSource{}
		}
		out = append(out, apiCatalogApp{CatalogApp: a.CatalogApp, Enabled: a.Enabled, Tenant: a.Tenant, Shared: a.Shared,
			Catalogs: nonNilSlice(refs[a.ID]), HasIcon: a.HasIcon, Updated: a.Updated, Installs: counts[a.ID]})
	}
	found := []apiFleetFlatpak{}
	if !sess.TenantOnly() { // fleet wide: the import is global
		fleet, err := s.fleetFlatpaks(ctx)
		if err != nil {
			s.apiFail(w, err)
			return
		}
		for _, f := range fleet {
			found = append(found, apiFleetFlatpak(f))
		}
	}
	var pending int
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM catalog_requests q JOIN devices d ON d.id = q.device_id WHERE q.status='pending' AND `+dcond, dargs...).Scan(&pending)
	writeJSON(w, map[string]any{"items": out, "fleet": found, "pending_requests": pending})
}

func nonNilIDs(v []int64) []int64 {
	if v == nil {
		return []int64{}
	}
	return v
}

// apiCatalogAppInput is a catalog app as the console form edits it. Mode
// and scope moved to catalog entries; a body still sending them is refused.
type apiCatalogAppInput struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Summary    string          `json:"summary"`
	Category   string          `json:"category"`
	Mode       string          `json:"mode"`
	Sources    []api.AppSource `json:"sources"`
	Detect     []string        `json:"detect"`
	Enabled    bool            `json:"enabled"`
	Scope      []int64         `json:"scope"`
	Tenant     int64           `json:"tenant_id"`      // on create, global sessions; else the session's
	Shared     bool            `json:"shared"`         // tenant 1 apps, global sessions
	Icon       []byte          `json:"icon,omitempty"` // PNG, base64
	RemoveIcon bool            `json:"remove_icon"`
}

func (s *Server) apiCatalogAppSave(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var in apiCatalogAppInput
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.Mode != "" || len(in.Scope) > 0 {
		problem(w, http.StatusBadRequest, "mode and scope moved to catalogs")
		return
	}
	isNew := r.Method == http.MethodPost
	if !isNew {
		in.ID = r.PathValue("id")
	}
	if in.Icon != nil {
		if len(in.Icon) == 0 { // validLogo lets empty pass (no logo); an icon is a PNG
			s.apiFail(w, invalid("icon", errors.New("icon: PNG file required")))
			return
		}
		if err := validLogo(in.Icon); err != nil {
			s.apiFail(w, invalid("icon", errors.New(strings.Replace(err.Error(), "logo", "icon", 1))))
			return
		}
	}
	app := catalogRow{CatalogApp: api.CatalogApp{ID: strings.TrimSpace(in.ID), Name: strings.TrimSpace(in.Name), Summary: strings.TrimSpace(in.Summary),
		Category: strings.TrimSpace(in.Category), Sources: in.Sources, Detect: in.Detect}, Enabled: in.Enabled, Tenant: in.Tenant, Shared: in.Shared}
	for i, src := range app.Sources { // as the console form: a vendor key ends with a newline
		for j, rp := range src.Repos {
			if k := strings.TrimSpace(rp.Key); k != "" {
				app.Sources[i].Repos[j].Key = k + "\n"
			}
		}
	}
	pending, err := s.saveCatalogApp(r.Context(), c.sess(), app, isNew, in.Icon, in.RemoveIcon)
	switch {
	case errors.Is(err, errAppExists) && isNew:
		problem(w, http.StatusConflict, "An app with this ID exists already.")
	case errors.Is(err, errAppExists):
		problem(w, http.StatusNotFound, "Unknown app.")
	case err != nil:
		s.apiFail(w, err)
	case pending:
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"status": "pending"})
	default:
		writeJSON(w, map[string]any{"id": app.ID, "status": "saved"})
	}
}

func (s *Server) apiCatalogAppDelete(w http.ResponseWriter, r *http.Request, c apiCaller) {
	if err := s.deleteCatalogApp(r.Context(), c.sess(), r.PathValue("id")); err != nil {
		s.apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiCatalogImport(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var in struct {
		Flatpaks []string `json:"flatpaks"`
		Catalog  int64    `json:"catalog"` // default: Standard
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	added, err := s.importFleetFlatpaks(r.Context(), c.sess(), in.Flatpaks, in.Catalog)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"added": nonNil(added)})
}

// apiCatalogRefresh fetches the Flathub metadata of the catalog and the
// open requests again (refreshCatalogMeta).
func (s *Server) apiCatalogRefresh(w http.ResponseWriter, r *http.Request, c apiCaller) {
	res, err := s.refreshCatalogMeta(r.Context(), c.actor())
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *Server) apiFlathubAdd(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var in struct {
		ID      string `json:"id"`
		Mode    string `json:"mode"`
		Catalog int64  `json:"catalog"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	if !api.ValidFlatpakID(in.ID) {
		s.apiFail(w, invalid("id", errors.New("not a Flatpak application ID")))
		return
	}
	slug, pending, err := s.addFlathubApp(r.Context(), c.sess(), in.ID, in.Mode, in.Catalog)
	switch {
	case errors.Is(err, errAppExists):
		problem(w, http.StatusConflict, "The catalog has this app already.")
	case err != nil:
		s.apiFail(w, err)
	case pending:
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"id": slug, "status": "pending"})
	default:
		writeJSONStatus(w, http.StatusCreated, map[string]any{"id": slug, "status": "saved"})
	}
}

// ---- requests ----

type apiAppRequest struct {
	ID        int64      `json:"id"`
	DeviceID  string     `json:"device_id"`
	Hostname  string     `json:"hostname"`
	App       string     `json:"app"`
	AppName   string     `json:"app_name"`
	User      string     `json:"user"`
	Note      string     `json:"note"`
	Status    string     `json:"status"`
	DecidedBy *string    `json:"decided_by"`
	CreatedAt time.Time  `json:"created_at"`
	DecidedAt *time.Time `json:"decided_at"`
	Flatpak   string     `json:"flatpak"`
	Remote    string     `json:"remote"`
	Install   bool       `json:"install"`       // approved with install by the agent
	State     string     `json:"install_state"` // installed | install_failed, or empty
	Error     string     `json:"install_error"`
	CatalogID *int64     `json:"catalog_id"` // the catalog that made the app requestable, or the one it was approved into
	Catalog   string     `json:"catalog"`
	apiRequestMeta
	PerUser  bool  `json:"per_user"`  // the app reaches only the requesting user, not the device
	TenantID int64 `json:"tenant_id"` // the device's: which catalogs a decision may use
	// pending requests: catalogs the session may edit that reach the device
	// or the requesting user, the ones a decision may use (requestReach)
	ReachingCatalogs []int64 `json:"reaching_catalogs"`
}

// apiRequestMeta is what Flathub says about a requested Flatpak
// (lookupRequestMeta); the icon is at /devices/{device}/requests/{id}/icon.
type apiRequestMeta struct {
	MetaState     string `json:"meta_state"` // "" pending, found, not_found, error, unchecked (other remote)
	MetaName      string `json:"meta_name"`
	MetaSummary   string `json:"meta_summary"`
	MetaDeveloper string `json:"meta_developer"`
	MetaIcon      bool   `json:"meta_icon"`
}

// requestMetaCols are the columns of apiRequestMeta.
const requestMetaCols = `q.meta_state, q.meta_name, q.meta_summary, q.meta_developer, q.meta_icon IS NOT NULL`

func (s *Server) apiAppRequests(w http.ResponseWriter, r *http.Request, c apiCaller) {
	ctx := r.Context()
	cond, args := tenantCond(c.sess(), "d.tenant_id", 0)
	rows, err := s.db.Query(ctx, `SELECT q.id, q.device_id, d.hostname, coalesce(q.app, ''), coalesce(a.name, q.app_name), q.username, q.note, q.status,
		q.decided_by, q.created_at, q.decided_at, q.flatpak, q.remote, q.install AND q.status='approved', q.install_state, q.install_error,
		q.catalog_id, coalesce(k.name, ''), `+requestMetaCols+`, false, d.tenant_id, '{}'::bigint[]
		FROM catalog_requests q JOIN devices d ON d.id=q.device_id LEFT JOIN catalog_apps a ON a.slug=q.app LEFT JOIN catalogs k ON k.id=q.catalog_id
		WHERE `+cond+` ORDER BY (q.status='pending') DESC, q.created_at DESC LIMIT 300`, args...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[apiAppRequest])
	if err != nil {
		s.apiFail(w, err)
		return
	}
	var qs []reachQuery
	var at []int
	for i, q := range list {
		list[i].ReachingCatalogs = []int64{}
		if q.Status == "pending" {
			qs, at = append(qs, reachQuery{Device: q.DeviceID, User: q.User, App: q.App}), append(at, i)
			if q.Flatpak != "" {
				qs[len(qs)-1].App = "" // not in a catalog yet: nothing to be per user
			}
		}
	}
	reach, err := s.requestReach(ctx, c.sess(), qs)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	for j, i := range at {
		list[i].PerUser, list[i].ReachingCatalogs = reach[j].PerUser, reach[j].Catalogs
	}
	writeJSON(w, listPage{Items: nonNilSlice(list)})
}

// reachQuery is a pending request to decide: its device, the requesting
// local user and the catalog app ("" for a Flatpak outside the catalog).
type reachQuery struct{ Device, User, App string }

// reachAnswer: whether the app reaches only the requesting user (a user
// section, as resolveCatalogs finds it) and the catalogs sess may edit
// that reach the device or the user (reachingCatalogs).
type reachAnswer struct {
	PerUser  bool
	Catalogs []int64
}

// reachDevice is where a device stands for catalog targets.
type reachDevice struct {
	id     string
	tenant int64
	tags   []string
	chain  []int64            // blueprint chain with the originals of pilot copies
	emails map[string]string  // local username -> lower email, active users only
	groups map[string][]int64 // lower email -> directory groups of the bound person
}

func (d *reachDevice) userMatch(c catalogRule, user string) bool {
	e, ok := d.emails[user]
	return ok && (slices.Contains(c.Users, e) || slices.ContainsFunc(c.Groups, func(g int64) bool { return slices.Contains(d.groups[e], g) }))
}

// reaching lists the IDs of cats that reach the device or its user.
func (d *reachDevice) reaching(cats []catalogRule, user string) []int64 {
	out := []int64{}
	for _, c := range cats {
		if c.deviceMatch(d.id, d.tags, d.chain) || user != "" && d.userMatch(c, user) {
			out = append(out, c.ID)
		}
	}
	return out
}

// requestReach answers qs: the reaching catalogs as decideCatalog checks
// them (reachingCatalogs) and per_user, from one device load per device
// and the catalog rules read once per tenant, instead of a full catalog
// resolution per request.
// ponytail: still a few queries per device with pending requests (chain,
// pilots, users, groups); batch them or cache chains per blueprint if
// lists get big.
func (s *Server) requestReach(ctx context.Context, sess session, qs []reachQuery) ([]reachAnswer, error) {
	out := make([]reachAnswer, len(qs))
	if len(qs) == 0 {
		return out, nil
	}
	err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rules := map[int64][]catalogRule{} // device tenant -> eligibleCatalogs
		edit := map[int64][]catalogRule{}  // device tenant -> editableCatalogs
		devs := map[string]*reachDevice{}
		for i, q := range qs {
			out[i].Catalogs = []int64{}
			d, ok := devs[q.Device]
			if !ok {
				var err error
				if d, err = loadReachDevice(ctx, tx, q.Device); errors.Is(err, pgx.ErrNoRows) {
					d = nil // gone meanwhile
				} else if err != nil {
					return err
				}
				devs[q.Device] = d
			}
			if d == nil {
				continue
			}
			cats, ok := edit[d.tenant]
			if !ok {
				var err error
				if cats, err = editableCatalogs(ctx, tx, sess, d.tenant); err != nil {
					return err
				}
				edit[d.tenant] = cats
			}
			out[i].Catalogs = d.reaching(cats, q.User)
			if q.App == "" || q.User == "" {
				continue
			}
			rs, ok := rules[d.tenant]
			if !ok {
				var err error
				if rs, err = eligibleCatalogs(ctx, tx, d.tenant, ""); err != nil {
					return err
				}
				rules[d.tenant] = rs
			}
			// as resolveCatalogs: a user section holds an app stronger
			// there than on the device
			dev, usr := 0, 0
			for _, r := range rs {
				devMatch := r.deviceMatch(d.id, d.tags, d.chain)
				if !devMatch && !d.userMatch(r, q.User) {
					continue
				}
				for j, app := range r.Apps {
					if app != q.App {
						continue
					}
					if rank := modeRank[r.Entries[j].Mode]; devMatch {
						dev = max(dev, rank)
					} else {
						usr = max(usr, rank)
					}
				}
			}
			out[i].PerUser = usr > dev
		}
		return nil
	})
	return out, err
}

// loadReachDevice reads tags, tenant, blueprint chain and active users of
// a device the way resolveCatalogs does.
func loadReachDevice(ctx context.Context, tx pgx.Tx, id string) (*reachDevice, error) {
	d := &reachDevice{id: id, emails: map[string]string{}, groups: map[string][]int64{}}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT tenant_id, tags, coalesce(users, '[]') FROM devices WHERE id=$1`, id).Scan(&d.tenant, &d.tags, &raw); err != nil {
		return nil, err
	}
	chain, err := deviceChain(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if d.chain, err = chainIDs(ctx, tx, chain); err != nil {
		return nil, err
	}
	var users []api.User
	if err := json.Unmarshal(raw, &users); err != nil {
		return nil, err
	}
	if users, err = activeUsers(ctx, tx, id, users); err != nil {
		return nil, err
	}
	var emails []string
	for _, u := range users {
		if u.Username != "" {
			e := api.LowerEmail(u.Email)
			d.emails[u.Username], emails = e, append(emails, e)
		}
	}
	if len(emails) == 0 {
		return d, nil
	}
	// groups of the person an entry is bound to, never of whoever holds the
	// address now (directory.go)
	rows, err := tx.Query(ctx, `SELECT e, coalesce((SELECT array_agg(m.group_id) FROM dir_members m
			WHERE m.user_id = CASE WHEN dir_identity_active(d.users_bind->>e) THEN split_part(d.users_bind->>e, ':', 1)::bigint END), '{}')
		FROM unnest($2::text[]) e JOIN devices d ON d.id=$1`, id, emails)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e string
		var g []int64
		if err := rows.Scan(&e, &g); err != nil {
			return nil, err
		}
		d.groups[e] = g
	}
	return d, rows.Err()
}

func (s *Server) apiAppRequestDecide(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		Install bool  `json:"install"` // approve: the agent installs the app at once
		Catalog int64 `json:"catalog"` // the catalog the app joins (approve-all, or a Flatpak outside the catalog)
	}
	if r.ContentLength != 0 && !decodeJSON(w, r, &in) {
		return
	}
	aid, err := s.decideAppRequest(r.Context(), c.sess(), id, r.PathValue("op"), in.Install, in.Catalog)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		problem(w, http.StatusNotFound, "no pending request with this ID")
	case err != nil:
		s.apiFail(w, err)
	case aid != 0:
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"id": id, "approval": aid, "status": "pending"})
	default:
		writeJSON(w, map[string]any{"id": id, "status": "decided"})
	}
}

// ---- remotes and settings ----

type apiRemote struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Title       string `json:"title"`
	State       string `json:"state"`
	CatalogOnly bool   `json:"catalog_only"`
	Devices     int    `json:"devices"`
	Managed     bool   `json:"managed"`
}

func (s *Server) apiRemotes(w http.ResponseWriter, r *http.Request, c apiCaller) {
	ctx := r.Context()
	managed, err := s.catalogRemotes(ctx, s.db)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	counts := map[string]int{}
	rows, err := s.db.Query(ctx, `SELECT r->>'name', count(DISTINCT d.id)::int FROM devices d, jsonb_array_elements(coalesce(d.inventory->'flatpak_remotes', '[]'::jsonb)) r
		WHERE NOT d.retired AND NOT coalesce((r->>'disabled')::boolean, false) GROUP BY 1`)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	for rows.Next() {
		var n string
		var k int
		if err := rows.Scan(&n, &k); err != nil {
			rows.Close()
			s.apiFail(w, err)
			return
		}
		counts[n] = k
	}
	rows.Close()
	out := []apiRemote{}
	for _, m := range managed {
		out = append(out, apiRemote{m.Name, m.URL, m.Title, m.State, m.CatalogOnly, counts[m.Name], true})
	}
	rows, err = s.db.Query(ctx, `SELECT r->>'name', mode() WITHIN GROUP (ORDER BY r->>'url'), mode() WITHIN GROUP (ORDER BY coalesce(r->>'title', '')), count(DISTINCT d.id)::int
		FROM devices d, jsonb_array_elements(coalesce(d.inventory->'flatpak_remotes', '[]'::jsonb)) r
		WHERE NOT d.retired AND NOT EXISTS (SELECT 1 FROM catalog_remotes c WHERE c.name = r->>'name')
		GROUP BY 1 ORDER BY 4 DESC, 1`)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[foundRemote])
	if err != nil {
		s.apiFail(w, err)
		return
	}
	for _, f := range found {
		out = append(out, apiRemote{Name: f.Name, URL: f.URL, Title: f.Title, Devices: f.Devices})
	}
	writeJSON(w, listPage{Items: out})
}

func (s *Server) apiRemoteSave(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var in apiRemote
	if !decodeJSON(w, r, &in) {
		return
	}
	rem := api.CatalogRemote{Name: r.PathValue("name"), URL: strings.TrimSpace(in.URL), Title: truncate(strings.TrimSpace(in.Title), 80),
		State: firstNonEmpty(in.State, "allowed"), CatalogOnly: in.CatalogOnly}
	if err := s.saveCatalogRemote(r.Context(), c.actor(), rem); err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"name": rem.Name, "status": "saved"})
}

func (s *Server) apiRemoteOp(w http.ResponseWriter, r *http.Request, c apiCaller) {
	err := s.catalogRemoteOp(r.Context(), c.actor(), r.PathValue("name"), r.PathValue("op"))
	if errors.Is(err, pgx.ErrNoRows) {
		problem(w, http.StatusNotFound, "remote not found")
		return
	}
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"name": r.PathValue("name"), "status": "saved"})
}

func (s *Server) apiSoftwareSettings(w http.ResponseWriter, r *http.Request, c apiCaller) {
	set, err := s.softwareSettings(r.Context(), s.db)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, set)
}

func (s *Server) apiSoftwareSettingsSave(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var set SoftwareSettings
	if !decodeJSON(w, r, &set) {
		return
	}
	if err := s.saveSoftwareSettings(r.Context(), c.actor(), set); err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, set)
}

// ---- packages ----

type apiPackage struct {
	ID         int64     `json:"id"`
	Tenant     int64     `json:"tenant_id"`
	SHA256     string    `json:"sha256"`
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	Kind       string    `json:"kind"`
	Filename   string    `json:"filename"`
	Store      string    `json:"store"`
	Size       int64     `json:"size"`
	UploadedBy string    `json:"uploaded_by"`
	ApprovedBy *string   `json:"approved_by"`
	CreatedAt  time.Time `json:"created_at"`
	Usage      []string  `json:"usage"`   // library items that install it
	Snippet    string    `json:"snippet"` // payload of a library item that installs it
}

// apiPackageS3 is the S3 store without its sealed secrets; a save keeps the
// stored secret unless secret is set.
type apiPackageS3 struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Prefix    string `json:"prefix"`
	AccessKey string `json:"access_key"`
	PathStyle bool   `json:"path_style"`
	Secret    string `json:"secret,omitempty"`
}

type apiPackageConfig struct {
	MaxUploadMB int           `json:"max_upload_mb"`
	QuotaMB     int           `json:"quota_mb"`
	QuotaCount  int           `json:"quota_count"`
	Store       string        `json:"store"` // local or s3
	S3          *apiPackageS3 `json:"s3,omitempty"`
}

func (s *Server) apiPackages(w http.ResponseWriter, r *http.Request, c apiCaller) {
	ctx, sess := r.Context(), c.sess()
	tcond, targs := tenantCond(sess, "a.tenant_id", 0)
	icond, _ := tenantCond(sess, "i.tenant_id", 0)
	rows, err := s.db.Query(ctx, `SELECT a.id, a.tenant_id, a.sha256, a.name, a.version, a.kind, a.filename, a.store, a.size, a.uploaded_by, a.approved_by, a.created_at,
		coalesce((SELECT array_agg(i.name ORDER BY i.name) FROM library_items i WHERE i.type = '`+api.TypeArtifacts+`' AND `+icond+`
			AND i.payload->'artifacts' @> jsonb_build_array(jsonb_build_object('sha256', a.sha256))), '{}')
		FROM artifacts a WHERE `+tcond+` ORDER BY a.name, a.created_at DESC`, targs...)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[artifactRow])
	if err != nil {
		s.apiFail(w, err)
		return
	}
	cfg, err := s.packageConfig(ctx)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	out := []apiPackage{}
	var used, count int64
	for _, a := range list {
		if a.Tenant == ownerTenant(ctx) {
			used += a.Size
			count++
		}
		out = append(out, apiPackage{a.ID, a.Tenant, a.SHA256, a.Name, a.Version, a.Kind, a.Filename, a.Store, a.Size, a.UploadedBy, a.ApprovedBy,
			a.CreatedAt, nonNil(a.Usage), a.Snippet()})
	}
	conf := apiPackageConfig{MaxUploadMB: cfg.MaxUploadMB, QuotaMB: cfg.QuotaMB, QuotaCount: cfg.QuotaCount, Store: "local"}
	if cfg.S3 != nil {
		conf.Store = "s3"
	}
	if cfg.S3 != nil && !sess.TenantOnly() { // the store is installation wide: global admins manage it
		conf.S3 = &apiPackageS3{Endpoint: cfg.S3.Endpoint, Region: cfg.S3.Region, Bucket: cfg.S3.Bucket, Prefix: cfg.S3.Prefix, AccessKey: cfg.S3.AccessKey, PathStyle: cfg.S3.PathStyle}
	}
	writeJSON(w, map[string]any{"items": out, "config": conf, "used_bytes": used, "used_count": count, "kinds": api.ArtifactKinds,
		"four_eyes": s.settings().FourEyes, "global": !sess.TenantOnly(), "type": api.TypeArtifacts})
}

// apiPackageUpload takes a multipart form as the console page does: name,
// version, kind, reason and file.
func (s *Server) apiPackageUpload(w http.ResponseWriter, r *http.Request, c apiCaller) {
	f, hdr, err := r.FormFile("file")
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			problem(w, http.StatusRequestEntityTooLarge, "the file is larger than the upload limit")
			return
		}
		s.apiFail(w, invalid("file", errors.New("choose a file (at most the upload limit)")))
		return
	}
	defer f.Close()
	pending, err := s.storeUpload(r.Context(), c.sess(), r.FormValue("name"), r.FormValue("version"), r.FormValue("kind"), hdr.Filename, f, r.FormValue("reason"))
	if err != nil {
		s.apiFail(w, err)
		return
	}
	status := "uploaded"
	if pending {
		status = "pending"
	}
	writeJSONStatus(w, http.StatusCreated, map[string]any{"status": status})
}

func (s *Server) apiPackageDelete(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := s.deletePackage(r.Context(), c.sess(), id); err != nil {
		s.apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiPackageSettings saves the limits and the store through the console's
// target logic (target seals the S3 secret, keeps the stored one).
func (s *Server) apiPackageSettings(w http.ResponseWriter, r *http.Request, c apiCaller) {
	if !backupAdmin(c.sess()) {
		problem(w, http.StatusForbidden, "the package store is managed by global administrators")
		return
	}
	var in apiPackageConfig
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	cur, err := s.packageConfig(ctx)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	next := cur
	next.MaxUploadMB, next.QuotaMB, next.QuotaCount, next.S3 = in.MaxUploadMB, in.QuotaMB, in.QuotaCount, nil
	if in.Store == "s3" {
		if in.S3 == nil {
			s.apiFail(w, invalid("s3", errors.New("the S3 store needs endpoint, bucket and access key")))
			return
		}
		t, err := s.target(targetInput{StoreTarget: StoreTarget{Name: "packages", Kind: "s3", Endpoint: in.S3.Endpoint, Region: in.S3.Region,
			Bucket: in.S3.Bucket, Prefix: in.S3.Prefix, AccessKey: in.S3.AccessKey, PathStyle: in.S3.PathStyle}, Secret: in.S3.Secret}, cur.S3)
		if err != nil {
			s.apiFail(w, err)
			return
		}
		next.S3 = &t
	}
	if err := s.savePackageConfig(ctx, c.actor(), cur, next); err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"status": "saved", "max_upload_mb": next.MaxUploadMB, "quota_mb": next.QuotaMB, "quota_count": next.QuotaCount,
		"store": map[bool]string{true: "s3", false: "local"}[next.S3 != nil]})
}
