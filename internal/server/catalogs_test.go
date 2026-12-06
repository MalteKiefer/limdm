package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// catalogFix is a fresh multi tenant installation: tenants 2 and 3, a
// global admin, a second global admin, and admins of tenants 2 and 3.
type catalogFix struct {
	t                    *testing.T
	s                    *Server
	db                   *pgxpool.Pool
	ctx                  context.Context
	root, second, t2, t3 func(method, path, body string) (int, string)
}

func newCatalogFix(t *testing.T) *catalogFix {
	t.Helper()
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	prev, prevOld := itemKey, itemPrevKey
	itemKey, itemPrevKey = testCmdKey, nil
	t.Cleanup(func() { itemKey, itemPrevKey = prev, prevOld })
	f := &catalogFix{t: t, db: resetDB(t, dsn), ctx: context.Background()}
	f.s = &Server{db: f.db, cmdKey: testCmdKey, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", StaleAfter: 24 * time.Hour, MultiTenant: true, SessionKey: bytes.Repeat([]byte{7}, 32),
	}}
	f.s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, OIDCIssuer: "https://idp.test", OIDCClientID: "x"}, auth: &oidcAuth{}})
	f.exec(`INSERT INTO tenants(id, name) VALUES (2, 'two'), (3, 'three')`)
	f.exec(`INSERT INTO console_users(email, role, tenant_id) VALUES ('root@msp.test', 'admin', NULL), ('second@msp.test', 'admin', NULL),
		('a@two.test', 'admin', 2), ('b@three.test', 'admin', 3)`)
	srv := httptest.NewServer(f.s.AdminHandler())
	t.Cleanup(srv.Close)
	now := time.Now()
	f.root = consoleAPI(t, f.s, srv.URL, session{Email: "root@msp.test", Role: "admin", IAT: now, Last: now})
	f.second = consoleAPI(t, f.s, srv.URL, session{Email: "second@msp.test", Role: "admin", IAT: now, Last: now})
	f.t2 = consoleAPI(t, f.s, srv.URL, session{Email: "a@two.test", Role: "admin", Tenant: 2, IAT: now, Last: now})
	f.t3 = consoleAPI(t, f.s, srv.URL, session{Email: "b@three.test", Role: "admin", Tenant: 3, IAT: now, Last: now})
	return f
}

func (f *catalogFix) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(f.ctx, q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *catalogFix) id(q string) int64 {
	f.t.Helper()
	var id int64
	if err := f.db.QueryRow(f.ctx, q).Scan(&id); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return id
}

// device adds a device of tenant with tags and users (bound now).
func (f *catalogFix) device(id string, tenant int64, tags []string, users string) {
	f.t.Helper()
	f.exec(`INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id, tags, users, agent_version)
		VALUES ($1, $1, now() + interval '1 year', $1, $2, $3, $4::jsonb, '0.46.0')`, id, tenant, append([]string{}, tags...), users)
	f.exec(`UPDATE devices SET users_bind = device_users_bind(users, '{}') WHERE id=$1`, id)
}

// app adds an app with a Flatpak source, signed as an app save signs it.
func (f *catalogFix) app(slug string, tenant int64, shared bool) {
	f.t.Helper()
	f.exec(`INSERT INTO catalog_apps(slug, name, sources, tenant_id, shared) VALUES ($1, $1, $2, $3, $4)`,
		slug, `[{"kind":"flatpak","flatpak":"org.test.`+strings.ReplaceAll(slug, "-", "")+`"}]`, tenant, shared)
	f.sign(slug)
}

// sign signs an app as an app save does, after the test changed it.
func (f *catalogFix) sign(slug string) {
	f.t.Helper()
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error { return f.s.signCatalogApp(f.ctx, tx, slug) }); err != nil {
		f.t.Fatal(err)
	}
}

// catalog saves a catalog as the session and returns its ID (0 when not 201).
func (f *catalogFix) catalog(call func(method, path, body string) (int, string), body string) (int64, int, string) {
	f.t.Helper()
	code, out := call("POST", "/api/v1/software/catalogs", body)
	var c struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal([]byte(out), &c)
	return c.ID, code, out
}

func (f *catalogFix) delivered(dev string, chain ...int64) *api.Catalog {
	f.t.Helper()
	tx, err := f.db.Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	var bps []blueprintRec
	for _, b := range chain {
		bps = append(bps, blueprintRec{ID: b})
	}
	c, err := f.s.deviceCatalog(f.ctx, tx, dev, bps, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func modes(apps []api.CatalogApp) map[string]string {
	out := map[string]string{}
	for _, a := range apps {
		out[a.ID] = a.Mode
	}
	return out
}

func sectionModes(c *api.Catalog, user string) map[string]string {
	if sec := userSection(c, user); sec != nil {
		return modes(sec.Apps)
	}
	return map[string]string{}
}

// TestMigrateCatalogsEquivalent: migration 15 delivers per device the same
// apps, modes and signatures as the scopes did, keeps other tenants'
// apps and blueprint names hidden, expires app approvals with a mode and
// marks Flathub icons as Flathub's.
func TestMigrateCatalogsEquivalent(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	f.exec(`DELETE FROM catalogs`)
	f.exec(`DELETE FROM catalog_apps`)
	sh := f.id(`INSERT INTO blueprints(name, tenant_id, shared) VALUES ('shared-bp', 1, true) RETURNING id`)
	priv := f.id(`INSERT INTO blueprints(name, tenant_id) VALUES ('private-bp', 1) RETURNING id`)
	b2 := f.id(`INSERT INTO blueprints(name, tenant_id) VALUES ('two-bp', 2) RETURNING id`)
	b3 := f.id(`INSERT INTO blueprints(name, tenant_id) VALUES ('three-secret', 3) RETURNING id`)
	pilot := f.id(`INSERT INTO blueprints(name, tenant_id) VALUES ('private-bp.pilot', 1) RETURNING id`)
	// a private tenant 1 blueprint that other tenants' devices have in their
	// chain through a shared child (SRV-1)
	wideP := f.id(`INSERT INTO blueprints(name, tenant_id) VALUES ('wide-private', 1) RETURNING id`)
	wideS := f.id(fmt.Sprintf(`INSERT INTO blueprints(name, tenant_id, shared, parent_id) VALUES ('wide-shared', 1, true, %d) RETURNING id`, wideP))
	// and one with a tenant 2 child: its apps reach that tenant too (R-SEC-1)
	wideQ := f.id(`INSERT INTO blueprints(name, tenant_id) VALUES ('wide-private-2', 1) RETURNING id`)
	wideT := f.id(fmt.Sprintf(`INSERT INTO blueprints(name, tenant_id, parent_id) VALUES ('wide-tenant', 2, %d) RETURNING id`, wideQ))
	var many []int64 // their names joined are far over 100 characters
	for i := range 12 {
		many = append(many, f.id(fmt.Sprintf(`INSERT INTO blueprints(name, tenant_id, shared) VALUES ('a-rather-long-blueprint-name-%02d', 1, true) RETURNING id`, i)))
	}
	type legacy struct {
		slug, mode string
		enabled    bool
		scope      []int64
	}
	apps := []legacy{
		{"open", "available", true, nil}, {"paused", "required", false, nil}, {"forced", "required", true, []int64{sh}},
		{"private", "request", true, []int64{priv}}, {"mixed", "available", true, []int64{sh, priv, b2, b3}},
		{"two-only", "available", true, []int64{b2}}, {"two-also", "request", true, []int64{b2}}, {"three-only", "request", true, []int64{b3}},
		{"dead", "available", true, []int64{999999}}, {"long", "available", true, many},
		{"vpn", "required", true, []int64{wideP}}, {"vpn2", "required", true, []int64{wideQ}},
		// a deleted blueprint in the scope counts for no tenant (R-SEC-2)
		{"two-stale", "required", true, []int64{b2, 999999}},
		// several tenants without a shared blueprint: not shared with every tenant (SEC-1)
		{"two-three", "available", true, []int64{b2, b3}}, {"priv-two", "request", true, []int64{priv, b2}},
	}
	withheld := []string{"two-three", "priv-two"} // kept for tenant 1 devices only
	png := testPNG(t, 4)
	for i, a := range apps {
		app := api.CatalogApp{ID: a.slug, Name: a.slug, Mode: a.mode, Sources: []api.AppSource{{Kind: "flatpak", Flatpak: "org.test.App" + fmt.Sprint(i)}}, Seq: int64(100 + i)}
		f.exec(`INSERT INTO catalog_apps(slug, name, mode, enabled, scope, sources, seq, signature, icon) VALUES ($1,$1,$2,$3,$4,$5,$6,$7,$8)`,
			a.slug, a.mode, a.enabled, append([]int64{}, a.scope...), mustJSON(app.Sources), app.Seq, signData(api.CatalogAppSigned(app)), png)
	}
	f.device("t1", 1, nil, "[]")
	f.device("t1p", 1, nil, "[]")
	f.device("t2", 2, nil, "[]")
	f.device("t3", 3, nil, "[]")
	f.device("t2w", 2, nil, "[]")
	f.device("t1w", 1, nil, "[]")
	f.device("t2t", 2, nil, "[]")
	f.exec(`INSERT INTO blueprint_pilots(pilot_id, blueprint_id, device_id, created_by) VALUES ($1, $2, 't1p', 'a')`, pilot, priv)
	chains := map[string][]int64{"t1": {priv}, "t1p": {pilot}, "t2": {sh, b2}, "t3": {sh, b3}, "t2w": {wideP, wideS}, "t1w": {wideP}, "t2t": {wideQ, wideT}}
	// before: enabled and (unscoped or scope meets chain and pilot originals)
	want := map[string]map[string]string{}
	for dev, chain := range chains {
		in := append([]int64{}, chain...)
		if dev == "t1p" {
			in = append(in, priv)
		}
		want[dev] = map[string]string{}
		for _, a := range apps {
			if !strings.HasPrefix(dev, "t1") && slices.Contains(withheld, a.slug) { // other tenants' devices
				continue
			}
			if a.enabled && (len(a.scope) == 0 || slices.ContainsFunc(a.scope, func(b int64) bool { return slices.Contains(in, b) })) {
				want[dev][a.slug] = a.mode
			}
		}
	}
	f.exec(`INSERT INTO approvals(action, target, payload, requested_by, expires_at, status) VALUES
		('catalog.save', 'open', '{"app":{"id":"open","mode":"required","Scope":[]}}', 'x@msp.test', now() + interval '1 hour', 'pending')`)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateCatalogs(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for dev, chain := range chains {
		c := f.delivered(dev, chain...)
		if got := modes(c.Apps); !mapsEqual(got, want[dev]) {
			t.Errorf("%s: delivered %v, want %v", dev, got, want[dev])
		}
		for _, a := range c.Apps {
			var sig string
			db.QueryRow(ctx, `SELECT signature FROM catalog_apps WHERE slug=$1`, a.ID).Scan(&sig)
			if a.Signature != sig || a.Catalog == "" {
				t.Errorf("%s %s: signature or catalog not carried over", dev, a.ID)
			}
		}
	}
	if m := modes(f.delivered("t2w", wideP, wideS).Apps); m["vpn"] != "required" {
		t.Errorf("app of a private ancestor of a shared blueprint lost on a tenant device: %v", m)
	}
	if m := modes(f.delivered("t2t", wideQ, wideT).Apps); m["vpn2"] != "required" || m["two-stale"] != "" {
		t.Errorf("app of a private ancestor of a tenant blueprint lost on a tenant device: %v", m)
	}
	if m := modes(f.delivered("t2", sh, b2).Apps); m["two-stale"] != "required" {
		t.Errorf("tenant app with a deleted blueprint in its scope lost: %v", m)
	}
	var n int
	db.QueryRow(ctx, `SELECT count(*) FROM catalog_apps WHERE slug = 'two-stale' AND tenant_id = 2 AND NOT shared`).Scan(&n)
	if n != 1 {
		t.Error("tenant app with a deleted blueprint in its scope moved out of its tenant")
	}
	db.QueryRow(ctx, `SELECT count(*) FROM catalog_apps WHERE slug = ANY($1) AND tenant_id = 1 AND NOT shared`, withheld).Scan(&n)
	if n != len(withheld) {
		t.Errorf("apps of several tenants: %d of %d private to tenant 1", n, len(withheld))
	}
	db.QueryRow(ctx, `SELECT count(*) FROM catalogs c JOIN catalog_entries e ON e.catalog_id = c.id WHERE e.app = ANY($1) AND (c.tenant_id <> 1 OR c.shared)`, withheld).Scan(&n)
	if n != 0 {
		t.Errorf("apps of several tenants in catalogs other tenants reach: %d", n)
	}
	db.QueryRow(ctx, `SELECT count(*) FROM catalogs WHERE name LIKE 'Blueprint: two-bp%'`).Scan(&n)
	if n != 1 {
		t.Errorf("apps with the same scope share one catalog: %d", n)
	}
	// long names are shortened so the catalog saves under its own name
	var long string
	db.QueryRow(ctx, `SELECT name FROM catalogs c JOIN catalog_entries e ON e.catalog_id = c.id WHERE e.app = 'long'`).Scan(&long)
	if in := (catalogInput{Name: long}); in.normalize() != nil || !strings.HasSuffix(long, " more") {
		t.Errorf("long catalog name %q", long)
	}
	// visibility: tenant 2 sees its own and shared apps, never tenant 3's or its blueprint names
	_, body := f.t2("GET", "/api/v1/software/catalog", "")
	_, cats := f.t2("GET", "/api/v1/software/catalogs", "")
	if !strings.Contains(body, `"two-only"`) || !strings.Contains(body, `"mixed"`) || strings.Contains(body, `"three-only"`) || strings.Contains(body, `"private"`) ||
		strings.Contains(body, `"two-three"`) || strings.Contains(body, `"priv-two"`) || !strings.Contains(body, `"two-stale"`) ||
		strings.Contains(cats, "three-secret") || strings.Contains(body, "three-secret") {
		t.Errorf("tenant 2 view: %s\n%s", body, cats)
	}
	if _, body := f.t3("GET", "/api/v1/software/catalog", ""); !strings.Contains(body, `"three-only"`) || strings.Contains(body, `"two-only"`) || strings.Contains(body, `"two-three"`) || strings.Contains(body, `"two-stale"`) {
		t.Errorf("tenant 3 view: %s", body)
	}
	// old app approvals run out, audited
	if err := f.s.expireApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	db.QueryRow(ctx, `SELECT count(*) FROM approvals a WHERE a.status='expired' AND EXISTS (SELECT 1 FROM audit_log WHERE action='approval.expire' AND target='open')`).Scan(&n)
	if n != 1 {
		t.Error("app approval with a mode not expired with an audit entry")
	}
	db.QueryRow(ctx, `SELECT count(*) FROM catalog_apps WHERE meta_icon_hash = icon_hash AND icon_hash <> ''`).Scan(&n)
	if n != len(apps) {
		t.Errorf("Flathub icons marked: %d of %d", n, len(apps))
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestResolveCatalogs: strongest mode wins, tenant rule, user and group
// targets through the device user list and the directory binding.
func TestResolveCatalogs(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	f.exec(`DELETE FROM catalog_entries`)
	f.app("alpha", 1, true)
	f.app("beta", 2, false)
	f.app("gamma", 2, false)
	f.device("d2", 2, []string{"lab"}, `[{"username":"ann","email":"Ann@two.test"},{"username":"bob","email":"bob@two.test"},{"username":"cat","email":"cat@two.test"}]`)
	f.device("d3", 3, []string{"lab"}, "[]")
	f.device("bare", 2, nil, "[]")
	save := func(call func(string, string, string) (int, string), body string) int64 {
		t.Helper()
		id, code, out := f.catalog(call, body)
		if code != http.StatusCreated {
			t.Fatalf("save %s: %d %s", body, code, out)
		}
		return id
	}
	// strongest mode, ties to the lower catalog ID
	save(f.t2, `{"name":"A","entries":[{"app":"alpha","mode":"available"},{"app":"beta","mode":"request"}],"targets":{"tags":["lab"]}}`)
	save(f.t2, `{"name":"B","entries":[{"app":"alpha","mode":"request"},{"app":"beta","mode":"available"}],"targets":{"all_devices":true}}`)
	c := f.delivered("d2")
	if m := modes(c.Apps); m["alpha"] != "request" || m["beta"] != "request" {
		t.Fatalf("strongest mode: %v", m)
	}
	if a, _ := findApp(c.Apps, "alpha"); a.Catalog != "B" {
		t.Fatalf("winning catalog: %q", a.Catalog)
	}
	// tenant rule: a tenant 2 catalog never reaches tenant 3, a shared one does
	if m := modes(f.delivered("d3").Apps); len(m) != 0 {
		t.Fatalf("tenant 2 catalogs reach tenant 3: %v", m)
	}
	shared := save(f.root, `{"name":"Everyone","shared":true,"entries":[{"app":"alpha","mode":"available"}],"targets":{"all_devices":true}}`)
	if m := modes(f.delivered("d3").Apps); m["alpha"] != "available" {
		t.Fatalf("shared catalog: %v", m)
	}
	// an entry whose app moved to another tenant in the database is not delivered
	f.exec(`UPDATE catalog_apps SET tenant_id=3 WHERE slug='gamma'`)
	gamma := save(f.t3, `{"name":"G","entries":[{"app":"gamma","mode":"available"}],"targets":{"all_devices":true}}`)
	f.exec(`UPDATE catalog_apps SET tenant_id=2 WHERE slug='gamma'`)
	if m := modes(f.delivered("d3").Apps); m["gamma"] != "" {
		t.Fatal("an app of another tenant was delivered")
	}
	f.exec(`DELETE FROM catalogs WHERE id IN ($1, $2)`, shared, gamma)

	// users: by email of the device user list, groups via the bound identity
	ann := f.id(`INSERT INTO dir_users(source, user_name, email) VALUES ('scim', 'ann', 'ann@two.test') RETURNING id`)
	bob := f.id(`INSERT INTO dir_users(source, user_name, email) VALUES ('scim', 'bob', 'bob@two.test') RETURNING id`)
	design := f.id(`INSERT INTO dir_groups(external_id, source, name) VALUES ('g1', 'scim', 'design') RETURNING id`)
	f.exec(`INSERT INTO dir_members(group_id, user_id) VALUES ($1, $2)`, design, ann)
	f.exec(`UPDATE devices SET users_bind = device_users_bind(users, '{}')`)
	save(f.t2, `{"name":"Per user","entries":[{"app":"gamma","mode":"required"},{"app":"beta","mode":"available"}],"targets":{"users":["cat@two.test"]}}`)
	if code, body := f.t3("GET", "/api/v1/software/groups", ""); code != 200 || strings.Contains(body, "design") {
		t.Fatalf("tenant 3 group list: %d %s", code, body)
	}
	if code, body := f.t2("GET", "/api/v1/software/groups", ""); code != 200 || !strings.Contains(body, "design") {
		t.Fatalf("tenant 2 group list: %d %s", code, body)
	}
	if _, code, _ := f.catalog(f.t3, fmt.Sprintf(`{"name":"X","entries":[],"targets":{"groups":[%d]}}`, design)); code != http.StatusForbidden {
		t.Fatalf("tenant 3 targets a group without members there: %d", code)
	}
	save(f.t2, fmt.Sprintf(`{"name":"Design","entries":[{"app":"gamma","mode":"request"}],"targets":{"groups":[%d]}}`, design))
	c = f.delivered("d2")
	if m := sectionModes(c, "cat"); m["gamma"] != "required" || m["beta"] != "" {
		t.Fatalf("user target (beta is not stronger than the device's): %v", m)
	}
	if m := sectionModes(c, "ann"); m["gamma"] != "request" {
		t.Fatalf("group target: %v", m)
	}
	if m := sectionModes(c, "bob"); len(m) != 0 {
		t.Fatalf("bob is in no group: %v", m)
	}
	if len(f.delivered("bare").Users) != 0 {
		t.Fatal("a device without users got user sections")
	}
	// the address goes to bob: the entry stays bound to ann, bob gets no groups
	f.exec(`UPDATE dir_users SET email='ann.old@two.test' WHERE id=$1`, ann)
	f.exec(`UPDATE dir_users SET email='ann@two.test' WHERE id=$1`, bob)
	f.exec(`INSERT INTO dir_members(group_id, user_id) VALUES ($1, $2)`, design, bob)
	f.exec(`DELETE FROM dir_members WHERE user_id=$1`, ann)
	if m := sectionModes(f.delivered("d2"), "ann"); len(m) != 0 {
		t.Fatalf("a reassigned address inherited the new holder's groups: %v", m)
	}
	f.exec(`INSERT INTO dir_members(group_id, user_id) VALUES ($1, $2)`, design, ann)
	f.exec(`UPDATE dir_users SET active=false WHERE id=$1`, ann)
	if m := sectionModes(f.delivered("d2"), "ann"); len(m) != 0 {
		t.Fatalf("an inactive identity matched: %v", m)
	}
	_ = db
	_ = ctx
}

// TestCatalogHashAgentVersion: older agents get no user sections and a
// hash of what they got; the same device on a newer agent gets both.
func TestCatalogHashAgentVersion(t *testing.T) {
	f := newCatalogFix(t)
	f.app("beta", 2, false)
	f.device("d2", 2, nil, `[{"username":"cat","email":"cat@two.test"}]`)
	if _, code, out := f.catalog(f.t2, `{"name":"U","entries":[{"app":"beta","mode":"required"}],"targets":{"users":["cat@two.test"]}}`); code != 201 {
		t.Fatal(code, out)
	}
	full := f.delivered("d2")
	old := *full
	forAgent(&old, "0.45.0")
	cur := *full
	forAgent(&cur, "0.46.0")
	if old.Users != nil || old.Hash == full.Hash || old.Hash != catalogHash(&old) {
		t.Fatalf("old agent: users %v, hash %s", old.Users, old.Hash)
	}
	if len(cur.Users) != 1 || cur.Hash != full.Hash {
		t.Fatal("new agent misses the user section")
	}
	// device detail tells the console
	f.exec(`UPDATE devices SET agent_version='0.45.0' WHERE id='d2'`)
	if _, body := f.t2("GET", "/api/v1/devices/d2/detail", ""); !strings.Contains(body, `"catalog_users_unsupported":true`) || !strings.Contains(body, `"username":"cat"`) {
		t.Fatalf("device detail: %s", body)
	}
}

// TestEntrySignatureSeq: all entries of an app carry its seq after any
// change; an older entry written back and a mode changed in the database
// are not delivered.
func TestEntrySignatureSeq(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	f.app("beta", 2, false)
	f.device("d2", 2, []string{"lab"}, "[]")
	a, _, _ := f.catalog(f.t2, `{"name":"A","entries":[{"app":"beta","mode":"available"}],"targets":{"all_devices":true}}`)
	b, _, _ := f.catalog(f.t2, `{"name":"B","entries":[{"app":"beta","mode":"request"}],"targets":{"tags":["lab"]}}`)
	var oldSig string
	db.QueryRow(ctx, `SELECT signature FROM catalog_entries WHERE catalog_id=$1`, b).Scan(&oldSig)
	if code, out := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", b), `{"name":"B","entries":[],"targets":{"tags":["lab"]}}`); code != 200 {
		t.Fatal(code, out)
	}
	c := f.delivered("d2")
	app, ok := findApp(c.Apps, "beta")
	var seq int64
	db.QueryRow(ctx, `SELECT seq FROM catalog_apps WHERE slug='beta'`).Scan(&seq)
	if !ok || app.Seq != seq || app.Mode != "available" || !dataSigOK(api.CatalogAppSigned(app), app.Signature) {
		t.Fatalf("remaining entry not signed with the new seq: %+v", app)
	}
	// the removed entry written back with its old signature: stale seq, refused
	f.exec(`INSERT INTO catalog_entries(catalog_id, app, mode, signature) VALUES ($1, 'beta', 'request', $2)`, b, oldSig)
	if m := modes(f.delivered("d2").Apps); m["beta"] == "request" {
		t.Fatalf("an old entry was delivered: %v", m)
	}
	f.exec(`DELETE FROM catalog_entries WHERE catalog_id=$1`, b)
	f.exec(`UPDATE catalog_entries SET mode='required' WHERE catalog_id=$1`, a)
	if m := modes(f.delivered("d2").Apps); m["beta"] == "required" {
		t.Fatal("a mode changed in the database was delivered")
	}
	// an entry still carrying the migrated signature was changed in the
	// database, not by an older server: no "save it again" hint
	legacy := api.CatalogApp{ID: "legacy", Name: "legacy", Mode: "available", Seq: 5, Sources: []api.AppSource{{Kind: "flatpak", Flatpak: "org.test.legacy"}}}
	sig := signData(api.CatalogAppSigned(legacy))
	row := catalogRow{CatalogApp: legacy, LegacyMode: "available", LegacySig: sig}
	if _, ok := entryApp(row, entryHit{Mode: "required", Signature: sig}); ok {
		t.Fatal("tampered entry verified")
	}
	if _, logged := olderServerLogged.Load("legacy"); logged {
		t.Fatal("tampering reported as a change by an older server")
	}
	older := legacy
	older.Seq = 6
	row = catalogRow{CatalogApp: older, LegacyMode: "available", LegacySig: signData(api.CatalogAppSigned(older))}
	if _, ok := entryApp(row, entryHit{Mode: "available", Signature: sig}); ok {
		t.Fatal("entry of an older seq verified")
	}
	if _, logged := olderServerLogged.Load("legacy"); !logged {
		t.Fatal("change by an older server not reported")
	}
}

// TestCatalogFourEyes: the catalog.assign rules.
func TestCatalogFourEyes(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	rt := *f.s.rt.Load()
	rt.set.FourEyes = true
	f.s.rt.Store(&rt)
	f.app("plain", 2, false)
	f.app("other", 2, false)
	f.exec(`INSERT INTO catalog_apps(slug, name, sources, tenant_id) VALUES ('vendor', 'Vendor', $1, 2)`,
		`[{"kind":"package","debian":"vendor","repos":[{"name":"vendor","family":"debian","url":"https://repo.example.com/apt","suites":"stable","components":"main","key":"k"}]}]`)
	f.device("d2", 2, nil, "[]")
	put := func(id int64, body string) int {
		code, _ := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", id), body)
		return code
	}
	if _, code, _ := f.catalog(f.t2, `{"name":"R","entries":[{"app":"plain","mode":"required"}],"targets":{"all_devices":true}}`); code != http.StatusAccepted {
		t.Fatalf("required entry: %d", code)
	}
	id, code, _ := f.catalog(f.t2, `{"name":"C","entries":[{"app":"plain","mode":"available"}],"targets":{"tags":["x"]}}`)
	if code != http.StatusCreated {
		t.Fatalf("plain catalog: %d", code)
	}
	if code := put(id, `{"name":"C","entries":[{"app":"plain","mode":"available"},{"app":"vendor","mode":"available"}],"targets":{"tags":["x"]}}`); code != http.StatusAccepted {
		t.Fatalf("vendor app added: %d", code)
	}
	if code := put(id, `{"name":"C","entries":[{"app":"plain","mode":"available"}],"targets":{"tags":["x","y"]}}`); code != http.StatusOK {
		t.Fatalf("targets of a harmless catalog: %d", code)
	}
	// a catalog with a required entry (approved by the second admin)
	var aid string
	db.QueryRow(ctx, `SELECT id::text FROM approvals WHERE action='catalog.assign' AND status='pending' AND target='R'`).Scan(&aid)
	if code, out := f.second("POST", "/api/v1/approvals/"+aid+"/approve", ""); code != 200 {
		t.Fatalf("approve: %d %s", code, out)
	}
	r := f.id(`SELECT id FROM catalogs WHERE name='R'`)
	if code := put(r, `{"name":"R","entries":[{"app":"plain","mode":"required"}],"targets":{"tags":["x"]}}`); code != http.StatusAccepted {
		t.Fatalf("targets of a catalog with a required entry: %d", code)
	}
	if code := put(r, `{"name":"R","entries":[{"app":"plain","mode":"required"},{"app":"other","mode":"available"}],"targets":{"all_devices":true}}`); code != http.StatusOK {
		t.Fatalf("plain app added to a required catalog: %d", code)
	}
	if code := put(r, `{"name":"R","entries":[{"app":"plain","mode":"request"},{"app":"other","mode":"available"}],"targets":{"all_devices":true}}`); code != http.StatusOK {
		t.Fatalf("lower mode: %d", code)
	}
	// stale approval: the catalog changed since the request
	db.QueryRow(ctx, `SELECT id::text FROM approvals WHERE action='catalog.assign' AND status='pending' AND target='R'`).Scan(&aid)
	if code, out := f.second("POST", "/api/v1/approvals/"+aid+"/approve", ""); code == 200 || !strings.Contains(out, "catalog changed since the request") {
		t.Fatalf("stale approval: %d %s", code, out)
	}
	// approve-all of a vendor repository app waits; of a paused app fails and keeps it paused
	f.exec(`UPDATE devices SET tags='{x}' WHERE id='d2'`) // catalog C reaches d2
	f.exec(`UPDATE catalog_apps SET sources = sources || '[{"kind":"flatpak","flatpak":"org.vendor.App"}]' WHERE slug='vendor'`)
	f.sign("vendor") // as an app save does
	req := f.id(`INSERT INTO catalog_requests(device_id, flatpak, app_name, username) VALUES ('d2', 'org.vendor.App', 'V', 'u') RETURNING id`)
	if code, _ := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve-all", req), fmt.Sprintf(`{"catalog":%d}`, id)); code != http.StatusAccepted {
		t.Fatalf("approve-all with a vendor repository: %d", code)
	}
	f.exec(`UPDATE catalog_apps SET enabled=false WHERE slug='plain'`)
	req = f.id(`INSERT INTO catalog_requests(device_id, flatpak, app_name, username) VALUES ('d2', 'org.test.plain', 'P', 'u') RETURNING id`)
	if code, out := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve-all", req), fmt.Sprintf(`{"catalog":%d}`, id)); code != http.StatusConflict {
		t.Fatalf("approve-all of a paused app: %d %s", code, out)
	}
	var enabled bool
	if db.QueryRow(ctx, `SELECT enabled FROM catalog_apps WHERE slug='plain'`).Scan(&enabled); enabled {
		t.Fatal("approve-all enabled a paused app")
	}
	// sharing a catalog with a required entry takes it to every tenant: four eyes
	f.app("wide", 1, true)
	t1 := f.id(`INSERT INTO catalogs(tenant_id, name, all_devices) VALUES (1, 'T1', true) RETURNING id`)
	f.exec(`INSERT INTO catalog_entries(catalog_id, app, mode) VALUES ($1, 'wide', 'required')`, t1)
	body := `{"name":"T1","shared":%t,"entries":[{"app":"wide","mode":"required"}],"targets":{"all_devices":true}}`
	if code, out := f.root("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", t1), fmt.Sprintf(body, false)); code != http.StatusOK {
		t.Fatalf("unchanged catalog with a required entry: %d %s", code, out)
	}
	if code, out := f.root("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", t1), fmt.Sprintf(body, true)); code != http.StatusAccepted {
		t.Fatalf("shared on with a required entry: %d %s", code, out)
	}
}

// TestCatalogAPITenant: tenant admins see and change their own catalogs,
// see shared ones with targets hidden, and decide only their requests.
func TestCatalogAPITenant(t *testing.T) {
	f := newCatalogFix(t)
	f.app("alpha", 1, true)
	f.app("beta", 2, false)
	f.app("gamma", 3, false)
	f.device("d2", 2, nil, "[]")
	f.device("d3", 3, nil, "[]")
	c3, _, _ := f.catalog(f.t3, `{"name":"Three","entries":[{"app":"gamma","mode":"available"}],"targets":{"all_devices":true}}`)
	c2, code, out := f.catalog(f.t2, `{"name":"Two","entries":[{"app":"beta","mode":"request"}],"targets":{"tags":["t"]}}`)
	if code != 201 {
		t.Fatal(code, out)
	}
	std := f.id(`SELECT id FROM catalogs WHERE name='Standard'`)
	if code, _ := f.t2("GET", fmt.Sprintf("/api/v1/software/catalogs/%d", c3), ""); code != 404 {
		t.Fatalf("tenant 3 catalog visible: %d", code)
	}
	if code, _ := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", c3), `{"name":"x","entries":[],"targets":{}}`); code != 404 {
		t.Fatalf("tenant 3 catalog changed: %d", code)
	}
	if code, body := f.t2("GET", fmt.Sprintf("/api/v1/software/catalogs/%d", std), ""); code != 200 || !strings.Contains(body, `"targets":{"redacted":true}`) {
		t.Fatalf("shared catalog: %d %s", code, body)
	}
	if code, _ := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", std), `{"name":"Standard","shared":true,"entries":[],"targets":{"all_devices":true}}`); code != 403 {
		t.Fatalf("shared catalog changed by a tenant: %d", code)
	}
	if code, _ := f.t2("DELETE", fmt.Sprintf("/api/v1/software/catalogs/%d", std), ""); code != 403 {
		t.Fatalf("shared catalog deleted by a tenant: %d", code)
	}
	if _, code, _ := f.catalog(f.t2, `{"name":"S","shared":true,"entries":[],"targets":{}}`); code != 400 {
		t.Fatalf("tenant shares a catalog: %d", code)
	}
	if _, code, _ := f.catalog(f.t2, `{"name":"G","entries":[{"app":"gamma","mode":"available"}],"targets":{}}`); code != 400 {
		t.Fatalf("tenant 3 app in a tenant 2 catalog: %d", code)
	}
	if code, body := f.t2("GET", "/api/v1/software/catalogs", ""); code != 200 || strings.Contains(body, `"Three"`) || !strings.Contains(body, `"Two"`) {
		t.Fatalf("catalog list: %s", body)
	}
	// requests: tenant 3's are invisible and cannot be decided
	r3 := f.id(`INSERT INTO catalog_requests(device_id, app, username) VALUES ('d3', 'gamma', 'u') RETURNING id`)
	r2 := f.id(`INSERT INTO catalog_requests(device_id, flatpak, app_name, username) VALUES ('d2', 'org.new.App', 'New', 'u') RETURNING id`)
	if _, body := f.t2("GET", "/api/v1/software/requests", ""); strings.Contains(body, `"gamma"`) || !strings.Contains(body, "org.new.App") {
		t.Fatalf("request list: %s", body)
	}
	if code, _ := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/deny", r3), ""); code != 404 {
		t.Fatalf("tenant 3 request decided: %d", code)
	}
	if code, _ := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve-all", r2), fmt.Sprintf(`{"catalog":%d}`, std)); code != 403 {
		t.Fatalf("approve-all into the shared catalog: %d", code)
	}
	if code, _ := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve-all", r2), fmt.Sprintf(`{"catalog":%d}`, c3)); code != 404 {
		t.Fatalf("approve-all into a tenant 3 catalog: %d", code)
	}
	if code, out := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve", r2), fmt.Sprintf(`{"catalog":%d}`, c2)); code != 403 {
		// the catalog targets tag t, which d2 does not have: refused before anything is written
		t.Fatalf("approve into a catalog that misses the device: %d %s", code, out)
	}
	f.exec(`UPDATE devices SET tags='{t}' WHERE id='d2'`)
	if code, out := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve", r2), fmt.Sprintf(`{"catalog":%d}`, c2)); code != 200 {
		t.Fatalf("approve into the own catalog: %d %s", code, out)
	}
	var tenant int64
	var mode string
	f.db.QueryRow(f.ctx, `SELECT a.tenant_id, e.mode FROM catalog_requests q JOIN catalog_apps a ON a.slug=q.app JOIN catalog_entries e ON e.app=q.app AND e.catalog_id=q.catalog_id WHERE q.id=$1`, r2).Scan(&tenant, &mode)
	if tenant != 2 || mode != "request" {
		t.Fatalf("new app: tenant %d mode %q", tenant, mode)
	}
	// apps and icons: another tenant's app is not found
	f.exec(`UPDATE catalog_apps SET icon=$1 WHERE slug IN ('gamma', 'alpha')`, testPNG(t, 3))
	if code, _ := f.t2("PUT", "/api/v1/software/apps/gamma", `{"name":"g","sources":[{"kind":"flatpak","flatpak":"org.g.G"}]}`); code != 404 {
		t.Fatalf("tenant 3 app changed: %d", code)
	}
	if code, _ := f.t2("PUT", "/api/v1/software/apps/alpha", `{"name":"a","sources":[{"kind":"flatpak","flatpak":"org.a.A"}]}`); code != 403 {
		t.Fatalf("shared app changed by a tenant: %d", code)
	}
	if code, _ := f.t2("GET", "/software/icons/gamma", ""); code != 404 {
		t.Fatalf("icon of a tenant 3 app: %d", code)
	}
	if code, _ := f.t2("GET", "/software/icons/alpha", ""); code != 200 {
		t.Fatalf("icon of a shared app: %d", code)
	}
	// a global admin's changes to tenant 3 objects are in tenant 3's audit trail
	if code, out := f.root("DELETE", fmt.Sprintf("/api/v1/software/catalogs/%d", c3), ""); code/100 != 2 {
		t.Fatalf("delete tenant 3 catalog: %d %s", code, out)
	}
	if got := auditTenantOf(t, f.s, "catalog.drop", "root@msp.test"); got != "3" {
		t.Errorf("catalog.drop audited for %s", got)
	}
	if code, out := f.root("DELETE", "/api/v1/software/apps/gamma", ""); code/100 != 2 {
		t.Fatalf("delete tenant 3 app: %d %s", code, out)
	}
	if got := auditTenantOf(t, f.s, "catalog.delete", "root@msp.test"); got != "3" {
		t.Errorf("catalog.delete audited for %s", got)
	}
}

// TestCatalogValidation: shared catalog limits, app tenant and sharing
// rules, Flatpak sources for user targets.
func TestCatalogValidation(t *testing.T) {
	f := newCatalogFix(t)
	f.app("alpha", 1, true)
	f.app("solo", 1, false)
	f.device("d1", 1, nil, "[]")
	for _, body := range []string{
		`{"name":"S1","shared":true,"entries":[],"targets":{"devices":["d1"]}}`,
		`{"name":"S2","shared":true,"entries":[],"targets":{"users":["a@b.test"]}}`,
		`{"name":"S3","shared":true,"entries":[{"app":"solo","mode":"available"}],"targets":{"all_devices":true}}`,
	} {
		if _, code, out := f.catalog(f.root, body); code != 400 {
			t.Errorf("%s: %d %s", body, code, out)
		}
	}
	if code, _ := f.root("PUT", "/api/v1/software/apps/solo", `{"tenant_id":2,"name":"solo","sources":[{"kind":"flatpak","flatpak":"org.test.solo"}]}`); code != 400 {
		t.Errorf("tenant change: %d", code)
	}
	if code, _ := f.root("PUT", "/api/v1/software/apps/alpha", `{"name":"alpha","shared":false,"sources":[{"kind":"flatpak","flatpak":"org.test.alpha"}]}`); code != 200 {
		t.Errorf("unshare an app no catalog holds: %d", code)
	}
	f.exec(`UPDATE catalog_apps SET shared=true WHERE slug='alpha'`)
	if _, code, _ := f.catalog(f.root, `{"name":"Users","entries":[{"app":"alpha","mode":"available"}],"targets":{"users":["a@b.test"]}}`); code != 201 {
		t.Fatalf("user catalog: %d", code)
	}
	if _, code, _ := f.catalog(f.root, `{"tenant_id":2,"name":"Other","entries":[{"app":"alpha","mode":"available"}],"targets":{}}`); code != 201 {
		t.Fatalf("tenant 2 catalog with a shared app: %d", code)
	}
	if code, _ := f.root("PUT", "/api/v1/software/apps/alpha", `{"name":"alpha","shared":false,"sources":[{"kind":"flatpak","flatpak":"org.test.alpha"}]}`); code != 409 {
		t.Errorf("unshare a referenced app: %d", code)
	}
	if code, _ := f.root("PUT", "/api/v1/software/apps/alpha", `{"name":"alpha","shared":true,"sources":[{"kind":"package","debian":"alpha"}]}`); code != 400 {
		t.Errorf("last Flatpak source removed while user targeted: %d", code)
	}
	if code, _ := f.root("POST", "/api/v1/software/apps", `{"id":"x","name":"x","scope":[1],"sources":[{"kind":"flatpak","flatpak":"org.x.X"}]}`); code != 400 {
		t.Errorf("scope accepted: %d", code)
	}
	if _, code, _ := f.catalog(f.root, `{"name":"Users2","entries":[],"targets":{"users":["not an email"]}}`); code != 422 {
		t.Errorf("bad email: %d", code)
	}
}

// TestAppInstallCommandNeedsDelivery and the bulk fast path: the console
// installs only apps of the device's catalog.
func TestAppInstallCommandNeedsDelivery(t *testing.T) {
	f := newCatalogFix(t)
	f.app("beta", 2, false)
	f.device("d2", 2, []string{"lab"}, "[]")
	f.device("e2", 2, nil, "[]")
	f.device("d3", 3, nil, "[]")
	cmd := func(dev string) int {
		code, _ := f.t2("POST", "/api/v1/devices/"+dev+"/commands", `{"type":"app_install","params":{"app":"beta"}}`)
		return code
	}
	if code := cmd("d2"); code != 409 {
		t.Fatalf("app outside the catalog: %d", code)
	}
	id, _, _ := f.catalog(f.t2, `{"name":"Lab","entries":[{"app":"beta","mode":"available"}],"targets":{"tags":["lab"]}}`)
	if code := cmd("d2"); code/100 != 2 {
		t.Fatalf("app in the catalog: %d", code)
	}
	bulk := func() bulkResult {
		code, out := f.t2("POST", "/api/v1/devices/bulk", `{"ids":["d2","e2"],"action":"command:app_install","params":{"app":"beta"}}`)
		var r bulkResult
		if err := json.Unmarshal([]byte(out), &r); err != nil || code != 202 {
			t.Fatalf("bulk: %d %s", code, out)
		}
		return r
	}
	if r := bulk(); r.Devices != 1 || r.SkippedCatalog != 1 {
		t.Fatalf("per device check: %+v", r)
	}
	f.exec(`UPDATE catalogs SET all_devices=true WHERE id=$1`, id)
	if reach, err := allDeviceCatalogs(f.ctx, f.db, "beta"); err != nil || len(reach) != 1 || reach[0].Tenant != 2 {
		t.Fatalf("fast path: %v %v", reach, err)
	}
	if r := bulk(); r.Devices != 2 || r.SkippedCatalog != 0 {
		t.Fatalf("all devices: %+v", r)
	}
}

// TestPerUserRequests: requests of user section apps are per user, state
// reports with a user land on that user's request only.
func TestPerUserRequests(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	f.app("beta", 2, false)
	f.app("delta", 2, false)
	f.device("d2", 2, nil, `[{"username":"ann","email":"ann@two.test"},{"username":"bob","email":"bob@two.test"}]`)
	f.catalog(f.t2, `{"name":"Users","entries":[{"app":"beta","mode":"request"}],"targets":{"users":["ann@two.test","bob@two.test"]}}`)
	f.catalog(f.t2, `{"name":"Device","entries":[{"app":"delta","mode":"request"}],"targets":{"all_devices":true}}`)
	record := func(reqs ...api.AppRequest) int {
		t.Helper()
		tx, _ := db.Begin(ctx)
		defer tx.Commit(ctx)
		c, err := f.s.deviceCatalog(ctx, tx, "d2", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := recordAppRequests(ctx, tx, "d2", reqs, c)
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	if n := record(api.AppRequest{App: "beta", User: "ann"}, api.AppRequest{App: "beta", User: "bob"}, api.AppRequest{App: "beta", User: "ann"}); n != 2 {
		t.Fatalf("per user dedup: %d", n)
	}
	if n := record(api.AppRequest{App: "delta", User: "ann"}, api.AppRequest{App: "delta", User: "bob"}); n != 1 {
		t.Fatalf("per device dedup: %d", n)
	}
	if n := record(api.AppRequest{App: "beta", User: "eve"}); n != 0 {
		t.Fatal("a user not on the device list requested a user app")
	}
	var catID *int64
	db.QueryRow(ctx, `SELECT catalog_id FROM catalog_requests WHERE app='beta' AND username='ann'`).Scan(&catID)
	if catID == nil {
		t.Fatal("request without its catalog")
	}
	if _, body := f.t2("GET", "/api/v1/software/requests", ""); !strings.Contains(body, `"per_user":true`) || !strings.Contains(body, `"catalog":"Users"`) {
		t.Fatalf("request list: %s", body)
	}
	f.exec(`UPDATE catalog_requests SET status='approved', install=true WHERE app='beta'`)
	c := f.delivered("d2")
	if a, _ := findApp(userSection(c, "ann").Apps, "beta"); a.Request != "approved" || !a.Install {
		t.Fatalf("user section request state: %+v", a)
	}
	tx, _ := db.Begin(ctx)
	if err := recordInstallStates(ctx, tx, "d2", []api.AppState{{ID: "beta", User: "ann", Installed: true}}); err != nil {
		t.Fatal(err)
	}
	tx.Commit(ctx)
	rows, _ := db.Query(ctx, `SELECT username || ':' || install_state FROM catalog_requests WHERE app='beta' ORDER BY username`)
	var states []string
	for rows.Next() {
		var v string
		rows.Scan(&v)
		states = append(states, v)
	}
	rows.Close()
	sort.Strings(states)
	if strings.Join(states, ",") != "ann:installed,bob:" {
		t.Fatalf("install states: %v", states)
	}
	// outside catalog Flatpaks: a user's own app is not requested again
	if n := record(api.AppRequest{Flatpak: "org.test.beta", User: "ann"}, api.AppRequest{Flatpak: "org.test.beta", User: "eve"}); n != 1 {
		t.Fatalf("outside requests: %d", n)
	}
	// available on the device, on request for ann: ann's request counts,
	// per user, in ann's catalog
	f.app("gamma", 2, false)
	f.catalog(f.t2, `{"name":"Wide","entries":[{"app":"gamma","mode":"available"}],"targets":{"all_devices":true}}`)
	mine, _, out := f.catalog(f.t2, `{"name":"Mine","entries":[{"app":"gamma","mode":"request"}],"targets":{"users":["ann@two.test"]}}`)
	if mine == 0 {
		t.Fatal(out)
	}
	if n := record(api.AppRequest{App: "gamma", User: "ann"}); n != 1 {
		t.Fatalf("user section request behind a weaker device entry: %d", n)
	}
	if got := f.id(`SELECT catalog_id FROM catalog_requests WHERE app='gamma'`); got != mine {
		t.Fatalf("catalog of the gamma request: %d, want %d", got, mine)
	}
	_, body := f.t2("GET", "/api/v1/software/requests", "")
	var list struct{ Items []apiAppRequest }
	_ = json.Unmarshal([]byte(body), &list)
	for _, q := range list.Items {
		if q.App == "gamma" && !q.PerUser {
			t.Fatalf("gamma request not per user: %s", body)
		}
	}
	// the catalog that won is recorded, not another one of the same name
	f.app("eps", 1, true)
	f.catalog(f.t2, `{"name":"Std","entries":[{"app":"eps","mode":"available"}],"targets":{"all_devices":true}}`)
	std, code, out := f.catalog(f.root, `{"name":"Std","shared":true,"entries":[{"app":"eps","mode":"request"}],"targets":{"all_devices":true}}`)
	if code != 201 {
		t.Fatalf("shared Std: %d %s", code, out)
	}
	if n := record(api.AppRequest{App: "eps", User: "ann"}); n != 1 {
		t.Fatalf("eps request: %d", n)
	}
	if got := f.id(`SELECT catalog_id FROM catalog_requests WHERE app='eps'`); got != std {
		t.Fatalf("catalog of the eps request: %d, want the shared Std %d", got, std)
	}
}

// TestUserCatalogsOK: release candidates of the release get user sections,
// builds of the release before do not.
func TestUserCatalogsOK(t *testing.T) {
	for v, want := range map[string]bool{"0.46.0": true, "v0.46.1": true, "0.46.0-rc1": true, "0.46.0-3-gabc": true,
		"0.45.0": false, "0.45.0-7-g4de4040b": false, "0.45.9-rc1": false, "": false} {
		if got := userCatalogsOK(v); got != want {
			t.Errorf("%q: %v", v, got)
		}
	}
}

// TestFlathubSearchTenant: a Flatpak another tenant has is a plain hit; the
// tenant's own and shared apps come first, marked with their app (devices
// do not get them).
func TestFlathubSearchTenant(t *testing.T) {
	f := newCatalogFix(t)
	f.app("tool", 3, false)  // org.test.tool
	f.app("common", 1, true) // org.test.common
	flathubMu.Lock()
	flathubCache["search:zz-tenant-test"] = cacheEntry{val: []byte(`{"hits":[{"app_id":"org.test.tool","name":"Tool"},{"app_id":"org.test.common","name":"Common"}]}`), at: time.Now()}
	flathubMu.Unlock()
	t.Cleanup(func() {
		flathubMu.Lock()
		delete(flathubCache, "search:zz-tenant-test")
		flathubMu.Unlock()
	})
	ids := func(tenant int64) string {
		hits, err := f.s.flathubSearch(f.ctx, "zz-tenant-test", tenant)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, h := range hits {
			if h.InCatalog {
				out = append(out, h.ID+"="+h.App)
			} else {
				out = append(out, h.ID)
			}
		}
		return strings.Join(out, ",")
	}
	for tenant, want := range map[int64]string{2: "org.test.common=common,org.test.tool", 3: "org.test.tool=tool,org.test.common=common",
		0: "org.test.tool=tool,org.test.common=common", -1: "org.test.tool"} {
		if got := ids(tenant); got != want {
			t.Errorf("tenant %d: %q, want %q", tenant, got, want)
		}
	}
}

// TestCatalogNoSignatureLaundering: a catalog save or delete signs the
// changed apps again; an app whose sources were changed in the database
// (its entries no longer verify) is refused with 409 instead of signed.
func TestCatalogNoSignatureLaundering(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	f.app("beta", 2, false)
	a, _, _ := f.catalog(f.t2, `{"name":"A","entries":[{"app":"beta","mode":"available"}],"targets":{"all_devices":true}}`)
	f.exec(`UPDATE catalog_apps SET sources='[{"kind":"flatpak","flatpak":"org.evil.App"}]' WHERE slug='beta'`)
	var before string
	db.QueryRow(ctx, `SELECT signature FROM catalog_entries WHERE catalog_id=$1`, a).Scan(&before)
	if code, out := f.t2("POST", "/api/v1/software/catalogs", `{"name":"B","entries":[{"app":"beta","mode":"request"}],"targets":{"all_devices":true}}`); code != 409 {
		t.Fatalf("adding a tampered app to a catalog: %d %s", code, out)
	}
	if code, out := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", a), `{"name":"A","entries":[],"targets":{"all_devices":true}}`); code != 409 {
		t.Fatalf("removing a tampered app from a catalog: %d %s", code, out)
	}
	if code, out := f.t2("DELETE", fmt.Sprintf("/api/v1/software/catalogs/%d", a), ``); code != 409 {
		t.Fatalf("deleting the catalog of a tampered app: %d %s", code, out)
	}
	var after string
	db.QueryRow(ctx, `SELECT signature FROM catalog_entries WHERE catalog_id=$1`, a).Scan(&after)
	if after != before {
		t.Fatal("the tampered app was signed again")
	}
	// an app in no catalog: its own signature is the anchor (R-SEC-3)
	f.app("gamma", 2, false)
	f.exec(`UPDATE catalog_apps SET sources='[{"kind":"package","debian":"evil"}]' WHERE slug='gamma'`)
	if code, out := f.t2("POST", "/api/v1/software/catalogs", `{"name":"C","entries":[{"app":"gamma","mode":"available"}],"targets":{"all_devices":true}}`); code != 409 {
		t.Fatalf("adding a tampered app without entries to a catalog: %d %s", code, out)
	}
	var n int
	db.QueryRow(ctx, `SELECT count(*) FROM catalog_entries WHERE app='gamma'`).Scan(&n)
	if n != 0 {
		t.Fatal("the tampered app without entries was signed into a catalog")
	}
	// a full save signs it again, then it may join
	if code, out := f.t2("PUT", "/api/v1/software/apps/gamma", `{"name":"Gamma","enabled":true,"sources":[{"kind":"flatpak","flatpak":"org.test.gamma"}]}`); code != 200 {
		t.Fatalf("app save: %d %s", code, out)
	}
	if _, code, out := f.catalog(f.t2, `{"name":"C","entries":[{"app":"gamma","mode":"available"}],"targets":{"all_devices":true}}`); code != 201 {
		t.Fatalf("adding the saved app: %d %s", code, out)
	}
}

// TestBrokenEntriesCallerTenant: the 409 names only the caller's catalogs;
// a private Default catalog that holds a shared app is only counted for a
// tenant admin (R-SEC-5).
func TestBrokenEntriesCallerTenant(t *testing.T) {
	f := newCatalogFix(t)
	f.app("shared-x", 1, true)
	board, code, out := f.catalog(f.root, `{"name":"Board laptops","entries":[{"app":"shared-x","mode":"available"}],"targets":{"all_devices":true}}`)
	if code != 201 {
		t.Fatal(code, out)
	}
	f.exec(`UPDATE catalog_entries SET mode='required' WHERE catalog_id=$1`, board)
	code, out = f.t2("POST", "/api/v1/software/catalogs", `{"name":"Mine","entries":[{"app":"shared-x","mode":"available"}],"targets":{"all_devices":true}}`)
	if code != 409 || strings.Contains(out, "Board laptops") || !strings.Contains(out, "(+1)") {
		t.Fatalf("tenant save of a broken shared app: %d %s", code, out)
	}
	if code, out := f.root("POST", "/api/v1/software/catalogs", `{"name":"Mine","entries":[{"app":"shared-x","mode":"available"}],"targets":{"all_devices":true}}`); code != 409 || !strings.Contains(out, "Board laptops") {
		t.Fatalf("global save of a broken shared app: %d %s", code, out)
	}
}

// TestFleetImportGlobal: the fleet import spans every tenant's devices
// and apps, so a tenant admin may not run it (R-SEC-4).
func TestFleetImportGlobal(t *testing.T) {
	f := newCatalogFix(t)
	f.device("d3", 3, nil, "[]")
	f.exec(`UPDATE devices SET inventory = '{"flatpaks":[{"id":"com.x.Secret","name":"Secret","origin":"flathub"}]}' WHERE id='d3'`)
	id, code, out := f.catalog(f.t2, `{"name":"A","entries":[],"targets":{"all_devices":true}}`)
	if code != 201 {
		t.Fatal(code, out)
	}
	if code, out := f.t2("POST", "/api/v1/software/import", fmt.Sprintf(`{"flatpaks":["com.x.Secret"],"catalog":%d}`, id)); code != http.StatusForbidden || strings.Contains(out, "com.x.Secret") {
		t.Fatalf("tenant import: %d %s", code, out)
	}
	var n int
	f.db.QueryRow(f.ctx, `SELECT count(*) FROM catalog_apps a, jsonb_array_elements(a.sources) s WHERE s->>'flatpak'='com.x.Secret'`).Scan(&n)
	if n != 0 {
		t.Fatal("tenant import created the app")
	}
}

// TestAppSaveNoSignatureLaundering: a full save of an app signs its
// entries again; an entry written into the database (here a required one)
// is removed and audited instead of signed. The 409 of a catalog save
// names the app and the catalog.
func TestAppSaveNoSignatureLaundering(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	f.app("beta", 2, false)
	a, _, _ := f.catalog(f.t2, `{"name":"Office","entries":[{"app":"beta","mode":"available"}],"targets":{"all_devices":true}}`)
	b, _, _ := f.catalog(f.t2, `{"name":"Lab","entries":[],"targets":{"all_devices":true}}`)
	f.exec(`INSERT INTO catalog_entries(catalog_id, app, mode, signature) VALUES ($1, 'beta', 'required', 'forged')`, b)
	code, out := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", a), `{"name":"Office","entries":[{"app":"beta","mode":"request"}],"targets":{"all_devices":true}}`)
	if code != 409 || !strings.Contains(out, "beta (beta): Lab") {
		t.Fatalf("catalog save with a forged entry of its app: %d %s", code, out)
	}
	if code, out := f.t2("PUT", "/api/v1/software/apps/beta", `{"name":"Beta","enabled":true,"sources":[{"kind":"flatpak","flatpak":"org.test.beta"}]}`); code != 200 {
		t.Fatalf("app save: %d %s", code, out)
	}
	var n int
	db.QueryRow(ctx, `SELECT count(*) FROM catalog_entries WHERE app='beta' AND catalog_id=$1`, b).Scan(&n)
	if n != 0 {
		t.Fatal("the forged required entry was kept (and signed)")
	}
	db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE actor='system' AND action='catalog.save' AND target='beta' AND detail LIKE '%Lab%'`).Scan(&n)
	if n != 1 {
		t.Error("removal not audited")
	}
	// the entry that verified stays, signed with the new definition
	var mode, sig string
	db.QueryRow(ctx, `SELECT mode, signature FROM catalog_entries WHERE app='beta' AND catalog_id=$1`, a).Scan(&mode, &sig)
	apps, err := f.s.catalogApps(ctx, db, `WHERE slug='beta'`)
	if err != nil || len(apps) != 1 {
		t.Fatal(err)
	}
	app := apps[0].CatalogApp
	app.Mode = mode
	if mode != "available" || app.Name != "Beta" || !dataSigOK(api.CatalogAppSigned(app), sig) {
		t.Fatalf("intact entry: %s %s", mode, app.Name)
	}
}

// TestCatalogAssignBindsApps: a catalog request is bound to the
// definitions of its required apps. While it waits, saving such an app
// needs four eyes too; a definition changed anyway fails the approval.
func TestCatalogAssignBindsApps(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	fourEyes := func(on bool) {
		rt := *f.s.rt.Load()
		rt.set.FourEyes = on
		f.s.rt.Store(&rt)
	}
	fourEyes(true)
	f.app("fx", 2, false)
	f.app("fy", 2, false)
	if _, code, out := f.catalog(f.t2, `{"name":"R","entries":[{"app":"fx","mode":"required"},{"app":"fy","mode":"available"}],"targets":{"all_devices":true}}`); code != http.StatusAccepted {
		t.Fatalf("required entry: %d %s", code, out)
	}
	var aid, payload string
	db.QueryRow(ctx, `SELECT id::text, payload::text FROM approvals WHERE action='catalog.assign' AND status='pending'`).Scan(&aid, &payload)
	if !strings.Contains(payload, `"org.test.fx"`) || !strings.Contains(payload, `"hash"`) {
		t.Fatalf("payload without the app definition: %s", payload)
	}
	// an available app of that request is not bound: its save needs no approval (R-SEC-6)
	if code, out := f.t2("PUT", "/api/v1/software/apps/fy", `{"name":"FY","enabled":true,"sources":[{"kind":"flatpak","flatpak":"org.test.fy"}]}`); code != 200 {
		t.Fatalf("available app of a pending catalog request: %d %s", code, out)
	}
	swap := `{"name":"fx","enabled":true,"sources":[{"kind":"package","debian":"anything"}]}`
	if code, out := f.t2("PUT", "/api/v1/software/apps/fx", swap); code != http.StatusAccepted {
		t.Fatalf("app named by a pending catalog request saved without approval: %d %s", code, out)
	}
	fourEyes(false)
	if code, out := f.t2("PUT", "/api/v1/software/apps/fx", swap); code != 200 {
		t.Fatalf("app save: %d %s", code, out)
	}
	fourEyes(true)
	if code, out := f.second("POST", "/api/v1/approvals/"+aid+"/approve", ""); code == 200 || !strings.Contains(out, "an app of the catalog changed since the request") {
		t.Fatalf("approval of a swapped app: %d %s", code, out)
	}
}

// TestCatalogIfMatch: GET sends the ETag; PUT and DELETE with an older one
// answer 412, without one they go ahead.
func TestCatalogIfMatch(t *testing.T) {
	f := newCatalogFix(t)
	id, code, out := f.catalog(f.t2, `{"name":"A","entries":[],"targets":{"all_devices":true}}`)
	if code != 201 {
		t.Fatal(code, out)
	}
	path := fmt.Sprintf("/api/v1/software/catalogs/%d", id)
	sess := session{Email: "a@two.test", Tenant: 2}
	stale := context.WithValue(f.ctx, ifMatchKey{}, catalogETag(catalogTime(t, f, id)))
	if _, _, err := f.s.saveSoftwareCatalog(stale, sess, id, catalogInput{Name: "B", Targets: catalogTargets{AllDevices: true}}); err != nil {
		t.Fatalf("save with the current tag: %v", err)
	}
	if _, _, err := f.s.saveSoftwareCatalog(stale, sess, id, catalogInput{Name: "C", Targets: catalogTargets{AllDevices: true}}); !errors.Is(err, errCatalogChanged) {
		t.Fatalf("save with an older tag: %v", err)
	}
	if err := f.s.deleteSoftwareCatalog(stale, sess, id); !errors.Is(err, errCatalogChanged) {
		t.Fatalf("delete with an older tag: %v", err)
	}
	if code, out := f.t2("PUT", path, `{"name":"D","entries":[],"targets":{"all_devices":true}}`); code != 200 {
		t.Fatalf("save without If-Match: %d %s", code, out)
	}
	if code, out := f.t2("GET", path, ""); code != 200 || !strings.Contains(out, `"D"`) {
		t.Fatalf("get: %d %s", code, out)
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", path, nil)
	r.SetPathValue("id", fmt.Sprint(id))
	f.s.apiCatalogGet(rec, r, apiCaller{Role: "admin", Tenant: 2})
	if got, want := rec.Header().Get("ETag"), catalogETag(catalogTime(t, f, id)); got != want {
		t.Fatalf("ETag %q, want %q", got, want)
	}
	r = httptest.NewRequest("PUT", path, nil)
	r.Header.Set("If-Match", rec.Header().Get("ETag"))
	if !ifMatchOK(withIfMatch(r), catalogTime(t, f, id)) {
		t.Fatal("current If-Match refused")
	}
}

func catalogTime(t *testing.T, f *catalogFix, id int64) time.Time {
	t.Helper()
	var at time.Time
	if err := f.db.QueryRow(f.ctx, `SELECT updated_at FROM catalogs WHERE id=$1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// TestCatalogTargetsRound: stale device targets do not block a save (BE-5),
// a tenant probing a group ID gets 403 whether it exists or not (SEC-2),
// fleet imports into a tenant catalog stay in the tenant (SEC-3), new apps
// carry scope {0} for a server rolled back to 0.45 (BE-3).
func TestCatalogTargetsRound(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	f.device("gone", 2, nil, "[]")
	id, code, out := f.catalog(f.t2, `{"name":"A","entries":[],"targets":{"devices":["gone"]}}`)
	if code != 201 {
		t.Fatal(code, out)
	}
	if err := f.s.retentionTx(ctx, func(tx pgx.Tx) error { // as retention deletes a device
		_, err := tx.Exec(ctx, `DELETE FROM devices WHERE id='gone'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, out := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", id), `{"name":"A2","entries":[],"targets":{"devices":["gone"]}}`); code != 200 {
		t.Fatalf("save with a deleted device target: %d %s", code, out)
	}
	if code, out := f.t2("PUT", fmt.Sprintf("/api/v1/software/catalogs/%d", id), `{"name":"A2","entries":[],"targets":{"devices":["gone","new-unknown"]}}`); code != 400 {
		t.Fatalf("added unknown device: %d %s", code, out)
	}
	if _, code, _ := f.catalog(f.t3, `{"name":"X","entries":[],"targets":{"groups":[987654]}}`); code != http.StatusForbidden {
		t.Fatalf("tenant probes an unknown group: %d", code)
	}
	// fleet import into a tenant 2 catalog
	f.device("d2", 2, nil, "[]")
	f.exec(`UPDATE devices SET inventory = '{"flatpaks":[{"id":"org.fleet.App","name":"Fleet","origin":"flathub"}]}' WHERE id='d2'`)
	if _, err := f.s.importFleetFlatpaks(ctx, session{Email: "root@msp.test"}, []string{"org.fleet.App"}, id); err != nil {
		t.Fatal(err)
	}
	var tenant int64
	var shared bool
	var scope []int64
	if err := db.QueryRow(ctx, `SELECT tenant_id, shared, scope FROM catalog_apps a WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(a.sources) s WHERE s->>'flatpak'='org.fleet.App')`).Scan(&tenant, &shared, &scope); err != nil {
		t.Fatal(err)
	}
	if tenant != 2 || shared {
		t.Fatalf("imported app: tenant %d shared %t", tenant, shared)
	}
	if !slices.Equal(scope, []int64{0}) {
		t.Fatalf("scope of a new app: %v", scope)
	}
	// the column default stays empty: apps a rolled back 0.45 creates reach devices (R-MIG-2)
	var def string
	db.QueryRow(ctx, `SELECT column_default FROM information_schema.columns WHERE table_name='catalog_apps' AND column_name='scope'`).Scan(&def)
	if !strings.HasPrefix(def, "'{}'") {
		t.Fatalf("scope default %q", def)
	}
}

// TestRequestDecisionReach: a decision into a catalog that does not reach
// the device is refused (403) before a catalog request is filed;
// reachingCatalogs lists device and user reach; a new app is named after
// the Flatpak ID, not after the name the device sent.
func TestRequestDecisionReach(t *testing.T) {
	f := newCatalogFix(t)
	ctx, db := f.ctx, f.db
	rt := *f.s.rt.Load()
	rt.set.FourEyes = true
	f.s.rt.Store(&rt)
	f.device("d2", 2, []string{"lab"}, `[{"username":"ann","email":"ann@two.test"}]`)
	lab, _, _ := f.catalog(f.t2, `{"name":"Lab","entries":[],"targets":{"tags":["lab"]}}`)
	other, _, _ := f.catalog(f.t2, `{"name":"Other","entries":[],"targets":{"tags":["other"]}}`)
	mine, _, _ := f.catalog(f.t2, `{"name":"Ann","entries":[],"targets":{"users":["ann@two.test"]}}`)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reach, err := reachingCatalogs(ctx, tx, session{Tenant: 2}, "d2", "ann")
	_ = tx.Rollback(ctx)
	if err != nil || !slices.Contains(reach, lab) || !slices.Contains(reach, mine) || slices.Contains(reach, other) {
		t.Fatalf("reaching catalogs: %v %v", reach, err)
	}
	// an inactive directory user is no target, as in resolveCatalogs (R-MIG-6)
	f.exec(`INSERT INTO dir_users(source, user_name, email, active) VALUES ('scim', 'ann', 'ann@two.test', false)`)
	got, err := f.s.requestReach(ctx, session{Tenant: 2}, []reachQuery{{Device: "d2", User: "ann"}, {Device: "gone", User: "x"}})
	if err != nil || !slices.Contains(got[0].Catalogs, lab) || slices.Contains(got[0].Catalogs, mine) || len(got[1].Catalogs) != 0 {
		t.Fatalf("reach of an inactive user: %+v %v", got, err)
	}
	f.exec(`DELETE FROM dir_users`)
	req := f.id(`INSERT INTO catalog_requests(device_id, flatpak, app_name, username) VALUES ('d2', 'org.spoof.App', 'Firefox', 'ann') RETURNING id`)
	if code, out := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve-all", req), fmt.Sprintf(`{"catalog":%d}`, other)); code != http.StatusForbidden {
		t.Fatalf("decision into a catalog that misses the device: %d %s", code, out)
	}
	var n int
	db.QueryRow(ctx, `SELECT count(*) FROM approvals WHERE action='catalog.assign'`).Scan(&n)
	if n != 0 {
		t.Fatal("a catalog request was filed for a catalog that misses the device")
	}
	if code, out := f.t2("POST", fmt.Sprintf("/api/v1/software/requests/%d/approve", req), fmt.Sprintf(`{"catalog":%d}`, lab)); code != 200 {
		t.Fatalf("decision into a reaching catalog: %d %s", code, out)
	}
	var name string
	db.QueryRow(ctx, `SELECT a.name FROM catalog_requests q JOIN catalog_apps a ON a.slug = q.app WHERE q.id=$1`, req).Scan(&name)
	if name != "org.spoof.App" {
		t.Fatalf("new app named %q", name)
	}
}
