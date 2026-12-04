package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestTenantConfigSeparation checks the configuration rules between
// tenants: the default tenant's installation wide rows (default, shared
// blueprints and items, their ancestors) change in the global view only,
// sharing, parents, versions, pilots and group names stay per tenant, and
// global changes of a tenant's rows are audited in that tenant.
func TestTenantConfigSeparation(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db := resetDB(t, dsn)
	s := &Server{db: db, cmdKey: testCmdKey, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", StaleAfter: 24 * time.Hour, MultiTenant: true,
		SessionKey: bytes.Repeat([]byte{7}, 32), LocalLogin: true, CADir: t.TempDir(),
	}}
	s.rt.Store(&runtimeState{set: Settings{LocalLogin: true, StaleHours: 24, OIDCIssuer: "https://idp.test", OIDCClientID: "x"}, auth: &oidcAuth{}})
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	id := func(q string, args ...any) int64 {
		t.Helper()
		var v int64
		if err := db.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	str := func(q string, args ...any) string {
		t.Helper()
		var v string
		if err := db.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	exec(`INSERT INTO tenants(id, name) VALUES (2, 'tenant-a')`)
	exec(`INSERT INTO console_users(email, role, tenant_id) VALUES ('one@d.test', 'admin', 1), ('root@msp.test', 'admin', NULL), ('a@a.test', 'admin', 2)`)
	exec(`INSERT INTO console_users(email, role, tenant_id, scope_tags) VALUES ('help@d.test', 'helpdesk', NULL, '{x}')`)
	exec(`INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id) VALUES
		('deva', 'a1', now() + interval '1 year', 'host-a', 2), ('dev1', 'd1', now() + interval '1 year', 'host-1', 1)`)
	def := id(`SELECT id FROM blueprints WHERE name='default' AND tenant_id=1`)
	banner := `{"motd":"x"}`
	sharedItem := id(`INSERT INTO library_items(name, type, payload, tenant_id, shared) VALUES ('shared-item', 'com.limdm.banner', $1, 1, true) RETURNING id`, banner)
	ownItem := id(`INSERT INTO library_items(name, type, payload, tenant_id) VALUES ('own-item', 'com.limdm.banner', $1, 1) RETURNING id`, banner)
	rootItem := id(`INSERT INTO library_items(name, type, payload, tenant_id) VALUES ('root-item', 'com.limdm.banner', $1, 1) RETURNING id`, banner)
	itemA := id(`INSERT INTO library_items(name, type, payload, tenant_id) VALUES ('item-a', 'com.limdm.banner', $1, 2) RETURNING id`, banner)
	// root-item reaches every tenant through the shared blueprint's ancestor
	tree, _ := json.Marshal([]api.Node{{Kind: "assign", Items: []int64{rootItem}}})
	ancestor := id(`INSERT INTO blueprints(name, tenant_id, tree) VALUES ('ancestor', 1, $1) RETURNING id`, string(tree))
	sharedBP := id(`INSERT INTO blueprints(name, tenant_id, shared, parent_id) VALUES ('shared-bp', 1, true, $1) RETURNING id`, ancestor)
	ownBP := id(`INSERT INTO blueprints(name, tenant_id) VALUES ('own-bp', 1) RETURNING id`)
	privBP := id(`INSERT INTO blueprints(name, tenant_id) VALUES ('private-bp', 1) RETURNING id`)
	exec(`UPDATE devices SET blueprint_id=$1 WHERE id='deva'`, sharedBP)

	t1, global, tA := withTenant(ctx, 1), ctx, withTenant(ctx, 2)
	status := func(err error) int {
		code, _ := errStatus(err)
		if err != nil && code == 0 {
			t.Fatalf("unexpected error: %v", err)
		}
		return code
	}

	// M01: tenant 1 requests never change what other tenants receive
	for _, c := range []struct {
		table string
		id    int64
		wide  bool
	}{{"blueprints", def, true}, {"blueprints", sharedBP, true}, {"blueprints", ancestor, true}, {"blueprints", ownBP, false},
		{"library_items", sharedItem, true}, {"library_items", rootItem, true}, {"library_items", ownItem, false}} {
		err := tenantGuard(t1, db, c.table, c.id)
		if got := status(err) == http.StatusForbidden; got != c.wide {
			t.Errorf("tenantGuard %s %d for tenant 1: %v, want refused %v", c.table, c.id, err, c.wide)
		}
		if err := tenantGuard(global, db, c.table, c.id); err != nil {
			t.Errorf("tenantGuard %s %d global: %v", c.table, c.id, err)
		}
		if got := s.tenantOwns(ctx, session{Tenant: 1}, c.table, c.id, false); got == c.wide {
			t.Errorf("tenantOwns %s %d for a change by tenant 1: %v", c.table, c.id, got)
		}
		if !s.tenantOwns(ctx, session{Tenant: 1}, c.table, c.id, true) {
			t.Errorf("tenantOwns %s %d for reading by tenant 1", c.table, c.id)
		}
	}
	it := api.LibraryItem{ID: sharedItem, Name: "shared-item", Type: "com.limdm.banner", Payload: json.RawMessage(`{"motd":"changed"}`)}
	if code := status(s.saveLibraryItem(t1, "one@d.test", &it)); code != http.StatusForbidden {
		t.Errorf("tenant 1 saves a shared item: %d", code)
	}
	if code := status(s.deleteLibraryItem(t1, "one@d.test", rootItem)); code != http.StatusForbidden {
		t.Errorf("tenant 1 deletes an item of an ancestor of a shared blueprint: %d", code)
	}
	bp := blueprintRec{ID: def, Name: "default", Tree: []api.Node{{Kind: "assign", Items: []int64{ownItem}}}}
	if code := status(s.saveBlueprint(t1, "one@d.test", &bp)); code != http.StatusForbidden {
		t.Errorf("tenant 1 saves default: %d", code)
	}
	own, err := s.owned(t1, "blueprints")
	if err != nil {
		t.Fatal(err)
	}
	if own(def) || own(sharedBP) || own(ancestor) || !own(ownBP) {
		t.Errorf("read only flags for tenant 1: default %v shared %v ancestor %v own %v", own(def), own(sharedBP), own(ancestor), own(ownBP))
	}
	// the same over the admin API, as a tenant 1 account
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	one := consoleAPI(t, s, admin.URL, session{Email: "one@d.test", Role: "admin", Tenant: 1, IAT: time.Now(), Last: time.Now()})
	if code, body := one("DELETE", "/api/v1/blueprints/"+strconv.FormatInt(sharedBP, 10), ""); code != http.StatusForbidden {
		t.Errorf("tenant 1 account deletes a shared blueprint: %d %s", code, body)
	}
	if code, body := one("PUT", "/api/v1/library-items/"+strconv.FormatInt(ownItem, 10), `{"name":"own-item","type":"com.limdm.banner","payload":{"motd":"y"}}`); code != http.StatusOK {
		t.Errorf("tenant 1 account saves its own item: %d %s", code, body)
	}
	// global requests keep full access and audit in the row's tenant (M49)
	it = api.LibraryItem{ID: itemA, Name: "item-a", Type: "com.limdm.banner", Payload: json.RawMessage(`{"motd":"z"}`)}
	if err := s.saveLibraryItem(global, "root@msp.test", &it); err != nil {
		t.Fatal(err)
	}
	if got := str(`SELECT coalesce(tenant_id::text, 'global') FROM audit_log WHERE action='library.save' AND target='item-a' ORDER BY id DESC LIMIT 1`); got != "2" {
		t.Errorf("global save of a tenant 2 item audited in %s", got)
	}
	bpA := blueprintRec{Name: "bp-a", Tree: []api.Node{{Kind: "assign", Items: []int64{itemA}}}}
	if err := s.saveBlueprint(tA, "a@a.test", &bpA); err != nil {
		t.Fatal(err)
	}
	if err := s.deleteBlueprint(global, "root@msp.test", bpA.ID); err != nil {
		t.Fatal(err)
	}
	if got := str(`SELECT coalesce(tenant_id::text, 'global') FROM audit_log WHERE action='blueprint.delete' ORDER BY id DESC LIMIT 1`); got != "2" {
		t.Errorf("global delete of a tenant 2 blueprint audited in %s", got)
	}

	// M04: a tenant's blueprint inherits only from its tenant or a shared one
	child := blueprintRec{Name: "child-a", Parent: &privBP, Tree: []api.Node{}}
	if code := status(s.validateBlueprint(withTenant(ctx, 2), child)); code != http.StatusUnprocessableEntity {
		t.Errorf("tenant 2 blueprint with a private default tenant parent: %d", code)
	}
	child.Parent = &sharedBP
	if err := s.validateBlueprint(withTenant(ctx, 2), child); err != nil {
		t.Errorf("tenant 2 blueprint with a shared parent: %v", err)
	}

	// M02: unsharing keeps default and blueprints other tenants use
	err = s.setShared(ctx, session{Email: "root@msp.test"}, nil, []int64{sharedItem})
	if code := status(err); code != http.StatusConflict || !strings.Contains(err.Error(), "shared-bp") {
		t.Errorf("unsharing a blueprint tenant 2 devices use: %v", err)
	}
	exec(`UPDATE devices SET blueprint_id=NULL WHERE id='deva'`)
	if err := s.setShared(ctx, session{Email: "root@msp.test"}, nil, []int64{sharedItem}); err != nil {
		t.Fatal(err)
	}
	if got := str(`SELECT shared::text FROM blueprints WHERE id=$1`, def); got != "true" {
		t.Errorf("default unshared")
	}
	exec(`UPDATE blueprints SET shared=true WHERE id=$1`, sharedBP)
	exec(`INSERT INTO enroll_tokens(token_hash, note, uses_left, expires_at, created_by, tenant_id, blueprint_id) VALUES ('tok', 'n', 1, now() + interval '1 day', 'a@a.test', 2, $1)`, sharedBP)
	if code := status(s.deleteBlueprint(global, "root@msp.test", sharedBP)); code != http.StatusConflict {
		t.Errorf("deleting a blueprint another tenant's token uses: %d", code)
	}
	exec(`DELETE FROM enroll_tokens`)

	// M09: tenants read only versions saved while an item was shared
	exec(`UPDATE library_items SET shared=false WHERE id=$1`, ownItem)
	it = api.LibraryItem{ID: ownItem, Name: "own-item", Type: "com.limdm.banner", Payload: json.RawMessage(`{"motd":"private"}`)}
	if err := s.saveLibraryItem(global, "root@msp.test", &it); err != nil {
		t.Fatal(err)
	}
	if err := s.setShared(ctx, session{Email: "root@msp.test"}, []int64{sharedBP}, []int64{sharedItem, ownItem}); err != nil {
		t.Fatal(err)
	}
	vs, err := s.itemVersions(tA, ownItem)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 1 || vs[0].Note != "shared" {
		t.Errorf("tenant 2 reads versions from before sharing: %d", len(vs))
	}
	if all, _ := s.itemVersions(global, ownItem); len(all) < 3 {
		t.Errorf("global view reads every version: %d", len(all))
	}

	// M07: the pilot copy of a shared blueprint is shared in its tenant
	exec(`UPDATE devices SET blueprint_id=$1 WHERE id='deva'`, sharedBP)
	root := consoleAPI(t, s, admin.URL, session{Email: "root@msp.test", Role: "admin", IAT: time.Now(), Last: time.Now()})
	code, body := root("POST", "/api/v1/config/blueprints/"+strconv.FormatInt(sharedBP, 10)+"/pilot", `{"tree":[],"devices":["deva","deva"]}`)
	if code != http.StatusCreated {
		t.Fatalf("pilot: %d %s", code, body)
	}
	if got := str(`SELECT b.tenant_id || ' ' || b.shared FROM devices d JOIN blueprints b ON b.id=d.blueprint_id WHERE d.id='deva'`); got != "1 true" {
		t.Errorf("pilot copy: %s", got)
	}
	if code, body := root("POST", "/api/v1/config/blueprints/"+strconv.FormatInt(sharedBP, 10)+"/pilot/abort", ""); code != http.StatusOK {
		t.Fatalf("abort: %d %s", code, body)
	}
	if got := id(`SELECT blueprint_id FROM devices WHERE id='deva'`); got != sharedBP {
		t.Errorf("device back on %d", got)
	}

	// firewall targets: tenant 1 never offers what other tenants receive
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		list, err := firewallTargets(t1, tx, "dev1")
		if err != nil {
			return err
		}
		ids := []int64{}
		for _, f := range list {
			ids = append(ids, f.ID)
			if f.Devices > 1 {
				t.Errorf("target %s counts other tenants' devices: %d", f.Name, f.Devices)
			}
		}
		if slices.Contains(ids, sharedBP) || slices.Contains(ids, ancestor) || !slices.Contains(ids, ownBP) {
			t.Errorf("firewall targets for tenant 1: %v", ids)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// M12: group names only of groups with the tenant's users
	exec(`INSERT INTO dir_groups(id, external_id, source, name) VALUES (1, 'g1', 'scim', 'group-of-a'), (2, 'g2', 'scim', 'group-secret')`)
	exec(`INSERT INTO dir_users(id, source, user_name, email) VALUES (1, 'scim', 'u1', 'u1@x.test')`)
	exec(`INSERT INTO dir_members(group_id, user_id) VALUES (1, 1)`)
	exec(`UPDATE devices SET primary_user_id=1 WHERE id='deva'`)
	exec(`INSERT INTO blueprint_group_assignments(group_id, blueprint_id, priority) VALUES (1, $1, 1), (2, $1, 2)`, sharedBP)
	assign, err := s.blueprintAssignments(tA)
	if err != nil {
		t.Fatal(err)
	}
	if a := assign[sharedBP]; a == nil || len(a.Groups) != 1 || a.Groups[0].Group != "group-of-a" {
		t.Errorf("tenant 2 group assignments: %+v", a)
	}

	// M08: device scoped callers are refused on the configuration lists
	help := consoleAPI(t, s, admin.URL, session{Email: "help@d.test", Role: "helpdesk", IAT: time.Now(), Last: time.Now()})
	for _, p := range []string{"/api/v1/config/blueprints", "/api/v1/config/library"} {
		if code, _ := help("GET", p, ""); code != http.StatusForbidden {
			t.Errorf("scoped helpdesk on %s: %d", p, code)
		}
	}
}
