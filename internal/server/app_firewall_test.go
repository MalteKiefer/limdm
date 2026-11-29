package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestAppFirewall(t *testing.T) {
	s, db, call := dashServer(t)
	ctx := context.Background()
	inv := &api.FirewallInventory{Backend: "ufw", Active: true, Policy: api.FirewallPolicies{In: "deny", Out: "allow"}, Rules: []api.FirewallInvRule{
		{Source: "ufw", Origin: "foreign", Direction: "in", Action: "allow", Port: "8080", Proto: "tcp", Raw: "ufw allow 8080/tcp"},
		{Source: "ufw", Origin: "foreign", Direction: "in", Action: "allow", Port: "22", Proto: "tcp", Raw: "ufw allow 22", Risk: "ssh"},
		// the agent claims foreign; the server classifies it as Docker's
		{Source: "iptables", Origin: "foreign", Table: "filter", Chain: "FORWARD", Direction: "forward", Action: "accept", Raw: "-A FORWARD -o docker0 -j ACCEPT"},
	}}
	store := func(req api.CheckinRequest) bool {
		t.Helper()
		var need bool
		if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) (err error) { need, err = storeFirewall(ctx, tx, "d1", req); return err }); err != nil {
			t.Fatal(err)
		}
		return need
	}
	if !store(api.CheckinRequest{FirewallHash: "h1"}) {
		t.Fatal("no inventory stored, but not asked for")
	}
	if store(api.CheckinRequest{Firewall: inv, FirewallHash: "h1"}) || store(api.CheckinRequest{FirewallHash: "h1"}) || !store(api.CheckinRequest{FirewallHash: "h2"}) {
		t.Fatal("need firewall")
	}
	if store(api.CheckinRequest{}) {
		t.Fatal("old agent asked for an inventory")
	}
	code, body := call(dashAuditor, "GET", "/api/v1/devices/d1/firewall", ``)
	var doc struct {
		Reports bool
		Rules   []apiFirewallRule
	}
	if json.Unmarshal([]byte(body), &doc); code != 200 || !doc.Reports || len(doc.Rules) != 3 {
		t.Fatalf("get: %d %s", code, body)
	}
	web, ssh, docker := doc.Rules[0], doc.Rules[1], doc.Rules[2]
	if docker.Origin != api.OriginSystem || web.Origin != api.OriginForeign || web.AdoptError != "" || docker.ID == "" {
		t.Fatalf("classes: %+v", doc.Rules)
	}
	cmd := func(sess session, rule string, confirm bool) (int, string) {
		b, _ := json.Marshal(map[string]any{"type": "firewall_remove_rule", "params": map[string]any{"rule_id": rule, "confirm_risk": confirm}})
		return call(sess, "POST", "/api/v1/devices/d1/commands", string(b))
	}
	if code, _ := cmd(dashHelpdesk, web.ID, false); code != 403 {
		t.Fatalf("helpdesk discard: %d", code)
	}
	if code, body := cmd(dashAdmin, docker.ID, true); code != 422 || !strings.Contains(body, "never removed") {
		t.Fatalf("system discard: %d %s", code, body)
	}
	if code, body := cmd(dashAdmin, ssh.ID, false); code != 422 || !strings.Contains(body, "confirm the risk") {
		t.Fatalf("ssh discard: %d %s", code, body)
	}
	if code, body := cmd(dashAdmin, ssh.ID, true); code != 202 || !strings.Contains(body, "approval_id") {
		t.Fatalf("discard with four eyes: %d %s", code, body)
	}
	var payload string
	if err := db.QueryRow(ctx, `SELECT payload->>'payload' FROM approvals WHERE target='d1' ORDER BY id DESC LIMIT 1`).Scan(&payload); err != nil ||
		!strings.Contains(payload, `"raw":"ufw allow 22"`) || !strings.Contains(payload, `"confirm_risk":true`) {
		t.Fatalf("approval payload %q %v", payload, err)
	}
	// adopt into a new item: created, not enforcing, assigned in the device's blueprint
	if code, _ := call(dashHelpdesk, "POST", "/api/v1/devices/d1/firewall/rules/"+web.ID+"/adopt", `{"name":"adopted"}`); code != 403 {
		t.Fatalf("helpdesk adopt: %d", code)
	}
	if code, body := call(dashAdmin, "POST", "/api/v1/devices/d1/firewall/rules/"+docker.ID+"/adopt", `{"name":"adopted"}`); code != 422 {
		t.Fatalf("system adopt: %d %s", code, body)
	}
	items := func() int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM library_items`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := items()
	var def int64
	if err := db.QueryRow(ctx, `SELECT id FROM blueprints WHERE name='default' AND tenant_id=1`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	code, body = call(dashAdmin, "GET", "/api/v1/devices/d1/firewall/targets", ``)
	if code != 200 || !strings.Contains(body, `"global_default":true`) || !strings.Contains(body, `"device":true`) {
		t.Fatalf("targets: %d %s", code, body)
	}
	adopt := func(sess session, dev, rule, body string) (int, string) {
		return call(sess, "POST", "/api/v1/devices/"+dev+"/firewall/rules/"+rule+"/adopt", body)
	}
	// a new item needs a picked blueprint, and the global default a confirmation
	for _, b := range []string{`{"name":"adopted"}`, `{"name":"adopted","blueprint_id":` + itoa(def) + `}`, `{"name":"adopted","blueprint_id":999999,"confirm":true}`} {
		if code, body := adopt(dashAdmin, "d1", web.ID, b); code != 422 || items() != before {
			t.Fatalf("adopt %s: %d %s, items %d", b, code, body, items())
		}
	}
	// a failing assignment leaves no item behind
	if _, err := db.Exec(ctx, `UPDATE blueprints SET tree='{"broken":true}' WHERE id=$1`, def); err != nil {
		t.Fatal(err)
	}
	if code, _ := adopt(dashAdmin, "d1", web.ID, `{"name":"adopted","blueprint_id":`+itoa(def)+`,"confirm":true}`); code == 200 || items() != before {
		t.Fatalf("broken blueprint: %d, items %d", code, items())
	}
	if _, err := db.Exec(ctx, `UPDATE blueprints SET tree='[]' WHERE id=$1`, def); err != nil {
		t.Fatal(err)
	}
	code, body = adopt(dashAdmin, "d1", web.ID, `{"name":"adopted","blueprint_id":`+itoa(def)+`,"confirm":true}`)
	var res struct {
		ItemID  int64 `json:"item_id"`
		Created bool
	}
	if json.Unmarshal([]byte(body), &res); code != 200 || !res.Created || res.ItemID == 0 {
		t.Fatalf("adopt: %d %s", code, body)
	}
	var raw string
	var assigned bool
	if err := db.QueryRow(ctx, `SELECT payload::text, EXISTS(SELECT 1 FROM blueprints WHERE name='default' AND tree::text LIKE '%'||$2||'%') FROM library_items WHERE id=$1`,
		res.ItemID, itoa(res.ItemID)).Scan(&raw, &assigned); err != nil || !strings.Contains(raw, `"8080/tcp"`) || !strings.Contains(raw, `"enforce": false`) || !assigned {
		t.Fatalf("item %s assigned=%v %v", raw, assigned, err)
	}
	// a tenant admin picks only blueprints of its tenant, never the global default
	var own, foreign int64
	if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tenants(id, name) VALUES (2, 'two'), (3, 'three') ON CONFLICT DO NOTHING;
			INSERT INTO console_users(email, role, tenant_id) VALUES ('t2@firma.de', 'admin', 2);
			INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id) VALUES ('t2d', 's', now(), 'twodev', 2)`); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO blueprints(name, tenant_id) VALUES ('two', 2) RETURNING id`).Scan(&own); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO blueprints(name, tenant_id) VALUES ('three', 3) RETURNING id`).Scan(&foreign)
	}); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		_, err := storeFirewall(ctx, tx, "t2d", api.CheckinRequest{Firewall: inv, FirewallHash: "h3"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	tadmin := session{Email: "t2@firma.de", Role: "admin", Tenant: 2}
	code, body = call(tadmin, "GET", "/api/v1/devices/t2d/firewall/targets", ``)
	if code != 200 || !strings.Contains(body, `"name":"two"`) || strings.Contains(body, `"default"`) || strings.Contains(body, `"three"`) {
		t.Fatalf("tenant targets: %d %s", code, body)
	}
	before = items()
	for _, bp := range []int64{def, foreign} {
		if code, body := adopt(tadmin, "t2d", web.ID, `{"name":"t2 item","blueprint_id":`+itoa(bp)+`,"confirm":true}`); code != 422 || items() != before {
			t.Fatalf("tenant admin into blueprint %d: %d %s", bp, code, body)
		}
	}
	if code, body := adopt(tadmin, "t2d", web.ID, `{"name":"t2 item","blueprint_id":`+itoa(own)+`}`); code != 200 || items() != before+1 {
		t.Fatalf("tenant admin into own blueprint: %d %s", code, body)
	}
	// a global administrator's new item belongs to the tenant of the blueprint
	if code, body := adopt(dashAdmin, "t2d", web.ID, `{"name":"t2 global","blueprint_id":`+itoa(own)+`}`); code != 200 {
		t.Fatalf("global admin into tenant blueprint: %d %s", code, body)
	}
	var itemTenant int64
	if db.QueryRow(ctx, `SELECT tenant_id FROM library_items WHERE name='t2 global'`).Scan(&itemTenant); itemTenant != 2 {
		t.Fatalf("adopted item in tenant %d", itemTenant)
	}
	// items of a third tenant never pass a blueprint's validation
	var t3item int64
	if err := db.QueryRow(ctx, `INSERT INTO library_items(name, type, payload, tenant_id) VALUES ('t3 item', 'com.limdm.firewall', '{}', 3) RETURNING id`).Scan(&t3item); err != nil {
		t.Fatal(err)
	}
	if err := s.validateBlueprint(ctx, blueprintRec{ID: own, Name: "two", Tree: []api.Node{{Kind: "assign", Items: []int64{t3item}}}}); err == nil {
		t.Fatal("tenant 3 item accepted in a tenant 2 blueprint")
	}
	// a deleted tenant blueprint is restored into its tenant
	if code, body := call(dashAdmin, "DELETE", "/api/v1/blueprints/"+itoa(own), ""); code != 204 {
		t.Fatalf("delete tenant blueprint: %d %s", code, body)
	}
	if code, body := call(dashAdmin, "POST", "/api/v1/config/blueprints/"+itoa(own)+"/rollback", `{"version":1}`); code != 200 {
		t.Fatalf("restore tenant blueprint: %d %s", code, body)
	}
	var bpTenant int64
	if db.QueryRow(ctx, `SELECT tenant_id FROM blueprints WHERE id=$1`, own).Scan(&bpTenant); bpTenant != 2 {
		t.Fatalf("restored into tenant %d", bpTenant)
	}
	// keep into the same item; the page lists it as accepted
	if code, body := call(dashAdmin, "POST", "/api/v1/devices/d1/firewall/rules/"+ssh.ID+"/keep", `{"item_id":`+itoa(res.ItemID)+`}`); code != 200 {
		t.Fatalf("keep: %d %s", code, body)
	}
	_, body = call(dashAuditor, "GET", "/api/v1/devices/d1/firewall", ``)
	if json.Unmarshal([]byte(body), &doc); !doc.Rules[1].Kept || doc.Rules[0].Kept {
		t.Fatalf("kept: %s", body)
	}
	// discard is declarative: a remove entry in a firewall item, never for a
	// system rule, a rule with a risk only confirmed, and with four eyes on
	// the item waits for approval instead of changing
	rm := func(rule, body string) (int, string) {
		return call(dashAdmin, "POST", "/api/v1/devices/d1/firewall/rules/"+rule+"/remove", body)
	}
	if code, body := rm(docker.ID, `{"item_id":`+itoa(res.ItemID)+`}`); code != 422 {
		t.Fatalf("remove system rule: %d %s", code, body)
	}
	if code, body := rm(ssh.ID, `{"item_id":`+itoa(res.ItemID)+`}`); code != 422 || !strings.Contains(body, "confirm the risk") {
		t.Fatalf("remove ssh rule unconfirmed: %d %s", code, body)
	}
	if code, body := rm(web.ID, `{"item_id":`+itoa(res.ItemID)+`}`); code != 202 || !strings.Contains(body, "approval_id") {
		t.Fatalf("remove under four eyes: %d %s", code, body)
	}
	if code, body := rm(web.ID, `{"name":"rm new","blueprint_id":`+itoa(def)+`,"confirm":true}`); code != 409 || !strings.Contains(body, "existing firewall item") {
		t.Fatalf("remove into a new item under four eyes: %d %s", code, body)
	}
	var payload2 string
	if err := db.QueryRow(ctx, `SELECT payload::text FROM library_items WHERE id=$1`, res.ItemID).Scan(&payload2); err != nil || strings.Contains(payload2, `"remove"`) {
		t.Fatalf("item changed before approval: %s %v", payload2, err)
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action IN ('firewall.adopt', 'firewall.keep') AND target='d1'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit %d %v", n, err)
	}
	if code, _ := call(dashAuditor, "GET", "/api/v1/devices/nope/firewall", ``); code != 404 {
		t.Fatalf("unknown device: %d", code)
	}
	_ = s
}
