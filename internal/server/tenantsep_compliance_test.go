package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/maltekiefer/limdm/internal/api"
)

// Tenant and device scope separation of risk exceptions, CVE data, log
// alerts, notification channels, the audit status, syslog forwarding and
// the catalog, and the tenant of audit entries of global requests.
func TestTenantSepCompliance(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db := resetDB(t, dsn)
	s := &Server{db: db, cmdKey: testCmdKey, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", StaleAfter: 24 * time.Hour, MultiTenant: true, SessionKey: bytes.Repeat([]byte{7}, 32),
	}}
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, OIDCIssuer: "https://idp.test", OIDCClientID: "x",
		CVEFeeds: CVEFeedSettings{Debian: true, Ubuntu: true, KEV: true}}, auth: &oidcAuth{}})
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scalar := func(q string, args ...any) string {
		t.Helper()
		var v string
		if err := db.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	exec(`INSERT INTO tenants(id, name) VALUES (2, 'tenant-a'), (3, 'tenant-b')`)
	exec(`INSERT INTO console_users(email, role, tenant_id, scope_tags) VALUES ('a@a.test', 'admin', 2, '{}'), ('aud@a.test', 'auditor', 2, '{a}'),
		('b@b.test', 'admin', 3, '{}'), ('root@msp.test', 'admin', NULL, '{}')`)
	exec(`INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id, tags, inventory) VALUES
		('deva', 'a1', now() + interval '1 year', 'host-a', 2, '{a}', '{"os_id":"debian","os_version":"12"}'),
		('devx', 'x1', now() + interval '1 year', 'host-x', 2, '{x}', '{"os_id":"debian","os_version":"12"}'),
		('devb', 'b1', now() + interval '1 year', 'host-b', 3, '{b}', '{"os_id":"ubuntu","os_version":"24.04"}')`)

	srv := httptest.NewServer(s.AdminHandler())
	defer srv.Close()
	now := time.Now()
	admA := consoleAPI(t, s, srv.URL, session{Email: "a@a.test", Role: "admin", Tenant: 2, IAT: now, Last: now})
	audA := consoleAPI(t, s, srv.URL, session{Email: "aud@a.test", Role: "auditor", Tags: []string{"a"}, Tenant: 2, IAT: now, Last: now})
	root := consoleAPI(t, s, srv.URL, session{Email: "root@msp.test", Role: "admin", IAT: now, Last: now})
	rootA := consoleAPI(t, s, srv.URL, session{Email: "root@msp.test", Role: "admin", Tenant: 2, IAT: now, Last: now})
	auditTenant := func(action string) string {
		t.Helper()
		return scalar(`SELECT coalesce(string_agg(coalesce(tenant_id::text, 'global'), ',' ORDER BY id), '') FROM audit_log WHERE action=$1`, action)
	}

	// M28: in the view of all tenants an exception has no tenant to belong to
	day := now.AddDate(0, 1, 0).Format(time.DateOnly)
	ex := func(tag string) string {
		return `{"check_id":"ssh.root","mode":"advisory","reason":"r","owner":"o","approver":"ciso","tag":"` + tag + `","expires":"` + day + `"}`
	}
	if code, body := root("POST", "/api/v1/exceptions", ex("")); code != 400 || !strings.Contains(body, "pick a tenant") {
		t.Fatalf("exception in the view of all tenants: %d %s", code, body)
	}
	for _, tag := range []string{"", "a", "x"} {
		if code, body := rootA("POST", "/api/v1/exceptions", ex(tag)); code != 201 {
			t.Fatalf("exception in tenant view: %d %s", code, body)
		}
	}
	if got := scalar(`SELECT string_agg(DISTINCT tenant_id::text, ',') FROM risk_exceptions`); got != "2" {
		t.Fatalf("exceptions filed under %s", got)
	}
	if got := auditTenant("exception.add"); got != "2,2,2" {
		t.Fatalf("exception.add audited under %s", got)
	}
	// M29: a scoped auditor sees exceptions for every device and for its tags
	_, body := audA("GET", "/api/v1/exceptions", "")
	if strings.Count(body, `"check_id"`) != 2 || strings.Contains(body, `"tag":"x"`) || !strings.Contains(body, `"tenant_id":2`) {
		t.Fatalf("scoped exception list: %s", body)
	}
	if code, body := audA("GET", "/api/v1/exports/exceptions.csv", ""); code != 200 || strings.Count(body, "\n") != 3 || !strings.Contains(body, ",tenant_id") {
		t.Fatalf("scoped exceptions.csv: %d %s", code, body)
	}
	// M49: a global revoke is audited under the exception's tenant
	exID := scalar(`SELECT min(id)::text FROM risk_exceptions`)
	if code, _ := root("DELETE", "/api/v1/exceptions/"+exID, ""); code != 204 {
		t.Fatalf("global revoke: %d", code)
	}
	if got := auditTenant("exception.revoke"); got != "2" {
		t.Fatalf("exception.revoke audited under %q", got)
	}

	// M14: a body id never names the rule to change
	bRule := scalar(`INSERT INTO log_alerts(tenant_id, name, query, threshold, window_minutes, created_by, last_count, last_fired_at)
		VALUES (3, 'b-rule', 'x', 1, 60, 'b@b.test', 5, now()) RETURNING id::text`)
	if code, body := admA("POST", "/api/v1/logs/alerts", `{"id":`+bRule+`,"name":"hijack","query":"y","threshold":1,"window_minutes":60,"enabled":false}`); code != 200 {
		t.Fatalf("alert save: %d %s", code, body)
	}
	if got := scalar(`SELECT name || enabled::text FROM log_alerts WHERE id=$1`, bRule); got != "b-ruletrue" {
		t.Fatalf("other tenant's rule changed: %s", got)
	}
	if code, _ := admA("PUT", "/api/v1/logs/alerts/"+bRule, `{"name":"hijack","query":"y","threshold":1,"window_minutes":60}`); code != 404 {
		t.Fatalf("other tenant's rule by path: %d", code)
	}
	// M35: a scoped auditor gets no counts
	exec(`UPDATE log_alerts SET last_count = 7, last_fired_at = now() WHERE tenant_id = 2`)
	if _, body := audA("GET", "/api/v1/logs/alerts", ""); !strings.Contains(body, `"hijack"`) || strings.Contains(body, `7`) {
		t.Fatalf("scoped alert list: %s", body)
	}
	// M49: global save and delete of a tenant rule are audited under it
	if code, _ := root("PUT", "/api/v1/logs/alerts/"+bRule, `{"name":"b-rule","query":"x","threshold":1,"window_minutes":60,"enabled":true}`); code != 200 {
		t.Fatal("global alert save")
	}
	if code, _ := root("DELETE", "/api/v1/logs/alerts/"+bRule, ""); code != 204 {
		t.Fatal("global alert delete")
	}
	if got := auditTenant("logs.alert_save"); got != "2,3" {
		t.Fatalf("logs.alert_save audited under %s", got)
	}
	if got := auditTenant("logs.alert_delete"); got != "3" {
		t.Fatalf("logs.alert_delete audited under %s", got)
	}

	// M37: channel names are unique per tenant only
	chB := scalar(`INSERT INTO notification_channels(name, kind, tenant_id) VALUES ('ops', 'webhook', 3) RETURNING id::text`)
	if code, body := admA("POST", "/api/v1/notification-channels", `{"name":"ops","kind":"webhook","url":"https://hooks.example.com/x"}`); code != 201 && code != 200 {
		t.Fatalf("same channel name in another tenant: %d %s", code, body)
	}
	if code, _ := admA("POST", "/api/v1/notification-channels", `{"name":"ops","kind":"webhook","url":"https://hooks.example.com/x"}`); code != 409 {
		t.Fatalf("same channel name in the same tenant: %d", code)
	}
	// M49: global disable and delete are audited under the channel's tenant
	if code, _ := root("PATCH", "/api/v1/notification-channels/"+chB, `{"enabled":false}`); code != 204 && code != 200 {
		t.Fatalf("global channel disable: %d", code)
	}
	if code, _ := root("DELETE", "/api/v1/notification-channels/"+chB, ""); code != 204 && code != 200 {
		t.Fatalf("global channel delete: %d", code)
	}
	if got := auditTenant("notification.channel_disable") + "|" + auditTenant("notification.channel_delete"); got != "3|3" {
		t.Fatalf("channel changes audited under %s", got)
	}

	// M49: enrollment tokens of a global request are audited under their tenant
	tok := sha("lmt_sep")
	exec(`INSERT INTO enroll_tokens(token_hash, note, uses_left, expires_at, created_by, tenant_id) VALUES ($1, 'n', 1, now() + interval '1 day', 'b@b.test', 3)`, tok)
	if code, _ := root("DELETE", "/api/v1/enrollment-tokens/"+hex.EncodeToString(tok), ""); code != 204 {
		t.Fatalf("global token revoke: %d", code)
	}
	if got := auditTenant("token.revoke"); got != "3" {
		t.Fatalf("token.revoke audited under %s", got)
	}

	// M27, M49: everyone reads a global acceptance; a tenant cannot reopen
	// it, a global reopen audits one entry per tenant
	exec(`INSERT INTO cve_acceptances(tenant_id, cve, reason, expires_at, created_by) VALUES (NULL, 'CVE-2026-0001', 'global', now() + interval '1 day', 'root@msp.test'),
		(2, 'CVE-2026-0001', 'ta', now() + interval '1 day', 'a@a.test'), (3, 'CVE-2026-0001', 'tb', now() + interval '1 day', 'b@b.test')`)
	list, err := s.cveAcceptances(ctx, session{Role: "admin", Tenant: 2}, "CVE-2026-0001")
	if err != nil || len(list) != 2 {
		t.Fatalf("tenant reads own and global acceptances: %v %d", err, len(list))
	}
	if code, _ := admA("POST", "/api/v1/vulnerabilities/CVE-2026-0001/reopen", ""); code != 204 {
		t.Fatalf("tenant reopen: %d", code)
	}
	if got := scalar(`SELECT string_agg(coalesce(tenant_id::text, 'g') || (revoked_at IS NULL)::text, ',' ORDER BY id) FROM cve_acceptances`); got != "gtrue,2false,3true" {
		t.Fatalf("tenant reopen touched %s", got)
	}
	if code, _ := root("POST", "/api/v1/vulnerabilities/CVE-2026-0001/reopen", ""); code != 204 {
		t.Fatalf("global reopen: %d", code)
	}
	if got := auditTenant("vulnerability.reopen"); got != "2,global,3" && got != "2,3,global" {
		t.Fatalf("vulnerability.reopen audited under %s", got)
	}

	// M30: the action filter lists only actions the caller may read
	if err := s.auditAction(withTenant(ctx, 3), "b@b.test", "secret.b_only", "", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, body := admA("GET", "/api/v1/audit/status", ""); strings.Contains(body, "secret.b_only") || !strings.Contains(body, "exception.add") {
		t.Fatalf("audit status actions: %s", body)
	}

	// M31: feeds of distributions only other tenants run stay hidden
	exec(`INSERT INTO cve_feeds(distro, fetched_at, rows) VALUES ('debian', now(), 1), ('ubuntu', now(), 2)`)
	if _, body := admA("GET", "/api/v1/updates/cve-feeds", ""); strings.Contains(body, "ubuntu") || !strings.Contains(body, "debian") || !strings.Contains(body, "kev") {
		t.Fatalf("tenant feed list: %s", body)
	}
	if _, body := root("GET", "/api/v1/updates/cve-feeds", ""); !strings.Contains(body, "ubuntu") {
		t.Fatalf("global feed list: %s", body)
	}

	// M46: apps scoped to another tenant's blueprints stay hidden
	bpB := scalar(`INSERT INTO blueprints(name, tenant_id) VALUES ('bp-b', 3) RETURNING id::text`)
	exec(`INSERT INTO catalog_apps(slug, name, sources, scope) VALUES ('open-app', 'Open App', '[]', '{}'), ('b-app', 'B Secret App', '[]', ARRAY[` + bpB + `]::bigint[])`)
	if _, body := admA("GET", "/api/v1/devices/catalog-apps", ""); strings.Contains(body, "B Secret App") || !strings.Contains(body, "Open App") {
		t.Fatalf("tenant catalog apps: %s", body)
	}
	if _, body := admA("GET", "/api/v1/devices/deva", ""); strings.Contains(body, "B Secret App") {
		t.Fatal("device detail names another tenant's app")
	}

	// M63: no policy payloads for device scoped accounts
	if code, _ := audA("GET", "/api/v1/compliance/policies", ""); code != 403 {
		t.Fatalf("scoped compliance policies: %d", code)
	}

	// M39: syslog carries the tenant of entries that have one
	var sent []string
	var last int64
	if err := s.forwardAudit(ctx, "mdm", &last, func(m string) error { sent = append(sent, m); return nil }); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(sent, "\n")
	if !strings.Contains(all, `action="secret.b_only"`) || !strings.Contains(all, `tenant="3" actor="b@b.test" action="secret.b_only"`) {
		t.Fatalf("syslog audit tenant: %s", all)
	}
	exec(`INSERT INTO device_events(device_id, at, detail) VALUES ('devb', now(), 'e')`)
	sent, last = nil, 0
	if err := s.forwardEvents(ctx, "mdm", &last, func(m string) error { sent = append(sent, m); return nil }); err != nil || len(sent) != 1 || !strings.Contains(sent[0], `tenant="3" device="devb"`) {
		t.Fatalf("syslog event tenant: %v %v", err, sent)
	}

	// M61: requested app names are stored without control characters
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		_, err := recordAppRequests(ctx, tx, "deva", []api.AppRequest{{Flatpak: "org.example.Evil", Name: "Evil\x1b[2J\u009bApp\nx", User: "u\x1b", Note: "n\x07ote\nline"}}, &api.Catalog{})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := scalar(`SELECT app_name || '|' || username || '|' || note FROM catalog_requests WHERE flatpak='org.example.Evil'`); got != "Evil[2JApp x|u|note\nline" {
		t.Fatalf("stored request text: %q", got)
	}

	// M62: global requests filed under a tenant before 0.41.0 move out
	exec(`INSERT INTO approvals(action, target, requested_by, expires_at, tenant_id, payload) VALUES
		('settings.save', 'settings', 'root@msp.test', now() + interval '1 day', 1, '{}'),
		('library.save', 'x', 'root@msp.test', now() + interval '1 day', 2, '{}'),
		('library.save', 'y', 'a@a.test', now() + interval '1 day', 2, '{"tenant":2}'),
		('user.reset', 'root@msp.test', 'x@msp.test', now() + interval '1 day', 1, '{}'),
		('command', 'deva', 'a@a.test', now() + interval '1 day', 2, '{}')`)
	exec(`DELETE FROM schema_applied`) // as after an upgrade: the schema runs again
	if err := migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if got := scalar(`SELECT string_agg(coalesce(tenant_id::text, 'g'), ',' ORDER BY id) FROM approvals`); got != "g,g,2,g,2" {
		t.Fatalf("approval tenants after migration: %s", got)
	}
}
