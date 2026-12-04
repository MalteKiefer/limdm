package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestApprovalTenantSeparation checks approvals, tokens, commands, views
// and report schedules keep tenants and scopes apart: requests are filed in
// the viewed tenant and checked again when decided, their audit entries land
// in the request's tenant, and scope limited callers see only their share.
func TestApprovalTenantSeparation(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db := resetDB(t, dsn)
	s := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{PublicURL: "https://mdm.test", MultiTenant: true}}
	s.rt.Store(&runtimeState{set: Settings{FourEyes: true}, auth: &oidcAuth{}})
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
	exec(`INSERT INTO console_users(email, role, tenant_id, scope_tags) VALUES ('root@msp.test', 'admin', NULL, '{}'), ('a@a.test', 'admin', 2, '{}'),
		('gone@a.test', 'admin', 2, '{}'), ('h@a.test', 'helpdesk', 2, '{a}'), ('b@b.test', 'admin', 3, '{}')`)
	exec(`INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id, tags) VALUES
		('deva', 'a1', now() + interval '1 year', 'host-a', 2, '{a}'), ('devx', 'x1', now() + interval '1 year', 'host-x', 2, '{x}')`)
	root := session{Email: "root@msp.test", Role: "admin", Super: true}
	approve := func(sess session, id string) error {
		t.Helper()
		n, _ := strconv.ParseInt(id, 10, 64)
		_, _, err := s.decideApproval(withTenant(ctx, sess.Tenant), sess, n, "approve", "")
		return err
	}
	entryTenant := func(action, target string) string {
		t.Helper()
		return scalar(`SELECT coalesce(tenant_id::text, 'global') FROM audit_log WHERE action=$1 AND target=$2 ORDER BY id DESC LIMIT 1`, action, target)
	}
	approval := func(action, target, by, payload, tenant string) string {
		t.Helper()
		return scalar(`INSERT INTO approvals(action, target, payload, requested_by, expires_at, tenant_id) VALUES ($1, $2, $3, $4, now() + interval '1 day', $5::bigint) RETURNING id::text`,
			action, target, payload, by, tenant)
	}

	// M18: a super admin viewing tenant a files under a, whatever the target names
	view := root
	view.Tenant = 2
	two := int64(2)
	id, err := s.requestApproval(withTenant(ctx, 2), view, "token.add", "b@b.test", tokenApproval{Name: "b@b.test", Role: "admin", Days: 1, Tenant: &two}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := scalar(`SELECT tenant_id::text FROM approvals WHERE id=$1`, id); got != "2" {
		t.Fatalf("request of the tenant a view filed under tenant %s", got)
	}
	if got := entryTenant("approval.request", "b@b.test"); got != "2" {
		t.Fatalf("approval.request audited under %s", got)
	}
	// a payload for another tenant than the request's is never approved
	foreign := approval("token.add", "x", "a@a.test", `{"name":"x","role":"admin","days":1,"tenant":2}`, "3")
	if err := approve(root, foreign); err == nil || !strings.Contains(err.Error(), "another tenant") {
		t.Fatalf("token.add for tenant 2 filed in 3: %v", err)
	}

	// M49: a global decider's entries land in the request's tenant
	rv := approval("recovery.view", "deva", "a@a.test", `{}`, "2")
	if err := approve(root, rv); err != nil {
		t.Fatal(err)
	}
	if got := entryTenant("approval.approve", "deva"); got != "2" {
		t.Fatalf("approval.approve audited under %s", got)
	}
	exp := approval("token.add", "expiring", "a@a.test", `{"tenant":2}`, "2")
	exec(`UPDATE approvals SET expires_at = now() - interval '1 minute' WHERE id=$1::bigint`, exp)
	if err := s.expireApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	if got := entryTenant("approval.expire", "expiring"); got != "2" {
		t.Fatalf("approval.expire audited under %s", got)
	}

	// M19: the requester is checked again when the request is approved
	exec(`UPDATE console_users SET disabled=true WHERE email='gone@a.test'`)
	if err := approve(root, approval("recovery.view", "deva", "gone@a.test", `{}`, "2")); err == nil || !strings.Contains(err.Error(), "requester") {
		t.Fatalf("request of a disabled account approved: %v", err)
	}
	if err := approve(root, approval("recovery.view", "devx", "h@a.test", `{}`, "2")); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("request for a device outside the requester's scope approved: %v", err)
	}
	if err := approve(root, approval("recovery.view", "deva", "h@a.test", `{}`, "2")); err != nil {
		t.Fatalf("request in the requester's scope: %v", err)
	}
	revoked := scalar(`INSERT INTO api_tokens(name, prefix, token_hash, role, created_by, expires_at, revoked_at, tenant_id)
		VALUES ('old', 'lma_old', $1, 'admin', 'a@a.test', now() + interval '1 day', now(), 2) RETURNING id::text`, sha("lma_old"))
	if err := approve(root, approval("device.retire", "deva", "api:old#"+revoked, `{}`, "2")); err == nil || !strings.Contains(err.Error(), "requester") {
		t.Fatalf("request of a revoked token approved: %v", err)
	}

	// M50: failures of a known token are audited in its tenant
	tokenFailures.Lock()
	tokenFailures.window, tokenFailures.n = time.Now(), 0 // other tests may have used up the minute's entries
	tokenFailures.Unlock()
	req := httptest.NewRequest("GET", "/api/v1/devices", nil)
	req.Header.Set("Authorization", "Bearer lma_old")
	if _, ok := s.bearer(httptest.NewRecorder(), req); ok {
		t.Fatal("revoked token accepted")
	}
	if got := entryTenant("api.auth_failed", "old"); got != "2" {
		t.Fatalf("api.auth_failed audited under %s", got)
	}

	// M16: a creator limited to devices since keeps only tokens within that scope
	if r := s.tokenOwnerRefusal(ctx, "h@a.test", "helpdesk", nil); r == "" {
		t.Fatal("unscoped token of a scoped creator accepted")
	}
	if r := s.tokenOwnerRefusal(ctx, "h@a.test", "helpdesk", []string{"a"}); r != "" {
		t.Fatalf("token within the creator's scope refused: %s", r)
	}

	// M20, M21, M51, M54 through the admin API handlers
	exec(`INSERT INTO approvals(action, target, payload, requested_by, expires_at, tenant_id) VALUES
		('settings.save', 'server', '{"section":"notify","weakens":["x"],"settings":{"webhook_url":"https://u:pw-secret@hook.test/x"}}', 'root@msp.test', now() + interval '1 day', NULL)`)
	addUser := approval("user.add", "local:new", "a@a.test", `{"kind":"local","login":"new","role":"admin","tenant":2}`, "2")
	auditor := apiCaller{Name: "aud", Role: "auditor", ReadOnly: true}
	body := apiServe(s.apiApprovals, "GET /api/v1/approvals", "/api/v1/approvals", "", auditor).Body.String()
	if strings.Contains(body, "pw-secret") || !strings.Contains(body, `"weakens":["x"]`) {
		t.Fatalf("settings request shown to an auditor: %s", body)
	}
	if !strings.Contains(body, `"tenant":"tenant-a"`) || !strings.Contains(body, `"tenant":""`) {
		t.Fatalf("approvals without their tenant: %s", body)
	}
	scoped := apiCaller{ID: 99, Name: "scoped", Role: "admin", Scopes: []string{"admin"}}
	if rc := apiServe(s.apiApprovalDecide, "POST /api/v1/approvals/{id}/approve", "/api/v1/approvals/"+addUser+"/approve", "", scoped); rc.Code != http.StatusForbidden {
		t.Fatalf("scope limited token approved user.add: %d %s", rc.Code, rc.Body)
	}
	if got := scalar(`SELECT status FROM approvals WHERE id=$1::bigint`, addUser); got != "pending" {
		t.Fatalf("user.add %s", got)
	}
	body = apiServe(s.apiTokens, "GET /api/v1/tokens", "/api/v1/tokens", "", apiCaller{Role: "admin"}).Body.String()
	if !strings.Contains(body, `"tenant_id":2`) {
		t.Fatalf("token list without tenant: %s", body)
	}

	// M45: the helpdesk sees only its own shell commands
	other := scalar(`INSERT INTO commands(device_id, type, payload, created_by) VALUES ('deva', 'shell', '', 'a@a.test') RETURNING id::text`)
	own := scalar(`INSERT INTO commands(device_id, type, payload, created_by) VALUES ('deva', 'shell', '', 'h@a.test') RETURNING id::text`)
	lock := scalar(`INSERT INTO commands(device_id, type, payload, created_by) VALUES ('deva', 'lock', '', 'a@a.test') RETURNING id::text`)
	hs := session{Email: "h@a.test", Role: "helpdesk", Tenant: 2, Tags: []string{"a"}}
	desk := apiCaller{Name: hs.Email, Role: "helpdesk", Tags: hs.Tags, Tenant: 2, Sess: &hs}
	ids := func(body string) map[string]bool {
		var p struct{ Items []apiCommand }
		_ = json.Unmarshal([]byte(body), &p)
		out := map[string]bool{}
		for _, c := range p.Items {
			out[strconv.FormatInt(c.ID, 10)] = true
		}
		return out
	}
	for _, list := range []map[string]bool{
		ids(apiServe(s.apiDeviceCommands, "GET /api/v1/devices/{id}/commands", "/api/v1/devices/deva/commands", "", desk).Body.String()),
		ids(apiServe(s.apiCommands, "GET /api/v1/commands", "/api/v1/commands", "", desk).Body.String()),
	} {
		if list[other] || !list[own] || !list[lock] {
			t.Fatalf("helpdesk command list %v (other %s, own %s, lock %s)", list, other, own, lock)
		}
	}
	if rc := apiServe(s.apiCommandGet, "GET /api/v1/commands/{id}", "/api/v1/commands/"+other, "", desk); rc.Code != http.StatusNotFound {
		t.Fatalf("helpdesk read another person's shell command: %d", rc.Code)
	}

	// M47: a view is changed only in the tenant view it was made in
	rootA := root
	rootA.Tenant = 2
	rootB := root
	rootB.Tenant = 3
	callerA := apiCaller{Name: root.Email, Role: "admin", Tenant: 2, Sess: &rootA}
	callerB := apiCaller{Name: root.Email, Role: "admin", Tenant: 3, Sess: &rootB}
	vid, err := s.saveView(ctx, callerA, 0, savedViewInput{List: "devices", Name: "mine", Columns: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.saveView(ctx, callerB, vid, savedViewInput{List: "devices", Name: "mine", Shared: true, Columns: []string{}}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("view of tenant a changed in tenant b: %v", err)
	}

	// M22: a library scoped admin token sees only its own report schedules
	if cond, _ := reportScheduleCond(apiCaller{Role: "admin", Scopes: []string{"audit", "library"}}, 0); !strings.Contains(cond, "owner") {
		t.Fatalf("library scope sees every schedule: %s", cond)
	}

	// M32: reports of the all tenants view never go to a tenant's channel
	exec(`INSERT INTO notification_channels(name, kind, tenant_id) VALUES ('global', 'webhook', NULL), ('of-a', 'webhook', 2)`)
	for tenant, want := range map[int64]string{0: "global", 2: "of-a"} {
		chans, err := s.channelsFor(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if len(chans) != 1 || chans[0].Name != want {
			t.Fatalf("channels of tenant %d: %+v", tenant, chans)
		}
	}
}
