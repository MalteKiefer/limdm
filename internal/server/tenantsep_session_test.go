package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// tenantSepServer is a multi tenant server on a fresh database with
// tenants 2 and 3, a super admin, a group account without a tenant and a
// local helpdesk of tenant 3.
func tenantSepServer(t *testing.T) *Server {
	t.Helper()
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	db := resetDB(t, dsn)
	netCA, err := loadOrCreateNetworkCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db, cmdKey: testCmdKey, netCA: netCA, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", MultiTenant: true, SessionKey: bytes.Repeat([]byte{7}, 32), LocalLogin: true,
	}}
	s.rt.Store(&runtimeState{set: Settings{LocalLogin: true, StaleHours: 24, OIDCIssuer: "https://idp.test", OIDCClientID: "x"}, auth: &oidcAuth{}})
	for _, q := range []string{
		`INSERT INTO tenants(id, name) VALUES (2, 'a'), (3, 'b')`,
		`INSERT INTO console_users(email, role, tenant_id) VALUES ('root@msp.test', 'admin', NULL), ('a@a.test', 'admin', 2)`,
		`INSERT INTO console_users(email, role, from_group, tenant_id) VALUES ('grp@msp.test', 'admin', true, NULL)`,
		`INSERT INTO local_admins(name, role, password_hash, totp_secret, tenant_id) VALUES ('bob', 'helpdesk', 'x', 'x', 3)`,
	} {
		if _, err := db.Exec(context.Background(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return s
}

func auditTenantOf(t *testing.T, s *Server, action, actor string) string {
	t.Helper()
	var got string
	if err := s.db.QueryRow(context.Background(), `SELECT coalesce(tenant_id::text, 'global') FROM audit_log WHERE action=$1 AND actor=$2 ORDER BY id DESC LIMIT 1`,
		action, actor).Scan(&got); err != nil {
		t.Fatalf("%s by %s: %v", action, actor, err)
	}
	return got
}

// M15, M26: loadTenant binds group accounts below admin to the default
// tenant and fails closed when the tenant cannot be read.
func TestLoadTenantSeparation(t *testing.T) {
	s := tenantSepServer(t)
	ctx := context.Background()
	load := func(sess session) (session, error) {
		err := s.loadTenant(ctx, &sess)
		return sess, err
	}
	if sess, err := load(session{Email: "grp@msp.test", Role: "helpdesk"}); err != nil || sess.Super || sess.Tenant != 1 {
		t.Fatalf("group helpdesk without tenant: %+v %v", sess, err)
	}
	if sess, err := load(session{Email: "grp@msp.test", Role: "admin", Tenant: 2}); err != nil || !sess.Super || sess.Tenant != 2 {
		t.Fatalf("group admin stays global: %+v %v", sess, err)
	}
	s.cfg.MultiTenant = false
	if sess, err := load(session{Email: "grp@msp.test", Role: "auditor"}); err != nil || !sess.Super || sess.Tenant != 0 {
		t.Fatalf("without tenants nothing changes: %+v %v", sess, err)
	}
	s.cfg.MultiTenant = true

	// a disabled tenant sends a super admin back to the global view
	if _, err := s.db.Exec(ctx, `UPDATE tenants SET disabled=true WHERE id=3`); err != nil {
		t.Fatal(err)
	}
	if sess, err := load(session{Email: "root@msp.test", Role: "admin", Tenant: 3}); err != nil || sess.Tenant != 0 {
		t.Fatalf("disabled tenant: %+v %v", sess, err)
	}
	if _, err := load(session{Email: "local:bob", Role: "helpdesk"}); err == nil {
		t.Fatal("account of a disabled tenant accepted")
	}
	// a failed lookup ends the request, also for a super admin
	if _, err := s.db.Exec(ctx, `ALTER TABLE tenants RENAME TO tenants_gone`); err != nil {
		t.Fatal(err)
	}
	_, err := load(session{Email: "root@msp.test", Role: "admin", Tenant: 2})
	if _, rerr := s.db.Exec(ctx, `ALTER TABLE tenants_gone RENAME TO tenants`); rerr != nil {
		t.Fatal(rerr)
	}
	if err == nil {
		t.Fatal("tenant lookup error fell back to the global view")
	}
}

// M25, M48: the CSRF token belongs to one tenant view; switching and
// editing tenants are audited under the tenant concerned.
func TestCSRFTenantViewAndSwitchAudit(t *testing.T) {
	s := tenantSepServer(t)
	ctx := context.Background()
	admin := httptest.NewServer(s.AdminHandler())
	defer admin.Close()
	_, gen := s.account(ctx, "root@msp.test")
	inA := session{Email: "root@msp.test", Role: "admin", Tenant: 2, IAT: time.Now(), Last: time.Now(), Gen: gen}
	global := inA
	global.Tenant = 0
	if s.csrfToken(inA) == s.csrfToken(global) {
		t.Fatal("the CSRF token ignores the tenant view")
	}
	// a tab still holding the token of tenant A after another tab switched
	req, _ := http.NewRequest("POST", admin.URL+"/api/v1/tenants/switch", strings.NewReader(`{"tenant":3}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", s.cfg.PublicURL)
	req.Header.Set(csrfHeader, s.csrfToken(inA))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.seal(global)})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "csrf check failed") {
		t.Fatalf("stale view token: %d %s", resp.StatusCode, b)
	}

	// the current tab switches from A to B: filed under B
	if code, body := consoleAPI(t, s, admin.URL, inA)("POST", "/api/v1/tenants/switch", `{"tenant":3}`); code != http.StatusNoContent {
		t.Fatalf("switch: %d %s", code, body)
	}
	if got := auditTenantOf(t, s, "tenant.switch", "root@msp.test"); got != "3" {
		t.Fatalf("tenant.switch filed under %s", got)
	}
	if code, _ := consoleAPI(t, s, admin.URL, inA)("POST", "/api/v1/tenants/switch", `{"tenant":0}`); code != http.StatusNoContent {
		t.Fatal("switch to all tenants")
	}
	if got := auditTenantOf(t, s, "tenant.switch", "root@msp.test"); got != "global" {
		t.Fatalf("switch to all tenants filed under %s", got)
	}

	// a super admin viewing A edits B: B's audit log gets it
	inA.Super = true
	tb, err := s.loadTenantFor(ctx, inA, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.updateTenant(withTenant(ctx, 2), inA, tb, tenant{Name: "b2"}, nil, true); err != nil {
		t.Fatal(err)
	}
	if got := auditTenantOf(t, s, "tenant.update", "root@msp.test"); got != "3" {
		t.Fatalf("tenant.update filed under %s", got)
	}
}

// M50: sign ins, sign outs and local sign in failures of tenant accounts
// land in their tenant's audit log.
func TestTenantAccountLoginAudit(t *testing.T) {
	s := tenantSepServer(t)
	ctx := context.Background()
	if _, err := s.checkLocal(ctx, "bob", "wrong", "000000", "192.0.2.7", "192.0.2.0"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if got := auditTenantOf(t, s, "login.local.failed", "local:bob"); got != "3" {
		t.Fatalf("local failure filed under %s", got)
	}
	_, gen := s.account(ctx, "local:bob")
	sess := session{Email: "local:bob", Role: "helpdesk", Tenant: 3, IAT: time.Now(), Last: time.Now(), Gen: gen}
	form := url.Values{"csrf": {s.csrfToken(sess)}}
	r := httptest.NewRequest("POST", "/logout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.seal(sess)})
	s.logout(httptest.NewRecorder(), r)
	if got := auditTenantOf(t, s, "logout", "local:bob"); got != "3" {
		t.Fatalf("logout filed under %s", got)
	}
	if err := s.auditAction(ctx, "a@a.test", "login", "", "admin", nil); err != nil {
		t.Fatal(err)
	}
	if got := auditTenantOf(t, s, "login", "a@a.test"); got != "2" {
		t.Fatalf("login filed under %s", got)
	}
}

// M22: a global admin token without the admin scope gets the settings
// redacted like an auditor.
func TestSettingsRedactedWithoutAdminScope(t *testing.T) {
	s := &Server{}
	set := Settings{WebhookURL: "https://hooks.example.com/secret-path"}
	r := httptest.NewRequest("GET", "/api/v1/settings", nil)
	v := s.settingsView(r, apiCaller{Role: "admin", Scopes: []string{"audit", "library"}}, set)
	if strings.Contains(v.WebhookURL, "secret-path") {
		t.Fatalf("library scope sees the webhook URL: %s", v.WebhookURL)
	}
	if v := s.settingsView(r, apiCaller{Role: "admin"}, set); !strings.Contains(v.WebhookURL, "secret-path") {
		t.Fatal("admin without scopes misses the webhook URL")
	}
}

// M41: a wiped device reports, but gets nothing new.
func TestWipedDeviceGetsNothingNew(t *testing.T) {
	s := tenantSepServer(t)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1','s',now(),'pc1');
		INSERT INTO commands(device_id, type, status, created_by) VALUES ('d1','wipe','sent','a')`); err != nil {
		t.Fatal(err)
	}
	checkin := func(req api.CheckinRequest) api.CheckinResponse {
		t.Helper()
		w := agentCall(s.checkin, "d1", "/api/v1/checkin", req)
		var cr api.CheckinResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &cr) != nil {
			t.Fatalf("checkin: %d %s", w.Code, w.Body)
		}
		return cr
	}
	// the wipe's own report: nothing new in the answer already
	cr := checkin(api.CheckinRequest{AgentVersion: "1.0.0", Results: []api.CommandResult{{ID: 1, OK: true}}})
	if cr.DeclarationsToken != "" || cr.Declarations != nil || cr.Catalog != nil || cr.AgentUpdate != nil || cr.RenewCert || cr.RenewNetworkCert {
		t.Fatalf("wiped device got something new: %+v", cr)
	}
	var wiped bool
	if err := s.db.QueryRow(ctx, `SELECT wiped_at IS NOT NULL FROM devices WHERE id='d1'`).Scan(&wiped); err != nil || !wiped {
		t.Fatal("wipe not recorded")
	}
	// later check ins (deviceAuth marks the request) still store events
	b, _ := json.Marshal(api.CheckinRequest{AgentVersion: "1.0.0", Events: []string{"2026-12-04T08:00:00Z wipe finished: firmware"}})
	r := httptest.NewRequest("POST", "/api/v1/checkin", bytes.NewReader(b))
	r = r.WithContext(context.WithValue(context.WithValue(ctx, deviceKey, "d1"), deviceWipedKey, true))
	w := httptest.NewRecorder()
	s.checkin(w, r)
	var cr2 api.CheckinResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &cr2) != nil || cr2.DeclarationsToken != "" || cr2.Catalog != nil {
		t.Fatalf("check in after the wipe: %d %+v", w.Code, cr2)
	}
	var events int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM device_events WHERE device_id='d1' AND detail LIKE '%wipe finished%'`).Scan(&events); err != nil || events != 1 {
		t.Fatalf("event of the wiped device: %d %v", events, err)
	}
	// issuing routes refuse
	called := false
	h := notWiped(func(http.ResponseWriter, *http.Request) { called = true })
	w = httptest.NewRecorder()
	h(w, httptest.NewRequest("POST", "/api/v1/renew", nil).WithContext(context.WithValue(ctx, deviceWipedKey, true)))
	if called || w.Code != http.StatusForbidden {
		t.Fatalf("renew of a wiped device: %d", w.Code)
	}
	h(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/v1/renew", nil))
	if !called {
		t.Fatal("renew of a device in use refused")
	}
}

// M42: under multi tenancy failures of one tenant do not block a release
// for everybody.
func TestReleaseBlockNeedsTwoTenants(t *testing.T) {
	s := tenantSepServer(t)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `INSERT INTO agent_releases(version, published_at, fetched_at, sums, sums_sig) VALUES ('1.1.0', now(), now(), 'x', 'sig');
		INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id, enrolled_at, update_state, update_version)
		SELECT 'd' || i, 's' || i, now(), 'h', CASE WHEN i < 4 THEN 2 ELSE 3 END, now() - interval '30 days', 'offered', '1.1.0' FROM generate_series(1, 4) i`); err != nil {
		t.Fatal(err)
	}
	blocked := func() bool {
		var b bool
		if err := s.db.QueryRow(ctx, `SELECT blocked FROM agent_releases WHERE version='1.1.0'`).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	report := func(id string) {
		t.Helper()
		tx, err := s.db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := s.recordUpdateResult(ctx, tx, id, &api.UpdateResult{From: "1.0.0", To: "1.1.0", RolledBack: true}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"d1", "d2", "d3"} {
		report(id)
	}
	if blocked() {
		t.Fatal("three failures of one tenant blocked the release for every tenant")
	}
	report("d4")
	if !blocked() {
		t.Fatal("failures of two tenants did not block the release")
	}
}

// M40: network certificates name the device's tenant.
func TestNetworkCertTenantMarker(t *testing.T) {
	netCA, err := loadOrCreateNetworkCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certPEM, row, err := netCA.signNetworkCSR(testCSR(t), "dev1", 7, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(certPEM))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Subject.OrganizationalUnit) != 1 || c.Subject.OrganizationalUnit[0] != "tenant-7" || len(c.URIs) != 2 ||
		c.URIs[0].String() != "urn:limdm:device:dev1" || c.URIs[1].String() != "urn:limdm:tenant:7" {
		t.Fatalf("tenant marker: %v %v", c.Subject, c.URIs)
	}
	if !strings.Contains(row.Subject, "OU=tenant-7") || !strings.Contains(row.SANs, "URI:urn:limdm:tenant:7") {
		t.Fatalf("stored row: %+v", row)
	}
}
