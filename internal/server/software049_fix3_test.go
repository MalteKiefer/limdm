package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// gsmFix adds a global software manager and its console calls: as a
// session that switched to tenant 2 (a cookie sealed before the fix) and
// unswitched.
func gsmFix(t *testing.T, f *sw049) (switched, plain func(method, path, body string) (int, string)) {
	f.exec(`INSERT INTO console_users(email, role, tenant_id) VALUES ('gsm@msp.test', 'software', NULL)`)
	srv := httptest.NewServer(f.s.AdminHandler())
	t.Cleanup(srv.Close)
	now := time.Now()
	sess := session{Email: "gsm@msp.test", Role: "software", IAT: now, Last: now}
	plain = consoleAPI(t, f.s, srv.URL, sess)
	sess.Tenant = 2
	// the console sends the CSRF token of the view it shows: try both
	old := consoleAPI(t, f.s, srv.URL, sess)
	switched = func(method, path, body string) (int, string) {
		t.Helper()
		code, out := old(method, path, body)
		if code < 400 {
			return code, out
		}
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeader, f.s.csrfToken(session{Email: sess.Email, IAT: sess.IAT}))
		req.Header.Set("Origin", f.s.cfg.PublicURL)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: f.s.seal(sess)})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	return switched, plain
}

// TestSwitchedGlobalSoftwareManager: a global software manager whose
// session names tenant 2 (switched before the fix, or demoted from admin)
// acts globally again, so the softwareTenant guards hold; it cannot switch
// the tenant view; a global admin still does (R2-H1).
func TestSwitchedGlobalSoftwareManager(t *testing.T) {
	f := newSW049(t)
	gsm, plain := gsmFix(t, f)
	for _, sess := range []session{{Email: "gsm@msp.test", Role: "software", Tenant: 2}, {Email: "root@msp.test", Role: "software", Tenant: 2}} {
		if err := f.s.loadTenant(f.ctx, &sess); err != nil || sess.Tenant != 0 || !sess.Super {
			t.Fatalf("%s keeps tenant %d: %v", sess.Email, sess.Tenant, err)
		}
	}
	admin := session{Email: "root@msp.test", Role: "admin", Tenant: 2}
	if err := f.s.loadTenant(f.ctx, &admin); err != nil || admin.Tenant != 2 {
		t.Fatalf("admin view: %d %v", admin.Tenant, err)
	}
	if code, out := plain(http.MethodPost, "/api/v1/tenants/switch", `{"tenant":2}`); code != http.StatusForbidden {
		t.Fatalf("software switch: %d %s", code, out)
	}
	if code, out := f.root(http.MethodPost, "/api/v1/tenants/switch", `{"tenant":2}`); code != http.StatusNoContent {
		t.Fatalf("admin switch: %d %s", code, out)
	}
	if code, out := gsm(http.MethodPost, "/api/v1/software/installers", `{"app":{"id":"t2app","name":"T2","tenant_id":2,"sources":[{"kind":"flatpak","flatpak":"org.test.t2"}]},"entries":[]}`); code != http.StatusForbidden {
		t.Fatalf("other tenant app: %d %s", code, out)
	}
	if code, out := gsm(http.MethodPost, "/api/v1/software/installers", f.draft("t2new", `{"kind":"flatpak","flatpak":"org.test.t2new"}`, "", "")); code < 400 {
		if n := f.id(`SELECT count(*) FROM catalog_apps WHERE slug='t2new' AND tenant_id=2`); n != 0 {
			t.Fatalf("app created in tenant 2: %d %s", code, out)
		}
	}
	code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("t2script", scriptSrc, "", ""))
	if code != http.StatusAccepted {
		t.Fatalf("tenant request: %d %s", code, out)
	}
	if code, out := gsm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", f.approvalID(out)), `{}`); code == http.StatusOK {
		t.Fatalf("decided a tenant request: %d %s", code, out)
	}
	globalSoftwareManagerTenants(t, f, gsm)
}

// TestSharedRequestNeedsAdmin: a software manager never decides a request
// about a shared catalog, app or upload; an admin does, and an approved
// shared catalog change applies as its requester's current role allows
// (R2-M1, R2-M2).
func TestSharedRequestNeedsAdmin(t *testing.T) {
	f := newSW049(t)
	_, gsm := gsmFix(t, f)
	rt := *f.s.rt.Load()
	rt.set.FourEyes = true
	f.s.rt.Store(&rt)
	f.app("wide", 1, true)
	f.app("plain1", 1, false)
	t1 := f.id(`INSERT INTO catalogs(tenant_id, name, all_devices) VALUES (1, 'T1', true) RETURNING id`)
	f.exec(`INSERT INTO catalog_entries(catalog_id, app, mode) VALUES ($1, 'wide', 'required')`, t1)
	shared := f.id(`INSERT INTO catalogs(tenant_id, name, all_devices, shared) VALUES (1, 'S1', true, true) RETURNING id`)
	f.exec(`INSERT INTO artifacts(tenant_id, sha256, name, kind, filename, size, store, uploaded_by, shared) VALUES (1, $1, 'spkg', 'deb', 's.deb', 10, 'local', 'root@msp.test', true)`, strings.Repeat("ab", 32))
	file := func(action, target, payload string) int64 {
		return f.id(fmt.Sprintf(`INSERT INTO approvals(action, target, payload, requested_by, expires_at) VALUES ('%s', '%s', '%s', 'root@msp.test', now() + interval '1 day') RETURNING id`, action, target, payload))
	}
	for name, id := range map[string]int64{
		"catalog.assign payload": file("catalog.assign", "X", `{"catalog":{"name":"X","shared":true},"tenant":1}`),
		"catalog.assign stored":  file("catalog.assign", "S1", fmt.Sprintf(`{"catalog":{"name":"S1"},"id":%d,"tenant":1}`, shared)),
		"install payload":        file(installAction, "n1", `{"app":{"id":"n1","shared":true},"tenant":1}`),
		"install stored":         file(installAction, "wide", `{"app":{"id":"wide"},"tenant":1}`),
		"install entry":          file(installAction, "plain1", fmt.Sprintf(`{"app":{"id":"plain1"},"entries":[{"catalog_id":%d}],"tenant":1}`, shared)),
		"catalog.save payload":   file("catalog.save", "n2", `{"app":{"id":"n2","shared":true},"tenant":1}`),
		"catalog.save stored":    file("catalog.save", "wide", `{"app":{"id":"wide"},"tenant":1}`),
		"artifact.upload":        file("artifact.upload", strings.Repeat("ab", 32), `{"tenant":1,"name":"spkg","kind":"deb"}`),
	} {
		if code, out := gsm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", id), `{}`); code == http.StatusOK || !strings.Contains(out, "decided by an administrator") {
			t.Fatalf("%s: %d %s", name, code, out)
		}
	}
	if code, out := f.root(http.MethodPut, fmt.Sprintf("/api/v1/software/catalogs/%d", t1), `{"name":"T1","shared":true,"entries":[{"app":"wide","mode":"required"}],"targets":{"all_devices":true}}`); code != http.StatusAccepted {
		t.Fatalf("shared on: %d %s", code, out)
	}
	pending := func(target string) int64 {
		return f.id(`SELECT id FROM approvals WHERE action='catalog.assign' AND status='pending' AND target='` + target + `'`)
	}
	aid := pending("T1")
	if code, out := gsm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code == http.StatusOK {
		t.Fatalf("software manager decided a shared change: %s", out)
	}
	if code, out := f.second(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code != http.StatusOK {
		t.Fatalf("admin approve: %d %s", code, out)
	}
	if n := f.id(fmt.Sprintf(`SELECT count(*) FROM catalogs WHERE id=%d AND shared`, t1)); n != 1 {
		t.Fatal("approved shared catalog not written")
	}
	// a requester demoted meanwhile no longer shares catalogs
	if code, out := f.root(http.MethodPost, "/api/v1/software/catalogs", `{"name":"T2","shared":true,"entries":[{"app":"wide","mode":"required"}],"targets":{"all_devices":true}}`); code != http.StatusAccepted {
		t.Fatalf("new shared catalog: %d %s", code, out)
	}
	aid = pending("T2")
	f.exec(`UPDATE console_users SET role='software' WHERE email='root@msp.test'`)
	if code, out := f.second(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code == http.StatusOK {
		t.Fatalf("demoted requester applied: %s", out)
	}
	if n := f.id(`SELECT count(*) FROM catalogs WHERE name='T2'`); n != 0 {
		t.Fatal("catalog of a demoted requester written")
	}
}

// TestPreviewRefusalNoCounts: a preview refused for its tenant or for
// sharing counts no devices and shows no secret state (R2-M3).
func TestPreviewRefusalNoCounts(t *testing.T) {
	f := newSW049(t)
	_, gsm := gsmFix(t, f)
	f.app("t2a", 2, false)
	f.exec(`INSERT INTO catalog_app_secrets(app, name, value, updated_by) VALUES ('t2a', 'TOKEN', 'x', 'a@two.test')`)
	f.device("dev2", 2, nil, `[]`)
	f.device("dev1", 1, nil, `[]`)
	for name, body := range map[string]string{
		"tenant 2": `{"app":{"id":"t2a","name":"t2a","tenant_id":2,"sources":[{"kind":"flatpak","flatpak":"org.test.t2a"}]},"entries":[]}`,
		"shared":   `{"app":{"id":"newx","name":"newx","shared":true,"sources":[{"kind":"flatpak","flatpak":"org.test.newx"}]},"entries":[]}`,
	} {
		code, out := gsm(http.MethodPost, "/api/v1/software/installers/preview", body)
		var p api.InstallerPreview
		if code != http.StatusOK || json.Unmarshal([]byte(out), &p) != nil || len(p.Errors) == 0 {
			t.Fatalf("%s: %d %s", name, code, out)
		}
		n := p.Targets
		for _, fit := range p.Families {
			n += fit.Devices
		}
		if n != 0 || len(p.Secrets) != 0 {
			t.Fatalf("%s leaks: %+v", name, p)
		}
	}
}

// TestGlobalSoftwareApprovalsList: a global software manager lists and
// opens requests of the default tenant only (R2-M4).
func TestGlobalSoftwareApprovalsList(t *testing.T) {
	f := newSW049(t)
	_, gsm := gsmFix(t, f)
	code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("t2script", scriptSrc, "", ""))
	if code != http.StatusAccepted {
		t.Fatalf("tenant request: %d %s", code, out)
	}
	aid := f.approvalID(out)
	code, out = gsm(http.MethodPost, "/api/v1/software/installers", f.draft("t1script", scriptSrc, "", ""))
	if code != http.StatusAccepted {
		t.Fatalf("own request: %d %s", code, out)
	}
	own := f.approvalID(out)
	if code, out := gsm(http.MethodGet, "/api/v1/approvals", ""); code != http.StatusOK || strings.Contains(out, "t2script") || !strings.Contains(out, fmt.Sprintf(`"id":%d`, own)) {
		t.Fatalf("list: %d %s", code, out)
	}
	if code, out := gsm(http.MethodGet, fmt.Sprintf("/api/v1/approvals/%d", aid), ""); code != http.StatusNotFound {
		t.Fatalf("detail: %d %s", code, out)
	}
}

// TestGlobalSoftwareSharedUpload: a global software manager neither opens
// a shared chunked upload nor stores a shared file (security 6).
func TestGlobalSoftwareSharedUpload(t *testing.T) {
	f := newSW049(t)
	t.Setenv("LIMDM_ARTIFACT_DIR", t.TempDir())
	t.Setenv("LIMDM_SPOOL_DIR", t.TempDir())
	_, gsm := gsmFix(t, f)
	if code, out := gsm(http.MethodPost, "/api/v1/packages/uploads", `{"filename":"s.deb","size":100,"shared":true}`); code < 400 || !strings.Contains(out, "share uploads") {
		t.Fatalf("shared upload opened: %d %s", code, out)
	}
	sess := session{Email: "gsm@msp.test", Role: api.RoleSoftware, Super: true}
	_, _, err := f.s.storeFile(f.ctx, sess, storedFile{Name: "s", Kind: "deb", Filename: "s.deb", Size: 10, SHA256: strings.Repeat("ef", 32), Shared: true}, "")
	var ue *userError
	if !errors.As(err, &ue) || !strings.Contains(ue.Msg, "share uploads") {
		t.Fatalf("shared file stored: %v", err)
	}
	if n := f.id(`SELECT count(*) FROM artifacts WHERE shared`); n != 0 {
		t.Fatal("shared artifact row")
	}
}

// TestFreshInstallStandardSigned: on a fresh installation the first start
// signs the seeded apps of the shared catalog Standard, so a device gets
// them; the "catalog app signature invalid" log comes only from unit test
// databases that skip that start (security 7).
func TestFreshInstallStandardSigned(t *testing.T) {
	f := newCatalogFix(t)
	f.s.cfg.CADir = t.TempDir()
	if err := f.s.signExistingData(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.device("fresh", 1, nil, `[]`)
	seeded := f.id(`SELECT count(*) FROM catalog_entries e JOIN catalogs c ON c.id = e.catalog_id WHERE c.name='Standard'`)
	if c := f.delivered("fresh"); seeded == 0 || int64(len(c.Apps)) != seeded {
		t.Fatalf("delivered %d of %d Standard apps", len(c.Apps), seeded)
	}
}

// TestPreviewInvalidDraftNoLeak: a draft failing the first checks (no
// name) with tenant 2 or shared shows a global software manager no device
// count and no secret state of tenant 2 (R3-M1).
func TestPreviewInvalidDraftNoLeak(t *testing.T) {
	f := newSW049(t)
	_, gsm := gsmFix(t, f)
	f.app("t2a", 2, false)
	f.exec(`INSERT INTO catalog_app_secrets(app, name, value, updated_by) VALUES ('t2a', 'TOKEN', 'x', 'a@two.test')`)
	f.device("dev2", 2, nil, `[]`)
	for name, body := range map[string]string{
		"tenant 2": `{"app":{"id":"t2a","name":"","tenant_id":2,"sources":[{"kind":"flatpak","flatpak":"org.test.t2a"}]},"entries":[]}`,
		"shared":   `{"app":{"id":"t2a","name":"","shared":true,"sources":[{"kind":"flatpak","flatpak":"org.test.t2a"}]},"entries":[]}`,
		"plain":    `{"app":{"id":"t2a","name":"","sources":[{"kind":"flatpak","flatpak":"org.test.t2a"}]},"entries":[]}`,
	} {
		code, out := gsm(http.MethodPost, "/api/v1/software/installers/preview", body)
		var p api.InstallerPreview
		if code != http.StatusOK || json.Unmarshal([]byte(out), &p) != nil || len(p.Errors) == 0 {
			t.Fatalf("%s: %d %s", name, code, out)
		}
		n := p.Targets
		for _, fit := range p.Families {
			n += fit.Devices
		}
		if n != 0 || len(p.Secrets) != 0 || strings.Contains(out, "TOKEN") || strings.Contains(out, "a@two.test") || strings.Contains(out, "dev2") {
			t.Fatalf("%s leaks: %s", name, out)
		}
	}
}

// TestGlobalSoftwareDecideOtherTenant: a request of tenant 2 is not found
// for a global software manager (no 403 that confirms it exists).
func TestGlobalSoftwareDecideOtherTenant(t *testing.T) {
	f := newSW049(t)
	_, gsm := gsmFix(t, f)
	code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("t2script", scriptSrc, "", ""))
	if code != http.StatusAccepted {
		t.Fatalf("tenant request: %d %s", code, out)
	}
	aid := f.approvalID(out)
	for _, op := range []string{"approve", "reject"} {
		if code, out := gsm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/%s", aid, op), `{"reason":"no"}`); code != http.StatusNotFound {
			t.Fatalf("%s: %d %s", op, code, out)
		}
	}
}
