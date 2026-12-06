package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestInstallerDraftInput: the body the console builds (toDraft(toForm())
// with enabled, shared, tenant_id and icon) is accepted by the save and
// the preview; a tenant account never chooses another tenant (novice H1).
func TestInstallerDraftInput(t *testing.T) {
	f := newSW049(t)
	icon := base64.StdEncoding.EncodeToString(testPNG(t, 20))
	body := fmt.Sprintf(`{"app":{"id":"zoomx","name":"Zoom","summary":"","category":"","enabled":true,"shared":false,"tenant_id":2,
		"sources":[{"kind":"flatpak","flatpak":"us.zoom.Zoom"}],"detect":[],"icon":%q,"remove_icon":false},
		"entries":[{"catalog_id":%d,"mode":"available"}]}`, icon, f.cat2)
	if code, out := f.root(http.MethodPost, "/api/v1/software/installers/preview", body); code != http.StatusOK || strings.Contains(out, `"errors"`) {
		t.Fatalf("preview: %d %s", code, out)
	}
	if code, out := f.root(http.MethodPost, "/api/v1/software/installers", body); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, out)
	}
	var tenant int64
	var hasIcon, enabled bool
	if err := f.db.QueryRow(f.ctx, `SELECT tenant_id, icon IS NOT NULL, enabled FROM catalog_apps WHERE slug='zoomx'`).Scan(&tenant, &hasIcon, &enabled); err != nil || tenant != 2 || !hasIcon || !enabled {
		t.Fatalf("stored: %v tenant %d icon %v enabled %v", err, tenant, hasIcon, enabled)
	}
	other := strings.Replace(strings.Replace(body, `"zoomx"`, `"zoom3"`, 1), `us.zoom.Zoom`, `us.zoom.Other`, 1)
	if code, out := f.t3(http.MethodPost, "/api/v1/software/installers", strings.Replace(other, fmt.Sprintf(`"catalog_id":%d`, f.cat2), `"catalog_id":0`, 1)); code != http.StatusBadRequest {
		t.Fatalf("tenant account chose a tenant: %d %s", code, out)
	}
}

// TestInstallerPreviewLocks: the preview runs the save's checks with their
// row locks in a transaction that is never committed (novice H3).
func TestInstallerPreviewLocks(t *testing.T) {
	f := newSW049(t)
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"available"}`, f.cat2)
	f.app("tool", 2, false)
	preview := func(call func(string, string, string) (int, string), body string) api.InstallerPreview {
		t.Helper()
		code, out := call(http.MethodPost, "/api/v1/software/installers/preview", body)
		var p api.InstallerPreview
		if code != http.StatusOK || json.Unmarshal([]byte(out), &p) != nil {
			t.Fatalf("preview: %d %s", code, out)
		}
		return p
	}
	// an edit of a stored app
	if p := preview(f.t2, f.draft("tool", `{"kind":"flatpak","flatpak":"org.test.tool"}`, entry, "")); len(p.Errors) != 0 {
		t.Fatalf("edit preview: %+v", p)
	}
	// a new draft whose ID another tenant uses
	if p := preview(f.t3, f.draft("tool", `{"kind":"flatpak","flatpak":"org.test.tool3"}`, "", "")); !strings.Contains(p.Errors["app.id"], "exists already") || p.FirstInvalidStep != api.StepName {
		t.Fatalf("taken ID: %+v", p)
	}
	// an upload draft (FOR SHARE on the upload)
	sha := strings.Repeat("ab", 32)
	f.exec(`INSERT INTO artifacts(tenant_id, sha256, name, kind, filename, size, store, uploaded_by, approved_by, families, arch)
		VALUES (2, $1, 'hello', 'deb', 'hello.deb', 100, 'local', 'x', 'y', '{debian}', 'x86_64')`, sha)
	ref := fmt.Sprintf(`{"kind":"upload","uploads":[{"sha256":%q,"kind":"deb","arch":"x86_64","size":100,"families":["debian"]}]}`, sha)
	if p := preview(f.sm, f.draft("hello", ref, entry, "")); len(p.Errors) != 0 || !p.RootRisk || !p.NeedsApproval {
		t.Fatalf("upload preview: %+v", p)
	}
	if n := f.id(`SELECT count(*) FROM catalog_apps WHERE slug='hello'`); n != 0 {
		t.Fatal("preview wrote")
	}
}

// TestInstallerSharedCatalog: a global account's draft for a shared catalog
// shares the app; a tenant account never shares (novice H2).
func TestInstallerSharedCatalog(t *testing.T) {
	f := newSW049(t)
	id, code, out := f.catalog(f.root, `{"name":"Everyone","shared":true,"targets":{"all_devices":true},"entries":[]}`)
	if code != http.StatusCreated {
		t.Fatalf("shared catalog: %d %s", code, out)
	}
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"available"}`, id)
	if code, out := f.root(http.MethodPost, "/api/v1/software/installers", f.draft("calc", `{"kind":"flatpak","flatpak":"org.test.calc"}`, entry, "")); code != http.StatusOK {
		t.Fatalf("global save: %d %s", code, out)
	}
	var shared bool
	if err := f.db.QueryRow(f.ctx, `SELECT shared FROM catalog_apps WHERE slug='calc'`).Scan(&shared); err != nil || !shared {
		t.Fatalf("not shared: %v", err)
	}
	if code, out := f.t2(http.MethodPost, "/api/v1/software/installers", f.draft("calc2", `{"kind":"flatpak","flatpak":"org.test.calc2"}`, entry, "")); code != http.StatusUnprocessableEntity {
		t.Fatalf("tenant save into a shared catalog: %d %s", code, out)
	}
	if n := f.id(`SELECT count(*) FROM catalog_apps WHERE slug='calc2' OR shared AND tenant_id <> 1`); n != 0 {
		t.Fatal("tenant app shared")
	}
}

// TestHookRunAudit: every hook run reported by a device is audited with
// the signed body's hash and the exit code, never the output; output and
// errors are stored without the app's param values (security H1, L4).
func TestHookRunAudit(t *testing.T) {
	f := newSW049(t)
	f.device("dev2", 2, nil, `[]`)
	body := "#!/bin/sh\necho post\n"
	f.exec(`INSERT INTO catalog_apps(slug, name, sources, tenant_id) VALUES ('vpn', 'VPN', $1, 2)`,
		fmt.Sprintf(`[{"kind":"package","packages":{"debian":"vpn"},"post":{"body":%q},"params":{"URL":"https://intra.example"}}]`, body))
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
		return storeScriptResults(f.ctx, tx, "dev2", api.CheckinRequest{ScriptResults: []api.ScriptResult{{Name: "vpn:post", ExitCode: 3, Stdout: "secret output"}}})
	}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	var detail string
	if err := f.db.QueryRow(f.ctx, `SELECT detail FROM audit_log WHERE action='catalog.hook_run' AND target='vpn' AND actor='device:dev2'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if detail != "device=dev2 app=vpn phase=post body_sha256="+hex.EncodeToString(sum[:])+" exit=3" {
		t.Fatalf("detail %q", detail)
	}
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
		return recordInstallStates(f.ctx, tx, "dev2", []api.AppState{{ID: "vpn", Phase: api.HookPost, Failures: 1, Error: "curl https://intra.example failed"}})
	}); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := f.db.QueryRow(f.ctx, `SELECT error FROM hook_failures WHERE app='vpn'`).Scan(&stored); err != nil || stored != "curl [redacted] failed" {
		t.Fatalf("hook failure error %v %q", err, stored)
	}
}

// TestInstallDetailHash: a 32 KiB hook cuts the sources of the audit
// detail, never the hash (security M2).
func TestInstallDetailHash(t *testing.T) {
	app := catalogRow{CatalogApp: api.CatalogApp{ID: "big", Name: "Big", Sources: []api.AppSource{{Kind: api.AppKindScript,
		Install: &api.Hook{Body: "#!/bin/sh\n" + strings.Repeat("x", api.MaxHookBody-20)}}}}, Enabled: true}
	d := installDetail(app, []installEntry{{CatalogID: 5, Mode: api.AppRequired}}, map[string]string{"TOKEN": "sealed"}, "")
	if !strings.HasPrefix(d, "sha256="+appHash(app)+" entries=5:required secrets=TOKEN sources=") || len(d) > 4000 {
		t.Fatalf("install detail %q", d[:min(len(d), 200)])
	}
	if d := appDetail(app, " (approval #1 by x)"); !strings.HasPrefix(d, "sha256="+appHash(app)+" (approval #1 by x) sources=") {
		t.Fatalf("app detail %q", d[:200])
	}
	// the request of a catalog app save names the hash too
	f := newSW049(t)
	repo := `{"kind":"package","debian":"acme","repos":[{"name":"acme","family":"debian","url":"https://repo.example.com/apt","suites":"stable","components":"main","key":"-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----"}]}`
	if code, out := f.sm(http.MethodPost, "/api/v1/software/apps", `{"id":"acme","name":"Acme","enabled":true,"sources":[`+repo+`]}`); code != http.StatusAccepted {
		t.Fatalf("repo app: %d %s", code, out)
	}
	var detail string
	if err := f.db.QueryRow(f.ctx, `SELECT detail FROM audit_log WHERE action='approval.request' AND target='acme'`).Scan(&detail); err != nil || !strings.Contains(detail, "catalog.save sha256=") {
		t.Fatalf("request detail %v %q", err, detail)
	}
}

// slowReader runs before once before it is first read.
type slowReader struct {
	r      *bytes.Reader
	before func()
}

func (s *slowReader) Read(p []byte) (int, error) {
	if s.before != nil {
		s.before()
		s.before = nil
	}
	return s.r.Read(p)
}

// TestChunkPutRace: a chunk is read outside any transaction; one byte more
// than its range is refused; of two chunks at one offset only one counts
// (hacker M3, L2, security L7).
func TestChunkPutRace(t *testing.T) {
	f := newSW049(t)
	t.Setenv("LIMDM_ARTIFACT_DIR", t.TempDir())
	t.Setenv("LIMDM_SPOOL_DIR", t.TempDir())
	deb := testDeb("Package: hello\nVersion: 2.1-1\nArchitecture: amd64\n")
	size := len(deb)
	code, out := f.sm(http.MethodPost, "/api/v1/packages/uploads", fmt.Sprintf(`{"filename":"hello.deb","size":%d}`, size))
	var u api.UploadSession
	if code != http.StatusCreated || json.Unmarshal([]byte(out), &u) != nil {
		t.Fatalf("open: %d %s", code, out)
	}
	ctx := withTenant(context.Background(), 2)
	sess := session{Email: "sm@two.test", Role: "software", Tenant: 2}
	rng := fmt.Sprintf("bytes 0-%d/%d", size-1, size)
	spool, _ := spoolPath(u.ID)
	// one byte too many: 400, nothing received, the spool not beyond the size
	_, err := f.s.putChunk(ctx, sess, u.ID, rng, bytes.NewReader(append(append([]byte{}, deb...), 'x')))
	var ue *userError
	if !errors.As(err, &ue) || ue.Status != http.StatusBadRequest {
		t.Fatalf("overrun: %v", err)
	}
	if st, _ := os.Stat(spool); st.Size() > int64(size) || f.id(`SELECT received FROM upload_sessions`) != 0 {
		t.Fatalf("overrun stored: %d bytes", st.Size())
	}
	// a second chunk of the same range arrives while the first is read
	slow := &slowReader{r: bytes.NewReader(deb), before: func() {
		if _, err := f.s.putChunk(ctx, sess, u.ID, rng, bytes.NewReader(deb)); err != nil {
			t.Errorf("second chunk: %v", err)
		}
	}}
	_, err = f.s.putChunk(ctx, sess, u.ID, rng, slow)
	var c uploadConflict
	if !errors.As(err, &c) || c.Received != int64(size) {
		t.Fatalf("parallel chunk: %v", err)
	}
	// complete hashes exactly the declared size
	if fh, err := os.OpenFile(spool, os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		_, _ = fh.WriteString("trailing")
		_ = fh.Close()
	}
	res, err := f.s.completeUpload(ctx, sess, u.ID)
	sum := sha256.Sum256(deb)
	if err != nil || res.SHA256 != hex.EncodeToString(sum[:]) || res.Size != int64(size) {
		t.Fatalf("complete: %v %+v", err, res)
	}
}

// TestSoftwareManagerUploadApproval: with four eyes on, another software
// manager approves a software manager's upload (hacker L3, security M3).
func TestSoftwareManagerUploadApproval(t *testing.T) {
	f := newSW049(t)
	t.Setenv("LIMDM_ARTIFACT_DIR", t.TempDir())
	t.Setenv("LIMDM_SPOOL_DIR", t.TempDir())
	rt := *f.s.rt.Load()
	rt.set.FourEyes = true
	f.s.rt.Store(&rt)
	ctx := withTenant(context.Background(), 2)
	sess := session{Email: "sm@two.test", Role: "software", Tenant: 2}
	deb := testDeb("Package: hello\nVersion: 2.1-1\nArchitecture: amd64\n")
	u, err := f.s.openUpload(ctx, sess, api.UploadOpen{Filename: "hello.deb", Size: int64(len(deb))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.putChunk(ctx, sess, u.ID, fmt.Sprintf("bytes 0-%d/%d", len(deb)-1, len(deb)), bytes.NewReader(deb)); err != nil {
		t.Fatal(err)
	}
	if res, err := f.s.completeUpload(ctx, sess, u.ID); err != nil || res.Status != "pending" {
		t.Fatalf("complete: %v %+v", err, res)
	}
	aid := f.id(`SELECT id FROM approvals WHERE action='artifact.upload'`)
	if code, out := f.sm2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, out)
	}
	if n := f.id(`SELECT count(*) FROM artifacts WHERE approved_by='sm2@two.test'`); n != 1 {
		t.Fatal("upload not approved")
	}
}

// uninstallApp stores a Required root risk app with an uninstall hook in
// catalog cat, signed.
func (f *sw049) uninstallApp(slug string, cat int64) {
	f.t.Helper()
	f.exec(`INSERT INTO catalog_apps(slug, name, sources, tenant_id) VALUES ($1, $1, $2, 2)`, slug,
		`[{"kind":"script","install":{"body":"#!/bin/sh\ntrue\n"},"uninstall":{"body":"#!/bin/sh\nrm -f /opt/x\n"}}]`)
	f.exec(`INSERT INTO catalog_entries(catalog_id, app, mode) VALUES ($1, $2, 'required')`, cat, slug)
	f.sign(slug)
}

// TestSoftwareManagerRemoval: a software manager does not uninstall a
// Required root risk app fleet wide alone (hacker M2); admins as before.
func TestSoftwareManagerRemoval(t *testing.T) {
	f := newSW049(t)
	f.uninstallApp("agent-x", f.cat2)
	cat := fmt.Sprintf("/api/v1/software/catalogs/%d", f.cat2)
	if code, out := f.sm(http.MethodDelete, cat, ""); code != http.StatusForbidden || !strings.Contains(out, "An admin removes this") {
		t.Fatalf("catalog delete: %d %s", code, out)
	}
	if code, out := f.sm(http.MethodDelete, "/api/v1/software/apps/agent-x", ""); code != http.StatusForbidden {
		t.Fatalf("app delete: %d %s", code, out)
	}
	if code, out := f.sm(http.MethodPut, cat, `{"name":"Office","targets":{"all_devices":true},"entries":[]}`); code != http.StatusAccepted {
		t.Fatalf("entry removal: %d %s", code, out)
	}
	if n := f.id(`SELECT count(*) FROM catalog_entries WHERE app='agent-x'`); n != 1 {
		t.Fatal("entry removed without approval")
	}
	if code, out := f.t2(http.MethodPut, cat, `{"name":"Office","targets":{"all_devices":true},"entries":[]}`); code != http.StatusOK {
		t.Fatalf("admin entry removal: %d %s", code, out)
	}
	f.uninstallApp("agent-y", f.cat2)
	if code, out := f.t2(http.MethodDelete, cat, ""); code != http.StatusNoContent {
		t.Fatalf("admin catalog delete: %d %s", code, out)
	}
}

// TestGlobalSoftwareManager: a software manager without a tenant acts
// for the default tenant only (security L6).
func TestGlobalSoftwareManager(t *testing.T) {
	f := newSW049(t)
	f.exec(`INSERT INTO console_users(email, role, tenant_id) VALUES ('gsm@msp.test', 'software', NULL)`)
	srv := httptest.NewServer(f.s.AdminHandler())
	t.Cleanup(srv.Close)
	now := time.Now()
	gsm := consoleAPI(t, f.s, srv.URL, session{Email: "gsm@msp.test", Role: "software", IAT: now, Last: now})
	if code, out := gsm(http.MethodPost, "/api/v1/software/installers", `{"app":{"id":"t2app","name":"T2","tenant_id":2,"sources":[{"kind":"flatpak","flatpak":"org.test.t2"}]},"entries":[]}`); code != http.StatusForbidden {
		t.Fatalf("other tenant app: %d %s", code, out)
	}
	if code, out := gsm(http.MethodPost, "/api/v1/software/catalogs", `{"name":"X","tenant_id":2,"targets":{"all_devices":true},"entries":[]}`); code != http.StatusForbidden {
		t.Fatalf("other tenant catalog: %d %s", code, out)
	}
	if code, out := gsm(http.MethodPost, "/api/v1/software/installers", f.draft("t1app", scriptSrc, "", "")); code != http.StatusAccepted {
		t.Fatalf("default tenant app: %d %s", code, out)
	}
	code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("t2script", scriptSrc, "", ""))
	if code != http.StatusAccepted {
		t.Fatalf("tenant request: %d %s", code, out)
	}
	if code, out := gsm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", f.approvalID(out)), `{}`); code == http.StatusOK || !strings.Contains(out, "default tenant only") {
		t.Fatalf("decided a tenant request: %d %s", code, out)
	}
	globalSoftwareManagerTenants(t, f, gsm)
}

// globalSoftwareManagerTenants: a global software manager neither reads
// nor changes another tenant's catalogs, apps, requests and uploads, nor
// anything shared (it reaches every tenant), on every route; a global
// admin still does (hacker H1).
func globalSoftwareManagerTenants(t *testing.T, f *sw049, gsm func(method, path, body string) (int, string)) {
	shared, code, out := f.catalog(f.root, `{"name":"Everyone","shared":true,"targets":{"all_devices":true},"entries":[]}`)
	if shared == 0 {
		t.Fatalf("shared catalog: %d %s", code, out)
	}
	f.app("sapp", 1, true)
	f.app("t2a", 2, false)
	f.device("dev2", 2, nil, `[]`)
	f.exec(`INSERT INTO catalog_requests(device_id, app, app_name, username, note, status) VALUES ('dev2', 't2a', 'T2A', 'ann', '', 'pending')`)
	req := f.id(`SELECT id FROM catalog_requests WHERE device_id='dev2'`)
	f.exec(`INSERT INTO artifacts(tenant_id, sha256, name, kind, filename, size, store, uploaded_by, approved_by) VALUES (2, $1, 't2pkg', 'script', 't.sh', 10, 'local', 'x', 'y')`, strings.Repeat("cd", 32))
	pkg := f.id(`SELECT id FROM artifacts WHERE name='t2pkg'`)
	oldClient := flathubClient
	t.Cleanup(func() { flathubClient = oldClient })
	flathubPause.Store(0)
	flathubClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		body := []byte(`{}`)
		if strings.HasSuffix(r.URL.Path, "/appstream/org.test.New") {
			body = []byte(`{"id":"org.test.New","name":"New"}`)
		}
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	})}
	refused := func(what string, code int, out string) {
		t.Helper()
		if code < 400 || code == http.StatusNotFound && what != "read" {
			t.Fatalf("%s: %d %s", what, code, out)
		}
	}
	sharedBefore := f.id(`SELECT count(*) FROM catalogs WHERE shared`)
	sharedPath, t2Path := fmt.Sprintf("/api/v1/software/catalogs/%d", shared), fmt.Sprintf("/api/v1/software/catalogs/%d", f.cat2)
	flatpak := `{"kind":"flatpak","flatpak":"org.test.gsm"}`
	for _, c := range []struct{ what, method, path, body string }{
		{"create shared catalog", http.MethodPost, "/api/v1/software/catalogs", `{"name":"Mine","shared":true,"targets":{"all_devices":true},"entries":[]}`},
		{"change shared catalog", http.MethodPut, sharedPath, `{"name":"Everyone","shared":true,"targets":{"all_devices":true},"entries":[{"app":"sapp","mode":"required"}]}`},
		{"delete shared catalog", http.MethodDelete, sharedPath, ""},
		{"change tenant catalog", http.MethodPut, t2Path, `{"name":"Office","targets":{"all_devices":true},"entries":[]}`},
		{"delete tenant catalog", http.MethodDelete, t2Path, ""},
		{"app into shared catalog", http.MethodPost, "/api/v1/software/installers", f.draft("gsmapp", flatpak, fmt.Sprintf(`{"catalog_id":%d,"mode":"required"}`, shared), "")},
		{"shared new app", http.MethodPost, "/api/v1/software/installers", f.draft("gsmapp", flatpak, "", `,"shared":true`)},
		{"change shared app", http.MethodPut, "/api/v1/software/installers/sapp", f.draft("sapp", `{"kind":"flatpak","flatpak":"org.test.sapp"}`, "", "")},
		{"change shared app (apps)", http.MethodPut, "/api/v1/software/apps/sapp", `{"id":"sapp","name":"sapp","sources":[{"kind":"flatpak","flatpak":"org.test.sapp"}]}`},
		{"delete shared app", http.MethodDelete, "/api/v1/software/apps/sapp", ""},
		{"change tenant app", http.MethodPut, "/api/v1/software/installers/t2a", f.draft("t2a", `{"kind":"flatpak","flatpak":"org.test.t2a"}`, "", "")},
		{"delete tenant app", http.MethodDelete, "/api/v1/software/apps/t2a", ""},
		{"flathub into shared catalog", http.MethodPost, "/api/v1/software/flathub", fmt.Sprintf(`{"id":"org.test.New","catalog":%d}`, shared)},
		{"flathub into tenant catalog", http.MethodPost, "/api/v1/software/flathub", fmt.Sprintf(`{"id":"org.test.New","catalog":%d}`, f.cat2)},
		{"deny tenant request", http.MethodPost, fmt.Sprintf("/api/v1/software/requests/%d/deny", req), `{}`},
		{"approve tenant request", http.MethodPost, fmt.Sprintf("/api/v1/software/requests/%d/approve", req), `{}`},
		{"delete tenant package", http.MethodDelete, fmt.Sprintf("/api/v1/packages/%d", pkg), ""},
	} {
		code, out := gsm(c.method, c.path, c.body)
		refused(c.what, code, out)
	}
	if n := f.id(`SELECT count(*) FROM catalogs WHERE shared`); n != sharedBefore {
		t.Fatal("shared catalog created")
	}
	if n := f.id(`SELECT count(*) FROM catalog_entries WHERE catalog_id=` + fmt.Sprint(shared)); n != 0 {
		t.Fatal("entry written into the shared catalog")
	}
	if n := f.id(`SELECT count(*) FROM catalog_apps WHERE slug IN ('gsmapp', 'sapp', 't2a')`); n != 2 {
		t.Fatalf("apps: %d", n)
	}
	if n := f.id(`SELECT count(*) FROM catalog_apps WHERE sources @> '[{"flatpak":"org.test.New"}]'`); n != 0 {
		t.Fatal("Flathub app added")
	}
	if n := f.id(`SELECT count(*) FROM catalog_requests WHERE status='pending'`); n != 1 {
		t.Fatal("tenant request decided")
	}
	// reads: the default tenant only
	for _, path := range []string{"/api/v1/software/catalogs", "/api/v1/software/catalog", "/api/v1/software/requests", "/api/v1/packages"} {
		code, out := gsm(http.MethodGet, path, "")
		if code != http.StatusOK || strings.Contains(out, `"name":"Office"`) || strings.Contains(out, "t2a") || strings.Contains(out, "dev2") || strings.Contains(out, "t2pkg") {
			t.Fatalf("read %s: %d %s", path, code, out)
		}
	}
	if code, out := gsm(http.MethodGet, t2Path, ""); code != http.StatusNotFound {
		t.Fatalf("read tenant catalog: %d %s", code, out)
	}
	// a global admin still manages shared and tenant objects
	if code, out := f.root(http.MethodGet, t2Path, ""); code != http.StatusOK {
		t.Fatalf("admin read: %d %s", code, out)
	}
	if code, out := f.root(http.MethodPut, sharedPath, `{"name":"Everyone","shared":true,"targets":{"all_devices":true},"entries":[{"app":"sapp","mode":"available"}]}`); code != http.StatusOK {
		t.Fatalf("admin shared catalog: %d %s", code, out)
	}
	if code, out := f.root(http.MethodPost, fmt.Sprintf("/api/v1/software/requests/%d/deny", req), `{}`); code >= 300 {
		t.Fatalf("admin deny: %d %s", code, out)
	}
	if code, out := f.root(http.MethodDelete, "/api/v1/software/apps/t2a", ""); code != http.StatusNoContent {
		t.Fatalf("admin delete tenant app: %d %s", code, out)
	}
	if code, out := f.root(http.MethodDelete, "/api/v1/software/apps/sapp", ""); code != http.StatusNoContent {
		t.Fatalf("admin delete shared app: %d %s", code, out)
	}
	if code, out := f.root(http.MethodDelete, sharedPath, ""); code != http.StatusNoContent {
		t.Fatalf("admin delete shared catalog: %d %s", code, out)
	}
}

// TestInstallSealedCleared: sealed secret values leave the request when it
// is decided or expires; a key rotation reseals pending ones (hacker L7,
// security L2).
func TestInstallSealedCleared(t *testing.T) {
	f := newSW049(t)
	src := `{"kind":"script","install":{"body":"#!/bin/sh\ntrue\n"},"secrets":[{"name":"TOKEN","version":0}]}`
	file := func(id string) int64 {
		t.Helper()
		code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft(id, src, "", `,"secret_values":{"TOKEN":"s3cr3t-value"}`))
		if code != http.StatusAccepted {
			t.Fatalf("save: %d %s", code, out)
		}
		return f.approvalID(out)
	}
	sealed := func(id int64) bool {
		var has bool
		if err := f.db.QueryRow(f.ctx, `SELECT payload ? 'sealed' FROM approvals WHERE id=$1`, id).Scan(&has); err != nil {
			t.Fatal(err)
		}
		return has
	}
	rejected, expired, approved := file("a1"), file("a2"), file("a3")
	if !sealed(rejected) {
		t.Fatal("nothing sealed")
	}
	if code, out := f.sm2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/reject", rejected), `{"reason":"no"}`); code != http.StatusOK {
		t.Fatalf("reject: %d %s", code, out)
	}
	f.exec(`UPDATE approvals SET expires_at = now() - interval '1 minute' WHERE id=$1`, expired)
	if err := f.s.expireApprovals(f.ctx); err != nil {
		t.Fatal(err)
	}
	// rotate the session key: the pending request is sealed with the new one
	old := f.s.cfg.SessionKey
	f.s.cfg.SessionKey, f.s.cfg.OldSessionKeys = bytes.Repeat([]byte{9}, 32), [][]byte{old}
	if n, err := f.s.resealInstallApprovals(f.ctx, false); err != nil || n != 1 {
		t.Fatalf("reseal: %d %v", n, err)
	}
	f.s.cfg.OldSessionKeys = nil
	var v string
	_ = f.db.QueryRow(f.ctx, `SELECT payload->'sealed'->>'TOKEN' FROM approvals WHERE id=$1`, approved).Scan(&v)
	if plain, err := f.s.openField(secretField("a3", "TOKEN"), v); err != nil || plain != "s3cr3t-value" {
		t.Fatalf("resealed: %v %q", err, plain)
	}
	if code, out := f.sm2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", approved), `{}`); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, out)
	}
	for _, id := range []int64{rejected, expired, approved} {
		if sealed(id) {
			t.Fatalf("request #%d keeps sealed values", id)
		}
	}
}

// TestLegacyUploadChecked: the single request upload reads the package as
// a chunked upload does: agent named packages and kind mismatches are
// refused with a code, the metadata is stored (hacker L4, design M5).
func TestLegacyUploadChecked(t *testing.T) {
	f := newSW049(t)
	t.Setenv("LIMDM_ARTIFACT_DIR", t.TempDir())
	t.Setenv("LIMDM_SPOOL_DIR", t.TempDir())
	upload := func(kind, filename string, data []byte) (int, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("name", strings.Split(filename, ".")[0])
		_ = mw.WriteField("version", "1")
		_ = mw.WriteField("kind", kind)
		fw, _ := mw.CreateFormFile("file", filename)
		_, _ = fw.Write(data)
		_ = mw.Close()
		srv := httptest.NewServer(f.s.AdminHandler())
		defer srv.Close()
		now := time.Now()
		sess := session{Email: "a@two.test", Role: "admin", Tenant: 2, IAT: now, Last: now}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/packages", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set(csrfHeader, f.s.csrfToken(sess))
		req.Header.Set("Origin", f.s.cfg.PublicURL)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: f.s.seal(sess)})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		return resp.StatusCode, b.String()
	}
	if code, out := upload("deb", "evil.deb", testDeb("Package: evil\nVersion: 1\nArchitecture: all\nConflicts: limdm-agent\n")); code != http.StatusUnprocessableEntity || !strings.Contains(out, `"code":"agent_conflict"`) {
		t.Fatalf("agent named: %d %s", code, out)
	}
	if code, out := upload("xbps", "tool-1.0-1-x86_64.pkg.tar.zst", []byte{0x28, 0xb5, 0x2f, 0xfd, 1, 2}); code != http.StatusUnprocessableEntity || !strings.Contains(out, "does not match") {
		t.Fatalf("kind mismatch: %d %s", code, out)
	}
	if code, out := upload("deb", "hello.deb", testDeb("Package: hello\nVersion: 2.1-1\nArchitecture: amd64\n")); code != http.StatusCreated {
		t.Fatalf("deb: %d %s", code, out)
	}
	var arch, meta string
	var fams []string
	if err := f.db.QueryRow(f.ctx, `SELECT arch, families, meta::text FROM artifacts WHERE name='hello'`).Scan(&arch, &fams, &meta); err != nil ||
		arch != "x86_64" || len(fams) != 1 || fams[0] != "debian" || !strings.Contains(meta, `"pkgname": "hello"`) {
		t.Fatalf("stored: %v %s %v %s", err, arch, fams, meta)
	}
}

// TestMuslArch: a musl build keeps its spelling from the file name to the
// app, and the preview matrix fits it to musl devices only (linuxA H2).
func TestMuslArch(t *testing.T) {
	m := archFromName("tool-1.0_1.x86_64-musl.xbps")
	if m.Arch != "x86_64-musl" || m.Kind != "xbps" {
		t.Fatalf("archFromName %+v", m)
	}
	app := api.CatalogApp{ID: "tool", Name: "Tool", Sources: []api.AppSource{{Kind: api.AppKindUpload, Uploads: []api.ArtifactRef{
		{SHA256: strings.Repeat("ab", 32), Kind: "xbps", Arch: "x86_64-musl", Size: 10, Families: []string{"void"}}}}}}
	if err := validateApp(app); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !archFits(app, "void", "x86_64", "musl") || archFits(app, "void", "x86_64", "glibc") || archFits(app, "void", "aarch64", "musl") {
		t.Fatal("musl upload fit")
	}
	app.Sources[0].Uploads[0].Arch = "x86_64"
	if archFits(app, "void", "x86_64", "musl") || !archFits(app, "void", "x86_64", "glibc") {
		t.Fatal("glibc xbps fit")
	}
	app.Sources[0].Uploads[0] = api.ArtifactRef{SHA256: strings.Repeat("ab", 32), Kind: "apk", Arch: "x86_64", Size: 10}
	if !archFits(app, "alpine", "x86_64", "musl") {
		t.Fatal("apk on musl")
	}
}
