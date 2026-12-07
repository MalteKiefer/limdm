package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// sw049 adds to catalogFix software managers of tenant 2 and a catalog of
// tenant 2 reaching every device.
type sw049 struct {
	*catalogFix
	sm, sm2, help func(method, path, body string) (int, string)
	cat2          int64
}

func newSW049(t *testing.T) *sw049 {
	f := &sw049{catalogFix: newCatalogFix(t)}
	f.exec(`INSERT INTO console_users(email, role, tenant_id) VALUES ('sm@two.test', 'software', 2), ('sm2@two.test', 'software', 2), ('hd@two.test', 'helpdesk', 2)`)
	srv := httptest.NewServer(f.s.AdminHandler())
	t.Cleanup(srv.Close)
	now := time.Now()
	f.sm = consoleAPI(t, f.s, srv.URL, session{Email: "sm@two.test", Role: "software", Tenant: 2, IAT: now, Last: now})
	f.sm2 = consoleAPI(t, f.s, srv.URL, session{Email: "sm2@two.test", Role: "software", Tenant: 2, IAT: now, Last: now})
	f.help = consoleAPI(t, f.s, srv.URL, session{Email: "hd@two.test", Role: "helpdesk", Tenant: 2, IAT: now, Last: now})
	id, code, out := f.catalog(f.t2, `{"name":"Office","targets":{"all_devices":true},"entries":[]}`)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("catalog: %d %s", code, out)
	}
	f.cat2 = id
	return f
}

func (f *sw049) draft(id string, src string, entries string, extra string) string {
	return fmt.Sprintf(`{"app":{"id":%q,"name":%q,"sources":[%s]},"entries":[%s]%s}`, id, id, src, entries, extra)
}

const scriptSrc = `{"kind":"script","install":{"body":"#!/bin/sh\necho install\n"},"params":{"VERSION":"6.1-longvalue"}}`

func (f *sw049) approvalID(out string) int64 {
	f.t.Helper()
	var s api.InstallerSaved
	if err := json.Unmarshal([]byte(out), &s); err != nil || s.ApprovalID == 0 {
		f.t.Fatalf("no approval: %s", out)
	}
	return s.ApprovalID
}

// An installer edit that leaves a catalog out takes the app out of it, as
// the approval shows, and does not keep it there with the newly approved
// root risk definition.
func TestInstallerOmittedEntryRemoved(t *testing.T) {
	f := newSW049(t)
	plain := `{"kind":"package","debian":"hello"}`
	hooked := `{"kind":"package","debian":"hello","post":{"body":"#!/bin/sh\necho hi\n"}}`
	inCat := func() bool {
		var n int
		_ = f.db.QueryRow(f.ctx, `SELECT count(*) FROM catalog_entries WHERE app='hello' AND catalog_id=$1`, f.cat2).Scan(&n)
		return n == 1
	}
	if code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("hello", plain, fmt.Sprintf(`{"catalog_id":%d,"mode":"required"}`, f.cat2), "")); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("plain app: %d %s", code, out)
	}
	if !inCat() {
		t.Fatal("plain app not in the catalog")
	}
	code, out := f.sm(http.MethodPut, "/api/v1/software/installers/hello", f.draft("hello", hooked, "", ""))
	if code != http.StatusAccepted {
		t.Fatalf("hooked edit: %d %s", code, out)
	}
	aid := f.approvalID(out)
	var raw []byte
	var payload installApproval
	_ = f.db.QueryRow(f.ctx, `SELECT payload FROM approvals WHERE id=$1`, aid).Scan(&raw)
	if err := json.Unmarshal(raw, &payload); err != nil || len(payload.Entries) != 0 || len(payload.Removed) != 1 || payload.Removed[0].CatalogID != f.cat2 {
		t.Fatalf("payload entries %v removed %v %v", payload.Entries, payload.Removed, err)
	}
	if code, out := f.sm2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, out)
	}
	if inCat() {
		t.Fatal("the approved app stayed in the catalog the request left out")
	}
}

func TestInstallerRootRiskApproval(t *testing.T) {
	f := newSW049(t)
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"required"}`, f.cat2)
	// four eyes is off, still a script app waits for a second person (S2)
	code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("acme", scriptSrc, entry, ""))
	if code != http.StatusAccepted {
		t.Fatalf("save: %d %s", code, out)
	}
	aid := f.approvalID(out)
	var n int
	_ = f.db.QueryRow(f.ctx, `SELECT count(*) FROM catalog_apps WHERE slug='acme'`).Scan(&n)
	if n != 0 {
		t.Fatal("applied before approval")
	}
	// On request is refused for root risk apps (D10)
	if code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("acme2", scriptSrc, fmt.Sprintf(`{"catalog_id":%d,"mode":"request"}`, f.cat2), "")); code != http.StatusUnprocessableEntity {
		t.Fatalf("on request: %d %s", code, out)
	}
	// the author cannot decide, nor can the helpdesk
	if code, out := f.sm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code == http.StatusOK {
		t.Fatalf("own approval: %s", out)
	}
	if code, _ := f.help(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code != http.StatusForbidden {
		t.Fatalf("helpdesk decided: %d", code)
	}
	// another software manager of the tenant approves
	if code, out := f.sm2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, out)
	}
	f.device("dev2", 2, nil, `[]`)
	c := f.delivered("dev2")
	if len(c.Apps) != 1 || c.Apps[0].ID != "acme" || c.Apps[0].Mode != api.AppRequired || c.Apps[0].Sources[0].Install == nil {
		t.Fatalf("delivered %+v", c.Apps)
	}
	// agents before 0.49 never get it (capability gate)
	old := *c
	forAgent(&old, "0.48.2")
	if len(old.Apps) != 0 || old.Hash == c.Hash {
		t.Fatalf("old agent got %+v", old.Apps)
	}
	cur := *c
	forAgent(&cur, "0.49.0")
	if len(cur.Apps) != 1 {
		t.Fatal("0.49 agent lost the app")
	}

	// approve, then edit, then apply: two edits filed, the second applied
	// first; the first no longer applies (S3)
	edit := func(body string) int64 {
		code, out := f.sm(http.MethodPut, "/api/v1/software/installers/acme", f.draft("acme", strings.Replace(scriptSrc, "install\\n", body, 1), entry, ""))
		if code != http.StatusAccepted {
			t.Fatalf("edit: %d %s", code, out)
		}
		return f.approvalID(out)
	}
	a1, a2 := edit("one\\n"), edit("two\\n")
	if code, out := f.sm2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", a2), `{}`); code != http.StatusOK {
		t.Fatalf("approve 2: %d %s", code, out)
	}
	if code, out := f.sm2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", a1), `{}`); code == http.StatusOK || !strings.Contains(out, "changed since") {
		t.Fatalf("stale approval applied: %d %s", code, out)
	}
	// a software manager never decides other requests
	f.exec(`INSERT INTO approvals(action, target, payload, requested_by, expires_at, tenant_id) VALUES ('command', 'dev2', '{"type":"lock"}', 'a@two.test', now() + interval '1 hour', 2)`)
	cmd := f.id(`SELECT max(id) FROM approvals WHERE action='command'`)
	if code, out := f.sm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", cmd), `{}`); code == http.StatusOK || !strings.Contains(out, "software requests only") {
		t.Fatalf("software manager decided a command: %d %s", code, out)
	}
	if code, out := f.sm(http.MethodGet, "/api/v1/approvals", ""); code != http.StatusOK || strings.Contains(out, `"action":"command"`) || !strings.Contains(out, installAction) {
		t.Fatalf("software manager approval list: %d %s", code, out)
	}
	// nor reads the audit log or changes software settings
	if code, _ := f.sm(http.MethodGet, "/api/v1/audit", ""); code != http.StatusForbidden {
		t.Fatalf("audit: %d", code)
	}
	if code, _ := f.sm(http.MethodPut, "/api/v1/software/settings", `{}`); code != http.StatusForbidden {
		t.Fatalf("settings: %d", code)
	}
	// the root risk app cannot go on request through a catalog save either
	if code, out := f.t2(http.MethodPut, fmt.Sprintf("/api/v1/software/catalogs/%d", f.cat2),
		`{"name":"Office","targets":{"all_devices":true},"entries":[{"app":"acme","mode":"request"}]}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("catalog on request: %d %s", code, out)
	}
	// moving it to another mode in a catalog waits for approval
	if code, out := f.t2(http.MethodPut, fmt.Sprintf("/api/v1/software/catalogs/%d", f.cat2),
		`{"name":"Office","targets":{"all_devices":true},"entries":[{"app":"acme","mode":"available"}]}`); code != http.StatusAccepted {
		t.Fatalf("catalog mode change: %d %s", code, out)
	}
}

func TestSingleAdminRisk(t *testing.T) {
	f := newSW049(t)
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"available"}`, f.cat2)
	// only a global admin switches it, with a reason
	if code, _ := f.t2(http.MethodPut, "/api/v1/tenants/2/single-admin-risk", `{"accepted":true,"reason":"one person IT"}`); code != http.StatusForbidden {
		t.Fatalf("tenant admin switched it: %d", code)
	}
	if code, _ := f.root(http.MethodPut, "/api/v1/tenants/2/single-admin-risk", `{"accepted":true}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("no reason: %d", code)
	}
	if code, out := f.root(http.MethodPut, "/api/v1/tenants/2/single-admin-risk", `{"accepted":true,"reason":"one person IT"}`); code != http.StatusOK || !strings.Contains(out, `"by":"root@msp.test"`) {
		t.Fatalf("switch on: %d %s", code, out)
	}
	if code, out := f.t2(http.MethodGet, "/api/v1/tenants/2/single-admin-risk", ""); code != http.StatusOK || !strings.Contains(out, `"accepted":true`) {
		t.Fatalf("read: %d %s", code, out)
	}
	if code, _ := f.t3(http.MethodGet, "/api/v1/tenants/2/single-admin-risk", ""); code != http.StatusNotFound {
		t.Fatalf("other tenant read: %d", code)
	}
	// the tenant's admin applies a script app alone, audited
	code, out := f.t2(http.MethodPost, "/api/v1/software/installers", f.draft("tool", scriptSrc, entry, ""))
	if code != http.StatusOK || !strings.Contains(out, `"single_admin_risk":true`) {
		t.Fatalf("single admin save: %d %s", code, out)
	}
	var detail string
	if err := f.db.QueryRow(f.ctx, `SELECT detail FROM audit_log WHERE action='catalog.single_admin_apply' AND target='tool'`).Scan(&detail); err != nil || !strings.Contains(detail, "one person IT") {
		t.Fatalf("audit: %v %q", err, detail)
	}
	// with the SHA-256 of the root risk app as stored (security L10)
	stored, err := f.s.catalogApps(f.ctx, f.db, `WHERE slug='tool'`)
	if err != nil || len(stored) != 1 || !strings.Contains(detail, "sha256=tool:"+appHash(stored[0])) {
		t.Fatalf("audit hash: %v %q", err, detail)
	}
	// an API token never applies alone: a person answers for it
	if on, err := singleAdminApplies(f.ctx, f.db, session{Email: "api:ci#1", Role: api.RoleAdmin, Tenant: 2}, 2); err != nil || on {
		t.Fatalf("token single admin: %v %v", on, err)
	}
	// a software manager's change still waits (S9)
	if code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("tool2", scriptSrc, entry, "")); code != http.StatusAccepted {
		t.Fatalf("software manager: %d %s", code, out)
	}
	// the preview says so
	code, out = f.t2(http.MethodPost, "/api/v1/software/installers/preview", f.draft("tool3", scriptSrc, entry, ""))
	if code != http.StatusOK || !strings.Contains(out, `"single_admin_risk":true`) || !strings.Contains(out, `"root_risk":true`) {
		t.Fatalf("preview: %d %s", code, out)
	}
}

func TestInstallerSecretsAndPreview(t *testing.T) {
	f := newSW049(t)
	f.device("dev2", 2, nil, `[]`)
	f.exec(`UPDATE devices SET agent_version='0.49.0', inventory='{"os_id":"ubuntu","os_like":"debian","arch":"x86_64","allow_scripts":true}' WHERE id='dev2'`)
	f.device("dev3", 2, nil, `[]`)
	f.exec(`UPDATE devices SET agent_version='0.48.0', inventory='{"os_id":"alpine","arch":"x86_64"}' WHERE id='dev3'`)
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"required"}`, f.cat2)
	src := `{"kind":"package","packages":{"debian":"vpn"},"post":{"body":"#!/bin/bash\neval $PARAM_X\nsystemctl restart vpn\n"},"params":{"DB_PASSWORD":"x"},"secrets":[{"name":"TOKEN","version":0}]}`
	// preview: errors with the step, the matrix and the counts
	code, out := f.sm(http.MethodPost, "/api/v1/software/installers/preview", f.draft("vpn", src, entry, ""))
	var p api.InstallerPreview
	if code != http.StatusOK || json.Unmarshal([]byte(out), &p) != nil {
		t.Fatalf("preview: %d %s", code, out)
	}
	if p.FirstInvalidStep != api.StepHooks || p.Targets != 1 || p.AgentTooOld != 1 || p.TargetsWithoutScripts != 1 || !p.RootRisk {
		t.Fatalf("preview %+v", p)
	}
	codes := map[string]bool{}
	for _, w := range p.Warnings {
		codes[w.Code] = true
	}
	if !codes[api.LintEval] || !codes[api.LintSecretName] || !codes[api.LintUnquotedVar] {
		t.Fatalf("warnings %+v", p.Warnings)
	}
	for _, fit := range p.Families {
		if fit.Family == "debian" && (!fit.Offered || fit.Devices != 1) || fit.Family == "alpine" && (fit.Offered || fit.Devices != 1) {
			t.Fatalf("family %+v", fit)
		}
	}
	// a secret looking param name needs the confirmation; a secret needs a value
	if code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("vpn", src, entry, "")); code != http.StatusUnprocessableEntity || !strings.Contains(out, "looks like a secret") {
		t.Fatalf("secret name: %d %s", code, out)
	}
	if code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("vpn", src, entry, `,"confirm_secret_names":true`)); code != http.StatusUnprocessableEntity || !strings.Contains(out, "enter its value") {
		t.Fatalf("secret value: %d %s", code, out)
	}
	code, out = f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("vpn", src, entry, `,"confirm_secret_names":true,"secret_values":{"TOKEN":"s3cr3t-value"}`))
	if code != http.StatusAccepted {
		t.Fatalf("save: %d %s", code, out)
	}
	aid := f.approvalID(out)
	var payload, audits string
	_ = f.db.QueryRow(f.ctx, `SELECT payload::text FROM approvals WHERE id=$1`, aid).Scan(&payload)
	_ = f.db.QueryRow(f.ctx, `SELECT string_agg(detail, ' ') FROM audit_log`).Scan(&audits)
	if strings.Contains(payload, "s3cr3t-value") || strings.Contains(audits, "s3cr3t-value") {
		t.Fatal("plain secret value stored")
	}
	if code, out := f.sm2(http.MethodGet, fmt.Sprintf("/api/v1/approvals/%d", aid), ""); code != http.StatusOK || strings.Contains(out, `"sealed"`) {
		t.Fatalf("approval view shows sealed values: %d %s", code, out)
	}
	if code, out := f.t2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", aid), `{}`); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, out)
	}
	code, out = f.sm(http.MethodGet, "/api/v1/software/apps/vpn/secrets", "")
	if code != http.StatusOK || !strings.Contains(out, `"name":"TOKEN","version":1,"set":true`) || strings.Contains(out, "s3cr3t") {
		t.Fatalf("secret status: %d %s", code, out)
	}
	// the device fetches the value; without allow_scripts it does not
	fetch := func(dev string) (api.SecretFetchResponse, error) {
		var r api.SecretFetchResponse
		err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
			var err error
			r, err = f.s.deviceSecrets(f.ctx, tx, dev, api.SecretFetchRequest{App: "vpn", Phase: api.HookPost})
			return err
		})
		return r, err
	}
	r, err := fetch("dev2")
	if err != nil || len(r.Secrets) != 1 || r.Secrets[0].Value != "s3cr3t-value" || r.Secrets[0].Version != 1 {
		t.Fatalf("fetch: %v %+v", err, r)
	}
	if _, err := fetch("dev3"); err == nil {
		t.Fatal("device without allow_scripts got secrets")
	}
	// hook output: plain param values of 8 or more characters are redacted
	pv := `{"kind":"package","packages":{"debian":"vpn"},"post":{"body":"#!/bin/sh\ntrue\n"},"params":{"URL":"https://intra.example"},"secrets":[{"name":"TOKEN","version":1}]}`
	code, out = f.t2(http.MethodPut, "/api/v1/software/installers/vpn", f.draft("vpn", pv, entry, ""))
	if code != http.StatusAccepted {
		t.Fatalf("edit: %d %s", code, out)
	}
	if code, out := f.sm(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", f.approvalID(out)), `{}`); code != http.StatusOK {
		t.Fatalf("approve edit: %d %s", code, out)
	}
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
		return storeScriptResults(f.ctx, tx, "dev2", api.CheckinRequest{ScriptResults: []api.ScriptResult{{Name: "vpn:post", Stdout: "using https://intra.example now"}}})
	}); err != nil {
		t.Fatal(err)
	}
	var stdout string
	_ = f.db.QueryRow(f.ctx, `SELECT stdout FROM script_results WHERE name='vpn:post'`).Scan(&stdout)
	if stdout != "using [redacted] now" {
		t.Fatalf("stdout %q", stdout)
	}
	// hook failures per phase, cleared when the app is installed
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
		return recordInstallStates(f.ctx, tx, "dev2", []api.AppState{{ID: "vpn", Phase: api.HookPost, Failures: 2, Error: "exit 1"}})
	}); err != nil {
		t.Fatal(err)
	}
	if n := f.id(`SELECT count FROM hook_failures WHERE device_id='dev2' AND app='vpn' AND phase='post'`); n != 2 {
		t.Fatalf("failures %d", n)
	}
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
		return recordInstallStates(f.ctx, tx, "dev2", []api.AppState{{ID: "vpn", Installed: true}})
	}); err != nil {
		t.Fatal(err)
	}
	if n := f.id(`SELECT count(*) FROM hook_failures`); n != 0 {
		t.Fatalf("failures kept: %d", n)
	}
}

func TestChunkedUpload(t *testing.T) {
	f := newSW049(t)
	t.Setenv("LIMDM_ARTIFACT_DIR", t.TempDir())
	t.Setenv("LIMDM_SPOOL_DIR", t.TempDir())
	deb := testDeb("Package: hello\nVersion: 2.1-1\nArchitecture: amd64\n")
	open := func(call func(string, string, string) (int, string), size int) api.UploadSession {
		t.Helper()
		code, out := call(http.MethodPost, "/api/v1/packages/uploads", fmt.Sprintf(`{"filename":"hello.deb","size":%d}`, size))
		var u api.UploadSession
		if code != http.StatusCreated || json.Unmarshal([]byte(out), &u) != nil {
			t.Fatalf("open: %d %s", code, out)
		}
		return u
	}
	srv := httptest.NewServer(f.s.AdminHandler())
	t.Cleanup(srv.Close)
	chunk := func(sess session, id string, first int, data []byte, total int) (int, string) {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/packages/uploads/"+id, bytes.NewReader(data))
		req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, first+len(data)-1, total))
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
	now := time.Now()
	smSess := session{Email: "sm@two.test", Role: "software", Tenant: 2, IAT: now, Last: now}
	otherSess := session{Email: "sm2@two.test", Role: "software", Tenant: 2, IAT: now, Last: now}
	u := open(f.sm, len(deb))
	half := len(deb) / 2
	if code, out := chunk(smSess, u.ID, half, deb[half:], len(deb)); code != http.StatusConflict || !strings.Contains(out, `"received":0`) {
		t.Fatalf("out of order: %d %s", code, out)
	}
	if code, _ := chunk(otherSess, u.ID, 0, deb[:half], len(deb)); code != http.StatusNotFound {
		t.Fatalf("other user's session: %d", code)
	}
	if code, out := chunk(smSess, u.ID, 0, deb[:half], len(deb)); code != http.StatusOK || !strings.Contains(out, fmt.Sprintf(`"received":%d`, half)) {
		t.Fatalf("first chunk: %d %s", code, out)
	}
	if code, _ := chunk(smSess, u.ID, 0, deb[:half], len(deb)); code != http.StatusConflict {
		t.Fatalf("overlap: %d", code)
	}
	if code, _ := chunk(smSess, u.ID, half, append(deb[half:], 'x'), len(deb)); code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("oversize: %d", code)
	}
	if code, out := f.sm(http.MethodPost, "/api/v1/packages/uploads/"+u.ID+"/complete", ""); code != http.StatusConflict {
		t.Fatalf("early complete: %d %s", code, out)
	}
	if code, _ := chunk(smSess, u.ID, half, deb[half:], len(deb)); code != http.StatusOK {
		t.Fatalf("last chunk: %d", code)
	}
	code, out := f.sm(http.MethodPost, "/api/v1/packages/uploads/"+u.ID+"/complete", "")
	var res api.UploadResult
	if code != http.StatusOK || json.Unmarshal([]byte(out), &res) != nil || res.Kind != "deb" || res.PkgName != "hello" || res.Arch != "x86_64" || !res.MetaChecked || res.ID == 0 {
		t.Fatalf("complete: %d %s", code, out)
	}
	// at most three open sessions per tenant
	for range api.MaxOpenUploads {
		open(f.sm, 10)
	}
	if code, _ := f.sm(http.MethodPost, "/api/v1/packages/uploads", `{"filename":"x.deb","size":10}`); code != http.StatusConflict {
		t.Fatalf("fourth session: %d", code)
	}
	// the janitor drops sessions older than a day with their files
	f.exec(`UPDATE upload_sessions SET created_at = now() - interval '25 hours'`)
	if err := f.s.expireUploads(f.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.id(`SELECT count(*) FROM upload_sessions`); n != 0 {
		t.Fatalf("sessions kept: %d", n)
	}
	if ents, _ := os.ReadDir(os.Getenv("LIMDM_SPOOL_DIR")); len(ents) != 0 {
		t.Fatalf("spool files kept: %d", len(ents))
	}

	// an app of tenant 2 names its upload; tenant 3 cannot, nor a tenant 1
	// upload that is not shared
	ref := fmt.Sprintf(`{"kind":"upload","uploads":[{"sha256":%q,"kind":"deb","arch":"x86_64","size":%d,"families":["debian"]}]}`, res.SHA256, len(deb))
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"available"}`, f.cat2)
	if code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("hello", ref, entry, "")); code != http.StatusAccepted {
		t.Fatalf("upload app: %d %s", code, out)
	}
	if code, out := f.t3(http.MethodPost, "/api/v1/software/installers", f.draft("hello3", ref, "", "")); code != http.StatusUnprocessableEntity || !strings.Contains(out, "not found in this tenant") {
		t.Fatalf("foreign upload: %d %s", code, out)
	}
	f.exec(`UPDATE artifacts SET tenant_id=1 WHERE sha256=$1`, res.SHA256)
	if code, _ := f.t3(http.MethodPost, "/api/v1/software/installers", f.draft("hello3", ref, "", "")); code != http.StatusUnprocessableEntity {
		t.Fatalf("tenant 1 unshared upload: %d", code)
	}
	f.exec(`UPDATE artifacts SET shared=true WHERE sha256=$1`, res.SHA256)
	if code, out := f.t3(http.MethodPost, "/api/v1/software/installers", f.draft("hello3", ref, "", "")); code != http.StatusAccepted {
		t.Fatalf("shared upload: %d %s", code, out)
	}
	// an upload naming the agent is refused
	evil := testDeb("Package: evil\nVersion: 1\nArchitecture: all\nConflicts: limdm-agent\n")
	u = func() api.UploadSession {
		f.exec(`DELETE FROM upload_sessions`)
		return open(f.sm, len(evil))
	}()
	if code, _ := chunk(smSess, u.ID, 0, evil, len(evil)); code != http.StatusOK {
		t.Fatal("chunk")
	}
	if code, out := f.sm(http.MethodPost, "/api/v1/packages/uploads/"+u.ID+"/complete", ""); code != http.StatusUnprocessableEntity || !strings.Contains(out, "agent") {
		t.Fatalf("agent named: %d %s", code, out)
	}
}

// Permission levels of the software manager, and that ranks never decide
// permissions.
func TestSoftwareRole(t *testing.T) {
	sm := apiCaller{Role: api.RoleSoftware}
	if !sm.allows("software") || !sm.allows("software_read") || sm.allows("admin") || sm.allows("helpdesk") || sm.allows("audit") {
		t.Fatal("software manager levels")
	}
	if (apiCaller{Role: api.RoleHelpdesk}).allows("software") || !(apiCaller{Role: api.RoleAuditor}).allows("software_read") || (apiCaller{Role: api.RoleAuditor}).allows("software") {
		t.Fatal("other roles")
	}
	if roleCovers(api.RoleSoftware, api.RoleHelpdesk) || roleCovers(api.RoleHelpdesk, api.RoleSoftware) || !roleCovers(api.RoleAdmin, api.RoleSoftware) ||
		!roleCovers(api.RoleSoftware, api.RoleAuditor) || roleCovers(api.RoleAuditor, api.RoleSoftware) {
		t.Fatal("roleCovers")
	}
	if !softwareDecides("catalog.assign") || !softwareDecides(installAction) || softwareDecides("command") || !softwareDecides("artifact.upload") {
		t.Fatal("softwareDecides")
	}
	// a token scoped to audit keeps reading the catalog; one scoped to
	// commands does not
	if !legacyScope([]string{"audit"}, "software_read", "software") || legacyScope([]string{"commands"}, "software", "software") {
		t.Fatal("legacy scopes")
	}

	// a vendor repository of a software manager waits for a second person,
	// also with four eyes off; an admin's applies as before 0.49
	f := newSW049(t)
	repo := `{"kind":"package","debian":"acme","repos":[{"name":"acme","family":"debian","url":"https://repo.example.com/apt","suites":"stable","components":"main","key":"-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----"}]}`
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"required"}`, f.cat2)
	if code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("acme", repo, entry, "")); code != http.StatusAccepted {
		t.Fatalf("software manager repo app: %d %s", code, out)
	}
	if n := f.id(`SELECT count(*) FROM catalog_entries WHERE app='acme'`) + f.id(`SELECT count(*) FROM catalog_apps WHERE slug='acme'`); n != 0 {
		t.Fatal("software manager repo app applied without approval")
	}
	if code, out := f.t2(http.MethodPost, "/api/v1/software/installers", f.draft("acme", repo, entry, "")); code != http.StatusOK {
		t.Fatalf("admin repo app: %d %s", code, out)
	}
	// so does putting the stored repo app into a catalog
	if code, out := f.sm(http.MethodPost, "/api/v1/software/catalogs", `{"name":"Dev","targets":{"all_devices":true},"entries":[{"app":"acme","mode":"available"}]}`); code != http.StatusAccepted {
		t.Fatalf("software manager catalog with repo app: %d %s", code, out)
	}
}
