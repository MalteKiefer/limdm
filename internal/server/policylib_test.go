package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// policyTestBundle is a bundle version n: a banner and an agent policy, a
// root effective script and a pack over banner and agent.
func policyTestBundle(n int) api.PolicyBundle {
	en := func(s string) map[string]string { return map[string]string{"en": s} }
	return api.PolicyBundle{Version: n, Policies: []api.BundlePolicy{
		{ID: "login.banner", Version: 1, Type: api.TypeBanner, Name: en("Login banner"), Payload: json.RawMessage(`{"motd":"authorized use only"}`)},
		{ID: "agent.checkin", Version: 1, Type: api.TypeAgent, Name: en("Agent check in"), Payload: json.RawMessage(`{"checkin_seconds":300}`)},
		{ID: "root.script", Version: 1, Type: api.TypeScripts, Name: en("Root script"),
			Payload: json.RawMessage(`{"scripts":[{"name":"x","interval_hours":24,"body":"#!/bin/sh\ntrue"}]}`)},
		{ID: "future.thing", Version: 1, Type: "com.limdm.future", Name: en("Future"), MinServer: "99.0.0", Payload: json.RawMessage(`{}`)},
	}, Packs: []api.BundlePack{
		{ID: "base", Version: 1, Name: en("Base"), Policies: []string{"login.banner", "agent.checkin"},
			Tree: []api.PackNode{{Kind: "assign", Items: []string{"agent.checkin", "login.banner"}}}},
		{ID: "scripted", Version: 1, Name: en("Scripted"), Policies: []string{"root.script"},
			Tree: []api.PackNode{{Kind: "assign", Items: []string{"root.script"}}}},
	}}
}

func releasePolicies(t *testing.T, key ed25519.PrivateKey, b api.PolicyBundle) (body []byte, sums, sig string) {
	t.Helper()
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	sums = hex.EncodeToString(sum[:]) + "  " + api.PolicyBundleName(b.Version) + "\n"
	return body, sums, api.SignPolicySums(key, sums)
}

func TestPolicyLibrary(t *testing.T) {
	s, db, ui := evidenceServer(t)
	ctx := context.Background()
	prev, prevVersion := itemKey, Version
	itemKey, Version = testCmdKey, "0.50.0"
	t.Cleanup(func() { itemKey, Version = prev, prevVersion })
	pub, key, _ := ed25519.GenerateKey(nil)
	s.cfg.PolicyKey = hex.EncodeToString(pub)
	web := httptest.NewServer(s.AdminHandler())
	t.Cleanup(web.Close)
	admin := session{Email: "admin@firma.de", Role: "admin", IAT: time.Now(), Last: time.Now()}
	upload := func(b api.PolicyBundle, mutate func(body []byte, sums, sig string) ([]byte, string, string)) (int, string) {
		t.Helper()
		body, sums, sig := releasePolicies(t, key, b)
		if mutate != nil {
			body, sums, sig = mutate(body, sums, sig)
		}
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for name, v := range map[string][]byte{"bundle": body, "sums": []byte(sums), "sig": []byte(sig)} {
			fw, _ := mw.CreateFormFile(name, name)
			fw.Write(v)
		}
		mw.Close()
		req, _ := http.NewRequest("POST", web.URL+"/api/v1/policy-library/bundle", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set(csrfHeader, s.csrfToken(admin))
		req.Header.Set("Origin", s.cfg.PublicURL)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.seal(admin)})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	type catalog struct {
		Bundle *struct {
			Version int `json:"version"`
		} `json:"bundle"`
		Policies []struct {
			ID              string `json:"id"`
			Status          string `json:"status"`
			LocalID         int64  `json:"local_id"`
			ImportedVersion int    `json:"imported_version"`
			Forked          bool   `json:"forked"`
			UpdateAvailable bool   `json:"update_available"`
		} `json:"policies"`
		Packs []struct {
			ID      string `json:"id"`
			Status  string `json:"status"`
			LocalID int64  `json:"local_id"`
		} `json:"packs"`
	}
	read := func(call func(string, string, string) (int, string)) catalog {
		t.Helper()
		code, body := call("GET", "/api/v1/policy-library", "")
		var c catalog
		if code != 200 || json.Unmarshal([]byte(body), &c) != nil {
			t.Fatalf("catalog: %d %s", code, body)
		}
		return c
	}
	status := func(c catalog, id string) string {
		for _, p := range c.Policies {
			if p.ID == id {
				return p.Status
			}
		}
		for _, k := range c.Packs {
			if k.ID == id {
				return k.Status
			}
		}
		return "missing"
	}
	scalar := func(q string, args ...any) string {
		t.Helper()
		var v string
		if err := db.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}

	// no bundle yet
	if c := read(ui); c.Bundle != nil || len(c.Policies) != 0 {
		t.Fatalf("empty catalog: %+v", c)
	}
	if code, _ := ui("POST", "/api/v1/policy-library/import", `{"policies":["login.banner"]}`); code != http.StatusNotFound {
		t.Fatalf("import without a bundle: %d", code)
	}

	// upload: bad signature, truncated, then good; no downgrade or replay
	if code, body := upload(policyTestBundle(3), func(b []byte, sums, _ string) ([]byte, string, string) {
		return b, sums, strings.Repeat("00", 64)
	}); code != http.StatusUnprocessableEntity || !strings.Contains(body, "signature") {
		t.Fatalf("bad signature: %d %s", code, body)
	}
	if code, _ := upload(policyTestBundle(3), func(b []byte, sums, sig string) ([]byte, string, string) { return b[:len(b)/2], sums, sig }); code != http.StatusUnprocessableEntity {
		t.Fatalf("truncated: %d", code)
	}
	if code, body := upload(policyTestBundle(3), nil); code != http.StatusCreated || !strings.Contains(body, `"version":3`) {
		t.Fatalf("upload: %d %s", code, body)
	}
	for _, n := range []int{2, 3} {
		if code, body := upload(policyTestBundle(n), nil); code != http.StatusConflict || !strings.Contains(body, "downgrade") {
			t.Fatalf("version %d after 3: %d %s", n, code, body)
		}
	}
	if got := scalar(`SELECT count(*)::text FROM audit_log WHERE action='policy.bundle'`); got != "1" {
		t.Fatalf("policy.bundle audit entries: %s", got)
	}
	// without a key nothing is accepted, and stored bundles are not offered
	s.cfg.PolicyKey = ""
	if _, err := s.storePolicyBundle(ctx, "x", "upload", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "no policy key") {
		t.Fatalf("no key: %v", err)
	}
	if code, _ := ui("POST", "/api/v1/policy-library/import", `{"policies":["login.banner"]}`); code != http.StatusServiceUnavailable {
		t.Fatalf("import without a key: %d", code)
	}
	s.cfg.PolicyKey = hex.EncodeToString(pub)
	// a bundle written to the database alone does not verify
	db.Exec(ctx, `INSERT INTO policy_bundles(version, sha256, sums, sig, body, source) SELECT 9, sha256, sums, sig, replace(body, 'authorized', 'anyone'), 'upload' FROM policy_bundles WHERE version=3`)
	if code, _ := ui("GET", "/api/v1/policy-library", ""); code != http.StatusConflict {
		t.Fatalf("tampered row: %d", code)
	}
	db.Exec(ctx, `DELETE FROM policy_bundles WHERE version=9`)

	c := read(ui)
	if c.Bundle.Version != 3 || status(c, "login.banner") != "available" || status(c, "future.thing") != "needs_newer_server" || status(c, "base") != "available" {
		t.Fatalf("catalog: %+v", c)
	}
	if code, _ := ui("POST", "/api/v1/policy-library/import", `{"policies":["future.thing"]}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("import of a policy for a newer server: %d", code)
	}

	// import one item, then the pack: the item is reused, the banner created
	code, body := ui("POST", "/api/v1/policy-library/import", `{"policies":["agent.checkin"]}`)
	if code != 200 || !strings.Contains(body, `"status":"created"`) {
		t.Fatalf("import item: %d %s", code, body)
	}
	agentID := scalar(`SELECT id::text FROM library_items WHERE upstream_id='agent.checkin'`)
	if got := scalar(`SELECT concat_ws(' ', name, upstream_version, signature <> '', upstream_hash) FROM library_items WHERE id=$1`, agentID); !strings.HasPrefix(got, "Agent check in 1 t ") {
		t.Fatalf("imported item: %s", got)
	}
	code, body = ui("POST", "/api/v1/policy-library/import", `{"packs":["base"]}`)
	if code != 200 || !strings.Contains(body, `"id":"agent.checkin","name":"Agent check in","status":"exists"`) {
		t.Fatalf("import pack: %d %s", code, body)
	}
	bannerID := scalar(`SELECT id::text FROM library_items WHERE upstream_id='login.banner'`)
	if got := scalar(`SELECT tree::text FROM blueprints WHERE upstream_id='base'`); got != `[{"kind": "assign", "items": [`+agentID+`, `+bannerID+`]}]` {
		t.Fatalf("pack tree with item IDs: %s", got)
	}
	if got := scalar(`SELECT string_agg(action, ',' ORDER BY id) FROM audit_log WHERE action IN ('library.save', 'blueprint.save', 'policy.import')`); got != "library.save,policy.import,library.save,blueprint.save,policy.import" {
		t.Fatalf("audit: %s", got)
	}
	if c := read(ui); status(c, "agent.checkin") != "imported" || status(c, "base") != "imported" {
		t.Fatalf("after import: %+v", c)
	}

	// a name taken by a hand made item: 409 naming it, nothing written
	db.Exec(ctx, `UPDATE library_items SET name='Login banner (old)' WHERE id=$1`, bannerID)
	db.Exec(ctx, `UPDATE library_items SET upstream_id=NULL WHERE id=$1`, bannerID)
	db.Exec(ctx, `UPDATE library_items SET name='Login banner' WHERE id=$1`, bannerID)
	before := scalar(`SELECT count(*)::text FROM library_items`)
	code, body = ui("POST", "/api/v1/policy-library/import", `{"policies":["root.script","login.banner"]}`)
	if code != http.StatusConflict || !strings.Contains(body, "Login banner") {
		t.Fatalf("name conflict: %d %s", code, body)
	}
	if got := scalar(`SELECT count(*)::text FROM library_items`); got != before {
		t.Fatalf("a conflict wrote items: %s -> %s", before, got)
	}
	db.Exec(ctx, `UPDATE library_items SET upstream_id='login.banner' WHERE id=$1`, bannerID)

	// four eyes: the root script waits for a second admin, its pack waits too
	db.Exec(ctx, `INSERT INTO console_users(email, role) VALUES ('second@firma.de', 'admin')`)
	set := s.settings()
	set.FourEyes = true
	s.rt.Store(&runtimeState{set: set, auth: &oidcAuth{}})
	code, body = ui("POST", "/api/v1/policy-library/import", `{"packs":["scripted"]}`)
	if code != 200 || !strings.Contains(body, `"status":"approval","approval_id":`) || !strings.Contains(body, `"id":"scripted","name":"Scripted","status":"waiting"`) {
		t.Fatalf("four eyes import: %d %s", code, body)
	}
	if got := scalar(`SELECT count(*)::text FROM library_items WHERE upstream_id='root.script'`); got != "0" {
		t.Fatal("the script was saved without approval")
	}
	if c := read(ui); status(c, "root.script") != "pending" {
		t.Fatalf("pending: %s", status(c, "root.script"))
	}
	second := consoleAPI(t, s, web.URL, session{Email: "second@firma.de", Role: "admin", IAT: time.Now(), Last: time.Now()})
	aid := scalar(`SELECT id::text FROM approvals WHERE action='library.save' AND status='pending'`)
	if code, body := second("POST", "/api/v1/approvals/"+aid+"/approve", ""); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	if got := scalar(`SELECT concat_ws(' ', upstream_version, signature <> '') FROM library_items WHERE upstream_id='root.script'`); got != "1 t" {
		t.Fatalf("approved item: %s", got)
	}
	if code, body = ui("POST", "/api/v1/policy-library/import", `{"packs":["scripted"]}`); code != 200 || !strings.Contains(body, `"id":"scripted","name":"Scripted","status":"created"`) {
		t.Fatalf("pack after approval: %d %s", code, body)
	}
	set.FourEyes = false
	s.rt.Store(&runtimeState{set: set, auth: &oidcAuth{}})

	// a local change forks the item; a new version is offered as an update
	if code, body := ui("PUT", "/api/v1/library-items/"+agentID, `{"name":"Agent check in","type":"`+api.TypeAgent+`","payload":{"checkin_seconds":120}}`); code != 200 {
		t.Fatalf("local change: %d %s", code, body)
	}
	if c := read(ui); status(c, "agent.checkin") != "forked" {
		t.Fatalf("forked: %s", status(c, "agent.checkin"))
	}
	b4 := policyTestBundle(4)
	b4.Policies[0].Version, b4.Policies[0].Payload = 2, json.RawMessage(`{"motd":"authorized use only, logged"}`)
	b4.Policies[1].Version, b4.Policies[1].Payload = 2, json.RawMessage(`{"checkin_seconds":600}`)
	b4.Packs[0].Version, b4.Packs[0].Tree = 2, []api.PackNode{{Kind: "assign", Items: []string{"login.banner", "agent.checkin"}}}
	if code, body := upload(b4, nil); code != http.StatusCreated {
		t.Fatalf("bundle 4: %d %s", code, body)
	}
	c = read(ui)
	if status(c, "login.banner") != "update" || status(c, "agent.checkin") != "forked" || !c.Policies[1].UpdateAvailable || status(c, "base") != "update" {
		t.Fatalf("catalog 4: %+v", c)
	}
	code, body = ui("GET", "/api/v1/policy-library/items/"+agentID+"/diff", "")
	if code != 200 || !strings.Contains(body, `{"op":"del","text":"  \"checkin_seconds\": 120"}`) || !strings.Contains(body, `{"op":"add","text":"  \"checkin_seconds\": 600"}`) || !strings.Contains(body, `"forked":true`) {
		t.Fatalf("diff: %d %s", code, body)
	}
	if code, _ := ui("POST", "/api/v1/policy-library/items/"+agentID+"/update", `{}`); code != http.StatusConflict {
		t.Fatalf("forked without confirmation: %d", code)
	}
	if code, body := ui("POST", "/api/v1/policy-library/items/"+agentID+"/update", `{"confirm_forked":true}`); code != 200 || !strings.Contains(body, `"status":"updated"`) {
		t.Fatalf("forked update: %d %s", code, body)
	}
	if code, body := ui("POST", "/api/v1/policy-library/items/"+bannerID+"/update", `{}`); code != 200 {
		t.Fatalf("update: %d %s", code, body)
	}
	if code, _ := ui("POST", "/api/v1/policy-library/items/"+bannerID+"/update", `{}`); code != http.StatusConflict {
		t.Fatalf("second update: %d", code)
	}
	bpID := scalar(`SELECT id::text FROM blueprints WHERE upstream_id='base'`)
	if code, body := ui("GET", "/api/v1/policy-library/blueprints/"+bpID+"/diff", ""); code != 200 || !strings.Contains(body, `"update_available":true`) {
		t.Fatalf("blueprint diff: %d %s", code, body)
	}
	if code, body := ui("POST", "/api/v1/policy-library/blueprints/"+bpID+"/update", `{}`); code != 200 {
		t.Fatalf("blueprint update: %d %s", code, body)
	}
	if got := scalar(`SELECT tree::text FROM blueprints WHERE id=$1`, bpID); got != `[{"kind": "assign", "items": [`+bannerID+`, `+agentID+`]}]` {
		t.Fatalf("updated tree: %s", got)
	}
	if got := scalar(`SELECT concat_ws(' ', (SELECT payload->>'checkin_seconds' FROM library_items WHERE id=$1), (SELECT count(*) FROM audit_log WHERE action='policy.update'))`, agentID); got != "600 3" {
		t.Fatalf("after updates: %s", got)
	}
	c = read(ui)
	if status(c, "login.banner") != "imported" || status(c, "agent.checkin") != "imported" || status(c, "base") != "imported" {
		t.Fatalf("catalog after updates: %+v", c)
	}

	// tenants: their own copies, never another tenant's rows, no shared import
	db.Exec(ctx, `INSERT INTO tenants(id, name) VALUES (2, 'tenant-a')`)
	db.Exec(ctx, `INSERT INTO console_users(email, role, tenant_id) VALUES ('a@a.test', 'admin', 2)`)
	ta := consoleAPI(t, s, web.URL, session{Email: "a@a.test", Role: "admin", Tenant: 2, IAT: time.Now(), Last: time.Now()})
	if c := read(ta); status(c, "login.banner") != "available" {
		t.Fatalf("tenant catalog: %s", status(c, "login.banner"))
	}
	if code, _ := ta("POST", "/api/v1/policy-library/import", `{"packs":["base"],"shared":true}`); code != http.StatusForbidden {
		t.Fatalf("shared import by a tenant: %d", code)
	}
	if code, body := ta("POST", "/api/v1/policy-library/import", `{"packs":["base"]}`); code != 200 || strings.Contains(body, `"exists"`) {
		t.Fatalf("tenant import: %d %s", code, body)
	}
	if got := scalar(`SELECT count(*)::text FROM library_items WHERE tenant_id=2 AND upstream_id IS NOT NULL`); got != "2" {
		t.Fatalf("tenant items: %s", got)
	}
	for _, p := range []string{"/api/v1/policy-library/items/" + agentID + "/diff", "/api/v1/policy-library/blueprints/" + bpID + "/diff"} {
		if code, _ := ta("GET", p, ""); code != http.StatusNotFound {
			t.Fatalf("%s from another tenant: %d", p, code)
		}
	}
	if code, _ := ta("POST", "/api/v1/policy-library/items/"+agentID+"/update", `{"confirm_forked":true}`); code != http.StatusNotFound {
		t.Fatalf("update of another tenant's item: %d", code)
	}
	// the all tenants view shares an entry with every tenant
	b5 := policyTestBundle(5)
	b5.Policies = append(b5.Policies, api.BundlePolicy{ID: "shared.banner", Version: 1, Type: api.TypeBanner, Name: map[string]string{"en": "Shared banner"},
		Payload: json.RawMessage(`{"motd":"shared"}`)})
	if code, _ := upload(b5, nil); code != http.StatusCreated {
		t.Fatal("upload 5")
	}
	if code, body := ui("POST", "/api/v1/policy-library/import", `{"policies":["shared.banner"],"shared":true}`); code != 200 {
		t.Fatalf("shared import: %d %s", code, body)
	}
	if got := scalar(`SELECT concat_ws(' ', tenant_id, shared) FROM library_items WHERE upstream_id='shared.banner'`); got != "1 t" {
		t.Fatalf("shared item: %s", got)
	}
	if code, body := ta("GET", "/api/v1/policy-library", ""); code != 200 || !strings.Contains(body, `"id":"shared.banner"`) || !strings.Contains(body, `"status":"imported"`) || !strings.Contains(body, `"shared":true`) {
		t.Fatalf("tenant sees the shared item: %d", code)
	}

	// device scoped callers get 403 on every route
	m := http.NewServeMux()
	s.policyRoutes(m)
	for _, rt := range []string{"GET /api/v1/policy-library", "POST /api/v1/policy-library/import", "GET /api/v1/policy-library/items/" + agentID + "/diff"} {
		method, path, _ := strings.Cut(rt, " ")
		r := httptest.NewRequest(method, path, strings.NewReader(`{"policies":["login.banner"]}`))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), apiCallerKey, apiCaller{ID: 1, Name: "scoped", Role: "admin", Tags: []string{"lab"}}))
		rc := httptest.NewRecorder()
		m.ServeHTTP(rc, r)
		if rc.Code != http.StatusForbidden {
			t.Fatalf("%s device scoped: %d", rt, rc.Code)
		}
	}
}

// TestPolicyFetch: the hourly fetch takes the latest release once, only
// when it is newer, and nothing while the setting is off.
func TestPolicyFetch(t *testing.T) {
	s, db, _ := evidenceServer(t)
	ctx := context.Background()
	pub, key, _ := ed25519.GenerateKey(nil)
	s.cfg.PolicyKey, s.cfg.PolicyRepo = hex.EncodeToString(pub), "MalteKiefer/limdm-policies"
	body, sums, sig := releasePolicies(t, key, policyTestBundle(2))
	files := map[string][]byte{"limdm-policies_2.json": body, "limdm-policies_2_SHA256SUMS": []byte(sums), "limdm-policies_2_SHA256SUMS.sig": []byte(sig)}
	var paths []string
	old := releaseClient
	t.Cleanup(func() { releaseClient = old })
	releaseClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		out := files[strings.TrimPrefix(r.URL.Path, "/dl/")]
		if r.URL.Path == "/repos/MalteKiefer/limdm-policies/releases/latest" {
			var assets []string
			for name := range files {
				assets = append(assets, `{"name":"`+name+`","browser_download_url":"https://gh.test/dl/`+name+`"}`)
			}
			out = []byte(`{"tag_name":"v2","assets":[` + strings.Join(assets, ",") + `]}`)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(out)), Header: http.Header{}}, nil
	})}
	set := s.settings() // the test settings have the fetch off
	if m, err := s.fetchPolicies(ctx); err != nil || m != nil || len(paths) != 0 {
		t.Fatalf("fetch off: %v %v %v", m, err, paths)
	}
	set.PolicyFetch = true
	s.rt.Store(&runtimeState{set: set, auth: &oidcAuth{}})
	if m, err := s.fetchPolicies(ctx); err != nil || m == nil || m.Version != 2 || m.Source != "github" {
		t.Fatalf("fetch: %+v %v", m, err)
	}
	paths = nil
	if m, err := s.fetchPolicies(ctx); err != nil || m != nil || len(paths) != 1 {
		t.Fatalf("second fetch downloads nothing: %v %v", err, paths)
	}
	var n int
	db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='policy.bundle' AND actor='system'`).Scan(&n)
	if n != 1 {
		t.Fatalf("audit entries: %d", n)
	}
	files["limdm-policies_2_SHA256SUMS.sig"] = []byte(strings.Repeat("00", 64))
	db.Exec(ctx, `DELETE FROM policy_bundles`)
	if _, err := s.fetchPolicies(ctx); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("bad signature fetched: %v", err)
	}
}
