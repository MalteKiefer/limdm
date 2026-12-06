package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestStoredRootRiskNeedsApproval: a software manager taking the root risk
// out of a stored app waits for a second person, so it cannot strip the
// app and then remove it alone (hacker M2); an admin's change applies.
func TestStoredRootRiskNeedsApproval(t *testing.T) {
	f := newSW049(t)
	for _, slug := range []string{"risky", "risky2"} {
		f.exec(`INSERT INTO catalog_apps(slug, name, sources, tenant_id) VALUES ($1, $1, $2, 2)`, slug,
			`[{"kind":"script","install":{"body":"#!/bin/sh\ntrue\n"},"uninstall":{"body":"#!/bin/sh\nrm -rf /opt/x\n"}}]`)
		f.sign(slug)
	}
	plain := `{"kind":"flatpak","flatpak":"org.test.risky"}`
	if code, out := f.sm(http.MethodPut, "/api/v1/software/installers/risky", f.draft("risky", plain, "", "")); code != http.StatusAccepted {
		t.Fatalf("installer: %d %s", code, out)
	}
	if code, out := f.sm(http.MethodPut, "/api/v1/software/apps/risky2", `{"id":"risky2","name":"risky2","sources":[`+plain+`]}`); code != http.StatusAccepted {
		t.Fatalf("apps: %d %s", code, out)
	}
	if n := f.id(`SELECT count(*) FROM catalog_apps WHERE slug IN ('risky', 'risky2') AND sources @> '[{"kind":"script"}]'`); n != 2 {
		t.Fatal("root risk stripped without approval")
	}
	if code, out := f.t2(http.MethodPut, "/api/v1/software/installers/risky", f.draft("risky", plain, "", "")); code != http.StatusOK {
		t.Fatalf("admin: %d %s", code, out)
	}
}

// TestHookRunAuditTenant: a hook run is audited only for an app the device
// may run (its tenant's or a shared one), in the device's tenant; a guessed
// app of another tenant writes nothing and redacts nothing (hacker 4,
// security 2 and 4).
func TestHookRunAuditTenant(t *testing.T) {
	f := newSW049(t)
	f.device("dev2", 2, nil, `[]`)
	hook := `[{"kind":"package","packages":{"debian":"x"},"post":{"body":"#!/bin/sh\necho\n"},"params":{"URL":"https://tenant3.example"}}]`
	f.exec(`INSERT INTO catalog_apps(slug, name, sources, tenant_id, shared) VALUES ('other', 'Other', $1, 3, false), ('common', 'Common', $1, 1, true)`, hook)
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
		return storeScriptResults(f.ctx, tx, "dev2", api.CheckinRequest{ScriptResults: []api.ScriptResult{
			{Name: "other:post", Stdout: "https://tenant3.example"}, {Name: "nope:post"}, {Name: "common:post"}}})
	}); err != nil {
		t.Fatal(err)
	}
	if n := f.id(`SELECT count(*) FROM audit_log WHERE action='catalog.hook_run' AND target IN ('other', 'nope')`); n != 0 {
		t.Fatal("audited an app the device may not run")
	}
	var leaked bool
	_ = f.db.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM script_results WHERE stdout LIKE '%[redacted]%')`).Scan(&leaked)
	if leaked {
		t.Fatal("another tenant's param value confirmed by redaction")
	}
	var tenant *int64
	if err := f.db.QueryRow(f.ctx, `SELECT tenant_id FROM audit_log WHERE action='catalog.hook_run' AND target='common'`).Scan(&tenant); err != nil || tenant == nil || *tenant != 2 {
		t.Fatalf("shared app run: %v %v", err, tenant)
	}
}

// TestPreviewCounts: Targets counts the devices that get the app, the
// family matrix counts the fleet without entries too, and one old agent
// does not take a family off when another device of it can install
// (novice M2, M3, M6).
func TestPreviewCounts(t *testing.T) {
	f := newSW049(t)
	inv := func(id string, tenant int64, osID, agent string) {
		f.device(id, tenant, nil, `[]`)
		f.exec(`UPDATE devices SET agent_version=$2, inventory=$3 WHERE id=$1`, id, agent, fmt.Sprintf(`{"os_id":%q,"allow_scripts":true}`, osID))
	}
	inv("deb-new", 2, "debian", "0.49.0")
	inv("deb-old", 2, "debian", "0.46.0")
	inv("fed", 2, "fedora", "0.49.0")
	inv("deb-t3", 3, "debian", "0.49.0") // another tenant: never counted
	script := `{"kind":"script","install":{"body":"#!/bin/sh\ntrue\n"}}`
	preview := func(call func(method, path, body string) (int, string), body string) api.InstallerPreview {
		t.Helper()
		code, out := call(http.MethodPost, "/api/v1/software/installers/preview", body)
		var p api.InstallerPreview
		if code != http.StatusOK || json.Unmarshal([]byte(out), &p) != nil {
			t.Fatalf("preview: %d %s", code, out)
		}
		return p
	}
	fam := func(p api.InstallerPreview, name string) api.FamilyFit {
		for _, x := range p.Families {
			if x.Family == name {
				return x
			}
		}
		t.Fatalf("no family %s", name)
		return api.FamilyFit{}
	}
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"available"}`, f.cat2)
	p := preview(f.sm, f.draft("tool", script, entry, ""))
	if p.Targets != 2 || p.AgentTooOld != 1 {
		t.Fatalf("counts: %+v", p)
	}
	if d := fam(p, "debian"); !d.Offered || d.Devices != 2 {
		t.Fatalf("debian: %+v", d)
	}
	// a global admin's preview of a tenant 2 app counts tenant 2 only
	root := strings.Replace(f.draft("tool", script, entry, ""), `"name":"tool"`, `"name":"tool","tenant_id":2`, 1)
	if p := preview(f.root, root); p.Targets != 2 || fam(p, "debian").Devices != 2 {
		t.Fatalf("global preview: %+v", p)
	}
	// without entries: nothing reached, the fleet still counted
	p = preview(f.sm, f.draft("tool", script, "", ""))
	if p.Targets != 0 || p.AgentTooOld != 0 || fam(p, "debian").Devices != 2 || fam(p, "fedora").Devices != 1 || !fam(p, "debian").Offered {
		t.Fatalf("no entries: %+v", p)
	}
	// no debian device can take it any more
	f.exec(`UPDATE devices SET agent_version='0.46.0' WHERE id='deb-new'`)
	p = preview(f.sm, f.draft("tool", script, entry, ""))
	if d := fam(p, "debian"); d.Offered || d.Reason != api.FitAgentOld || p.Targets != 1 || p.AgentTooOld != 2 {
		t.Fatalf("old agents: %+v", p)
	}
}

// TestInstallStatesRedactInPlace: the errors of the inventory's app
// states are redacted in the slice the check in stores (hacker 5).
func TestInstallStatesRedactInPlace(t *testing.T) {
	f := newSW049(t)
	f.device("dev2", 2, nil, `[]`)
	f.exec(`INSERT INTO catalog_apps(slug, name, sources, tenant_id) VALUES ('vpn', 'VPN', $1, 2)`,
		`[{"kind":"package","packages":{"debian":"vpn"},"post":{"body":"#!/bin/sh\necho\n"},"params":{"URL":"https://intra.example"}}]`)
	apps := []api.AppState{{ID: "vpn", Phase: api.HookPost, Failures: 1, Error: "curl https://intra.example failed"}}
	if err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error { return recordInstallStates(f.ctx, tx, "dev2", apps) }); err != nil {
		t.Fatal(err)
	}
	if apps[0].Error != "curl [redacted] failed" {
		t.Fatalf("error %q", apps[0].Error)
	}
}

// TestGunzipLimit: the package parsers stop unpacking at gunzipLimit, so
// a member after a gzip bomb is never read (hacker 6).
func TestGunzipLimit(t *testing.T) {
	bomb := func(name, body string) []byte {
		var b bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		tw := tar.NewWriter(zw)
		_ = tw.WriteHeader(&tar.Header{Name: "pad", Mode: 0o644, Size: gunzipLimit})
		_, _ = io.CopyN(tw, zeros{}, gunzipLimit)
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
		_ = tw.Close()
		_ = zw.Close()
		return b.Bytes()
	}
	if m, err := parseAPK(bytes.NewReader(bomb(".PKGINFO", "pkgname = x\n"))); err == nil || m.Checked {
		t.Fatalf("apk read past the limit: %+v", m)
	}
	if m, err := debControl(bytes.NewReader(bomb("./control", "Package: x\n"))); err == nil || m.PkgName != "" {
		t.Fatalf("deb read past the limit: %+v", m)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestSingleAdminRiskNoToken: an API token never accepts the single admin
// risk, also a global admin token (security 6).
func TestSingleAdminRiskNoToken(t *testing.T) {
	f := newSW049(t)
	rec := apiServe(f.s.apiSingleAdminRiskSave, "PUT /api/v1/tenants/{id}/single-admin-risk", "/api/v1/tenants/2/single-admin-risk",
		`{"accepted":true,"reason":"one admin"}`, apiCaller{ID: 1, Name: "ci", Role: api.RoleAdmin})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	if n := f.id(`SELECT count(*) FROM tenants WHERE single_admin_risk`); n != 0 {
		t.Fatal("accepted by a token")
	}
	if code, out := f.root(http.MethodPut, "/api/v1/tenants/2/single-admin-risk", `{"accepted":true,"reason":"one admin"}`); code != http.StatusOK {
		t.Fatalf("admin: %d %s", code, out)
	}
}
