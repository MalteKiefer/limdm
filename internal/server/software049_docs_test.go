package server

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestUninstallSecretsOnlyInCatalog backs SECURITY.md (M2): the server serves
// secret params only for an app in the device's catalog, so once the app is
// unassigned the uninstall phase gets none and the agent skips the script.
func TestUninstallSecretsOnlyInCatalog(t *testing.T) {
	f := newSW049(t)
	f.device("dev2", 2, nil, `[]`)
	f.exec(`UPDATE devices SET agent_version='0.49.0', inventory='{"os_id":"ubuntu","os_like":"debian","arch":"x86_64","allow_scripts":true}' WHERE id='dev2'`)
	entry := fmt.Sprintf(`{"catalog_id":%d,"mode":"required"}`, f.cat2)
	src := `{"kind":"package","packages":{"debian":"vpn"},"uninstall":{"body":"#!/bin/sh\nvpn-logout\n"},"secrets":[{"name":"TOKEN","version":0}]}`
	code, out := f.sm(http.MethodPost, "/api/v1/software/installers", f.draft("vpn", src, entry, `,"secret_values":{"TOKEN":"s3cr3t-value"}`))
	if code != http.StatusAccepted {
		t.Fatalf("save: %d %s", code, out)
	}
	if code, out := f.t2(http.MethodPost, fmt.Sprintf("/api/v1/approvals/%d/approve", f.approvalID(out)), `{}`); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, out)
	}
	fetch := func() (api.SecretFetchResponse, error) {
		var r api.SecretFetchResponse
		err := pgx.BeginFunc(f.ctx, f.db, func(tx pgx.Tx) error {
			var err error
			r, err = f.s.deviceSecrets(f.ctx, tx, "dev2", api.SecretFetchRequest{App: "vpn", Phase: api.HookUninstall})
			return err
		})
		return r, err
	}
	if r, err := fetch(); err != nil || len(r.Secrets) != 1 {
		t.Fatalf("assigned: %v %+v", err, r)
	}
	f.exec(`DELETE FROM catalog_entries WHERE app='vpn'`)
	if r, err := fetch(); !errors.Is(err, errNoSecrets) || len(r.Secrets) != 0 {
		t.Fatalf("unassigned app got secrets for its uninstall script: %v %+v", err, r)
	}
}
