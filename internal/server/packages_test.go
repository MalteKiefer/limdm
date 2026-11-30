package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// A library item may reference only approved uploads of its own tenant,
// with the uploaded kind and size.
func TestArtifactRefs(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	db.Exec(ctx, `INSERT INTO tenants(id, name) VALUES (2, 'other')`)
	ok, pending := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if _, err := db.Exec(ctx, `INSERT INTO artifacts(tenant_id, sha256, name, kind, filename, size, store, uploaded_by, approved_by) VALUES
		(1, $1, 'vpn', 'deb', 'vpn.deb', 10, 'local', 'a', 'a'), (1, $2, 'tool', 'rpm', 't.rpm', 5, 'local', 'a', NULL)`, ok, pending); err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db}
	item := func(sha, kind string, size int64) *api.LibraryItem {
		p, _ := json.Marshal(api.Artifacts{Artifacts: []api.Artifact{{SHA256: sha, Name: "x", Kind: kind, Size: size}}})
		return &api.LibraryItem{Type: api.TypeArtifacts, Name: "pkg", Payload: p}
	}
	if err := checkArtifactRefs(ctx, s.db, item(ok, "deb", 10)); err != nil {
		t.Fatal(err)
	}
	for _, it := range []*api.LibraryItem{item(pending, "rpm", 5), item(ok, "deb", 11), item(ok, "rpm", 10)} {
		if checkArtifactRefs(ctx, s.db, it) == nil {
			t.Fatalf("accepted %s", it.Payload)
		}
	}
	if checkArtifactRefs(withTenant(ctx, 2), s.db, item(ok, "deb", 10)) == nil {
		t.Fatal("another tenant's item may reference a default tenant upload")
	}
	// approvals and rollbacks write through writeItem: an upload deleted
	// meanwhile is refused there too
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := writeItem(ctx, tx, "a", "save", item(strings.Repeat("c", 64), "deb", 10), false); err == nil {
		t.Fatal("writeItem stored an item referencing a missing upload")
	}
}

// An upload whose approval expires (or is rejected) goes with its file:
// no quota used, the corrected upload is no duplicate.
func TestUnapprovedUploadDropped(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LIMDM_ARTIFACT_DIR", t.TempDir())
	sha := strings.Repeat("d", 64)
	s := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	st, _, _ := s.packageStore(ctx)
	src := filepath.Join(t.TempDir(), "f")
	os.WriteFile(src, []byte("#!/bin/sh\n"), 0o600)
	if err := st.Put(ctx, artifactObject(1, sha), src); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO artifacts(tenant_id, sha256, name, kind, filename, size, store, uploaded_by) VALUES (1, $1, 'tool', 'script', 't.sh', 10, 'local', 'a')`, sha); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO approvals(action, target, payload, requested_by, expires_at) VALUES ('artifact.upload', $1, '{"tenant": 1}', 'a', now() - interval '1 minute')`, sha); err != nil {
		t.Fatal(err)
	}
	if err := s.expireApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	db.QueryRow(ctx, `SELECT count(*) FROM artifacts`).Scan(&n)
	if _, err := os.Stat(filepath.Join(artifactDir(), filepath.FromSlash(artifactObject(1, sha)))); n != 0 || err == nil {
		t.Fatalf("expired upload kept: %d rows, file err %v", n, err)
	}
}
