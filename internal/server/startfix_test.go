package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// H-1: a trailing slash is cleaned, a relative CA directory refused.
// N-1: a broken recipient pin stops the start.
func TestConfigCADirAndPin(t *testing.T) {
	for k, v := range map[string]string{"LIMDM_DATABASE_URL": "postgres://x/y", "LIMDM_PUBLIC_URL": "https://mdm.test", "LIMDM_AGENT_URL": "https://mdm.test:8444",
		"LIMDM_SESSION_KEY": strings.Repeat("ab", 32), "LIMDM_LOCAL_LOGIN": "true", "LIMDM_BACKUP_RECIPIENTS": ""} {
		t.Setenv(k, v)
	}
	setWGEnv(t, map[string]string{})
	t.Setenv("LIMDM_CA_DIR", "/var/lib/limdm-server/ca/")
	if c, err := ConfigFromEnv(); err != nil || c.CADir != "/var/lib/limdm-server/ca" {
		t.Fatalf("trailing slash: %q %v", c.CADir, err)
	}
	t.Setenv("LIMDM_CA_DIR", "ca")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("relative CA directory: %v", err)
	}
	t.Setenv("LIMDM_CA_DIR", "")
	t.Setenv("LIMDM_BACKUP_RECIPIENTS", "age1typo")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "LIMDM_BACKUP_RECIPIENTS") {
		t.Fatalf("broken pin: %v", err)
	}
}

// M-5: after the guard the schema.sql of 0.46 and older (no
// limdm.restore_guard) rolls back, this one migrates, tenants still work.
func TestGuardOldBinaries(t *testing.T) {
	db := loadTestDB(t, 4)
	ctx := context.Background()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := guardOldBinaries(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, err := schemaCurrent(ctx, db); err != nil || ok {
		t.Fatalf("schema_applied kept: %v %v", ok, err)
	}
	old := strings.Replace(schema, "SELECT set_config('limdm.restore_guard', 'v1', true);", "", 1)
	if old == schema {
		t.Fatal("schema.sql does not set limdm.restore_guard")
	}
	if _, err := db.Exec(ctx, old); err == nil || !strings.Contains(err.Error(), "restored by a newer limdm-server") {
		t.Fatalf("old schema.sql: %v", err)
	}
	if err := migrate(ctx, db); err != nil {
		t.Fatalf("this version: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO tenants(name) VALUES ('second')`); err != nil {
		t.Fatalf("new tenant: %v", err)
	}
}

// L-4: on a file system without hard links an exclusive write still
// creates the key once.
func TestWriteFileSyncNoHardLinks(t *testing.T) {
	defer func(f func(string, string) error) { linkFile = f }(linkFile)
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	dir := t.TempDir()
	p := filepath.Join(dir, "k.key")
	if err := writeFileSync(p, []byte("one"), 0o600, true); err != nil {
		t.Fatal(err)
	}
	if err := writeFileSync(p, []byte("two"), 0o600, true); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second exclusive write: %v", err)
	}
	fi, err := os.Stat(p)
	if b, _ := os.ReadFile(p); err != nil || string(b) != "one" || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key: %q %v", b, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("staged files left: %v", ents)
	}
}

// L-22: resume and key rotation refuse an unfinished restore.
func TestIncompleteRestoreRefusesCLI(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	s.kr.cli = true
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO restore_state(one, backup_name, backup_at, restored_at, window_until, outbound_paused, incomplete)
		VALUES (true, 'b', now(), now(), now(), true, true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResumeOutbound(ctx, "admin@x"); err == nil || !strings.Contains(err.Error(), "restore -force") {
		t.Fatalf("resume: %v", err)
	}
	if _, err := s.RotateKey(ctx, "admin@x", kindSession, ""); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := s.FinishKey(ctx, "admin@x", kindSession, false); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("finish: %v", err)
	}
}

// L-5: an endpoint change is audited with both values. L-7: on a restored
// host the strand error asks for the backup's settings, not LIMDM_WG_FORCE.
func TestWGRestoreHints(t *testing.T) {
	ctx := context.Background()
	s, _ := wgTestServer(t, nil)
	if _, err := s.checkWGState(ctx); err != nil || s.recordWGState(ctx) != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO wg_peers(kind, public_key, address, device_id) VALUES ('device', $1, '10.88.0.9/32', 'd1')`, newWGKey().String()); err != nil {
		t.Fatal(err)
	}
	s.cfg.WG.Endpoint = "203.0.113.9:51820"
	if _, err := s.checkWGState(ctx); err != nil {
		t.Fatal(err)
	}
	var detail string
	if err := s.db.QueryRow(ctx, `SELECT detail FROM audit_log WHERE action = 'wg.endpoint_change'`).Scan(&detail); err != nil ||
		!strings.Contains(detail, "was vpn.example:51820, now 203.0.113.9:51820") {
		t.Fatalf("endpoint change audit: %q %v", detail, err)
	}
	s.cfg.WG.Endpoint = "vpn.example:51820"
	if _, err := s.db.Exec(ctx, `INSERT INTO restore_state(one, backup_name, backup_at, restored_at, window_until, outbound_paused)
		VALUES (true, 'b', now(), now(), now(), true)`); err != nil {
		t.Fatal(err)
	}
	s.cfg.WG.Pool, s.cfg.WG.Hub = netip.MustParsePrefix("10.77.0.0/16"), netip.MustParseAddr("10.77.0.1")
	if _, err := s.checkWGState(ctx); err == nil || !strings.Contains(err.Error(), "This database was restored") {
		t.Fatalf("restored host, other pool: %v", err)
	}
}

// N-4: the state tmp directory next to the CA directory is swept too.
func TestSweepTemps(t *testing.T) {
	base := t.TempDir()
	stale := filepath.Join(base, "tmp", "limdm-restore-test-1")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(stale, old, old)
	sweepTemps(filepath.Join(base, "ca"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale staging left: %v", err)
	}
}
