package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeFileSync: exclusive creation refuses an existing file, a plain write
// replaces it; the mode is set and no staged file stays behind.
func TestWriteFileSync(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k.key")
	if err := writeFileSync(p, []byte("one"), 0o600, true); err != nil {
		t.Fatal(err)
	}
	if err := writeFileSync(p, []byte("two"), 0o600, true); !errors.Is(err, os.ErrExist) {
		t.Fatalf("exclusive write over an existing key: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "one" {
		t.Fatalf("existing key changed: %q", b)
	}
	if err := writeFileSync(p, []byte("three"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if b, _ := os.ReadFile(p); err != nil || string(b) != "three" || fi.Mode().Perm() != 0o644 {
		t.Fatalf("replaced file: %q %v", b, fi.Mode())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("staged files left: %v", ents)
	}
}

// sweepTemp removes only old entries of ours.
func TestSweepTemp(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	for _, n := range []string{"limdm-backup-ca-1", "limdm-table-2", "limdm-new", "other-old"} {
		if err := os.MkdirAll(filepath.Join(dir, n, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if n != "limdm-new" {
			_ = os.Chtimes(filepath.Join(dir, n), old, old)
		}
	}
	sweepTemp(dir, 24*time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var left []string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		left = append(left, e.Name())
	}
	if strings.Join(left, ",") != "limdm-new,other-old" {
		t.Fatalf("after the sweep: %v", left)
	}
}

// C-10: a database of an existing installation with an empty CA directory
// is refused before any key is created.
func TestStartRefusesLostCA(t *testing.T) {
	db := loadTestDB(t, 4)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	prevKey, prevFrom, prevKeys, prevCur, prevItem, prevItemPrev := auditKey, auditKeyedFrom, auditKeys, auditKeyCur, itemKey, itemPrevKey
	t.Cleanup(func() {
		auditKey, auditKeyedFrom, auditKeys, auditKeyCur, itemKey, itemPrevKey = prevKey, prevFrom, prevKeys, prevCur, prevItem, prevItemPrev
	})
	cfg := Config{CADir: t.TempDir(), SessionKey: bytes.Repeat([]byte{4}, 32)}
	if _, err := openCore(ctx, cfg, log, db); err != nil {
		t.Fatalf("first start: %v", err)
	}
	empty := filepath.Join(t.TempDir(), "ca")
	cfg.CADir = empty
	if _, err := openCore(ctx, cfg, log, db); err == nil || !strings.Contains(err.Error(), "holds no device CA") {
		t.Fatalf("start with an empty CA directory: %v", err)
	}
	if _, err := os.Stat(empty); !os.IsNotExist(err) {
		t.Fatal("keys created for a database that has some")
	}
}

// C-04: after a restore the outbound loops wait, the log archive neither
// uploads nor prunes, the CLI notifies nobody; a resume is audited and
// lets them run. C-01: an unfinished restore stops the start.
func TestOutboundPausedAfterRestore(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	ctx := context.Background()
	if p, inc, err := restoreFlags(ctx, db); err != nil || p || inc {
		t.Fatalf("no restore: %v %v %v", p, inc, err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO restore_state(one, backup_name, backup_at, restored_at, window_until, outbound_paused)
		VALUES (true, 'b', now(), now(), now(), true)`); err != nil {
		t.Fatal(err)
	}
	defer func(d time.Duration) { leaderRetry = d }(leaderRetry)
	leaderRetry = 20 * time.Millisecond
	run := func(name string) bool {
		var ran atomic.Bool
		bctx, stop := context.WithTimeout(ctx, 200*time.Millisecond)
		defer stop()
		s.background(bctx, name, func(context.Context) { ran.Store(true) }, true)
		return ran.Load()
	}
	if run("reports") {
		t.Fatal("outbound loop ran while paused")
	}
	if !run("history") {
		t.Fatal("other loops must keep running")
	}
	if err := s.archiveLogs(ctx, LogSettings{}, time.Now()); !errors.Is(err, errOutboundPaused) {
		t.Fatalf("log archive while paused: %v", err)
	}
	if err := s.pruneLogArchives(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ResumeOutbound(ctx, "admin@x"); err != nil || !ok {
		t.Fatalf("resume: %v %v", ok, err)
	}
	if ok, err := s.ResumeOutbound(ctx, "admin@x"); err != nil || ok {
		t.Fatalf("second resume: %v %v", ok, err)
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'backup.resume_outbound' AND actor = 'admin@x'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("resume audited %d times: %v", n, err)
	}
	if !run("reports") {
		t.Fatal("reports loop did not run after the resume")
	}

	if _, err := db.Exec(ctx, `UPDATE restore_state SET incomplete = true`); err != nil {
		t.Fatal(err)
	}
	cfg := Config{DatabaseURL: os.Getenv("LIMDM_TEST_DATABASE_URL"), DBMaxConns: 4, CADir: t.TempDir()}
	if _, err := New(ctx, cfg, s.log); err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("start after an unfinished restore: %v", err)
	}
}

// C-06: finishing a session key rotation names the archives that still
// need the old key and asks for a new backup.
func TestFinishSessionNamesArchives(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	s.kr.cli = true
	ctx := context.Background()
	s.cfg.OldSessionKeys = [][]byte{bytes.Repeat([]byte{8}, 32)}
	if _, err := db.Exec(ctx, `INSERT INTO backups(name, status) VALUES ('a', 'ok'), ('b', 'ok'), ('c', 'failed')`); err != nil {
		t.Fatal(err)
	}
	msg, err := s.FinishKey(ctx, "admin@x", kindSession, false)
	if err != nil || !strings.Contains(msg, "2 retained backup archives need an old session key (a, b)") || !strings.Contains(msg, "backup create") {
		t.Fatalf("finish: %q %v", msg, err)
	}
}

// C-24: a changed endpoint with device tunnels is logged.
func TestWGEndpointChangeWarns(t *testing.T) {
	ctx := context.Background()
	s, _ := wgTestServer(t, nil)
	if _, err := s.checkWGState(ctx); err != nil || s.recordWGState(ctx) != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO wg_peers(kind, public_key, address, device_id) VALUES ('device', $1, '10.88.0.9/32', 'd1')`, newWGKey().String()); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	s.log = slog.New(slog.NewTextHandler(&buf, nil))
	s.cfg.WG.Endpoint = "203.0.113.9:51820"
	if _, err := s.checkWGState(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "LIMDM_WG_ENDPOINT changed") {
		t.Fatalf("no warning: %s", buf.String())
	}
}

// L-11: a recorded release missing in the release directory and older than
// the listed ones is fetched by its tag.
func TestMissingReleaseFetchedByTag(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO agent_releases(version, published_at, sums) VALUES ('1.0.0', now() - interval '1 year', ''), ('1.1.0', now(), '')`); err != nil {
		t.Fatal(err)
	}
	s.cfg.ReleaseRepo, s.cfg.ReleaseDir = "o/r", t.TempDir()
	if err := os.MkdirAll(filepath.Join(s.cfg.ReleaseDir, "1.1.0"), 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(s.cfg.ReleaseDir, "1.1.0", releaseComplete), nil, 0o600)
	old := releaseClient
	t.Cleanup(func() { releaseClient = old })
	var paths []string
	releaseClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		body := `[]`
		if r.URL.Path == "/repos/o/r/releases/tags/v1.0.0" {
			body = `{"tag_name":"v1.0.0"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
	// the release has no assets: the fetch fails for the missing checksums
	if _, err := s.fetchReleases(ctx); err == nil || !strings.Contains(err.Error(), "1.0.0") {
		t.Fatalf("missing release: %v", err)
	}
	if strings.Join(paths, " ") != "/repos/o/r/releases /repos/o/r/releases/tags/v1.0.0" {
		t.Fatalf("requests: %v", paths)
	}
}
