package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// The auto block counts install failures of the offered version only, and a
// blocked pick falls back to the newest release.
func TestAgentUpdateBlock(t *testing.T) {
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
	s := &Server{db: db, cmdKey: testCmdKey, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, id := range []string{"d1", "d2", "d3", "d4", "d5"} {
		if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ($1, $1, now(), $1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	sums := strings.Repeat("a", 64) + "  " + api.PackageName("1.1.0", "amd64", "deb") + "\n"
	db.Exec(ctx, `INSERT INTO agent_releases(version, published_at, fetched_at, sums, sums_sig) VALUES ('1.1.0', now(), now() - interval '30 days', $1, 'sig'),
		('1.2.0', now(), now() - interval '30 days', $1, 'sig')`, sums)
	tx := func(f func(tx *auditTx) error) {
		t.Helper()
		x := &auditTx{Tx: mustBegin(t, db)}
		defer x.Rollback(ctx)
		if err := f(x); err != nil {
			t.Fatal(err)
		}
		if err := x.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	report := func(id string, res api.UpdateResult) {
		t.Helper()
		tx(func(x *auditTx) error { return s.recordUpdateResult(ctx, x, id, &res) })
	}
	blocked := func() bool {
		var b bool
		db.QueryRow(ctx, `SELECT blocked FROM agent_releases WHERE version='1.1.0'`).Scan(&b)
		return b
	}
	db.Exec(ctx, `UPDATE devices SET update_state='offered', update_version='1.1.0', update_at=now(), enrolled_at=now() - interval '60 days'`)
	// devices enrolled after the release (a leaked token) report what they like: they do not count
	db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname, update_state, update_version)
		VALUES ('n1', 'n1', now(), 'n1', 'offered', '1.1.0'), ('n2', 'n2', now(), 'n2', 'offered', '1.1.0'), ('n3', 'n3', now(), 'n3', 'offered', '1.1.0')`)
	for _, id := range []string{"n1", "n2", "n3"} {
		report(id, api.UpdateResult{From: "1.0.0", To: "1.1.0", RolledBack: true})
	}
	if blocked() {
		t.Fatal("blocked by devices enrolled after the release")
	}
	// download failures and reports of a version never offered do not count
	report("d1", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "download x.deb: context deadline exceeded"})
	report("d2", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: `Get "https://mdm/api": EOF`})
	report("d3", api.UpdateResult{From: "1.0.0", To: "9.9.9", RolledBack: true})
	report("d4", api.UpdateResult{From: "1.0.0", To: "1.1.0", RolledBack: true})
	report("d5", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "dpkg failed"})
	// an install that never ran (package manager lock, missing dependency) is retried, not counted
	report("d2", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "package installation did not complete"})
	if blocked() {
		t.Fatal("blocked by download or install failures or a version not offered")
	}
	report("d1", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "dpkg failed"})
	if !blocked() {
		t.Fatal("not blocked after three install failures")
	}
	// a picked version blocked meanwhile: the pick is dropped, the newest release is offered
	db.Exec(ctx, `UPDATE devices SET update_requested=true, update_target='1.1.0', update_state='' WHERE id='d3'`)
	var u *api.AgentUpdate
	tx(func(x *auditTx) (err error) { u, err = s.offerUpdate(ctx, x, "d3", "1.0.0"); return err })
	var target string
	db.QueryRow(ctx, `SELECT update_target FROM devices WHERE id='d3'`).Scan(&target)
	if u == nil || u.Version != "1.2.0" || target != "" {
		t.Fatalf("blocked pick: %+v target=%q", u, target)
	}
	// install.sh installs the newest unblocked version, without the GitHub API
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.ca, s.cfg = ca, Config{ReleaseRepo: "o/r", PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", ReleaseKey: strings.Repeat("ab", 32)}
	db.Exec(ctx, `UPDATE agent_releases SET blocked=false WHERE version='1.1.0'`)
	db.Exec(ctx, `UPDATE agent_releases SET blocked=true WHERE version='1.2.0'`)
	s.forgetRollout()
	w := httptest.NewRecorder()
	s.installScript(w, httptest.NewRequest("GET", "/install.sh", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "VERSION='1.1.0'") {
		t.Fatalf("install.sh version: %d", w.Code)
	}

	// passwords of open commands do not outlive a retired or silent device
	db.Exec(ctx, `INSERT INTO commands(device_id, type, payload, created_by, created_at) VALUES
		('d5', 'user_password', '{"password":"s3cret"}', 'admin', now()),
		('d4', 'user_password', '{"password":"s3cret"}', 'admin', now() - interval '8 days'),
		('d3', 'user_password', '{"password":"s3cret"}', 'admin', now())`)
	if err := s.retireDevice(ctx, "admin@x", "d5"); err != nil {
		t.Fatal(err)
	}
	if err := expireCommands(ctx, db, ""); err != nil { // the hourly prune
		t.Fatal(err)
	}
	var open, secrets int
	db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE payload LIKE '%s3cret%') FROM commands`).Scan(&open, &secrets)
	if open != 1 || secrets != 1 {
		t.Fatalf("open=%d secrets=%d, want only the fresh command of d3", open, secrets)
	}
}

// Every fetched release is available without approval: a device gets the
// newest one once its offset in the rollout window has passed, at once when
// an admin requests the update; a blocked release is skipped and a device on
// the newest version gets nothing.
func TestAgentUpdateAutomatic(t *testing.T) {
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
	s := &Server{db: db, cmdKey: testCmdKey, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1', 'd1', now(), 'd1')`); err != nil {
		t.Fatal(err)
	}
	sums := strings.Repeat("a", 64) + "  " + api.PackageName("2.0.0", "amd64", "deb") + "\n"
	// fetched just now: d1's offset in the window has not passed yet
	off := rolloutOffset("d1", "2.0.0", rolloutWindow)
	if _, err := db.Exec(ctx, `INSERT INTO agent_releases(version, published_at, fetched_at, sums, sums_sig) VALUES ('2.0.0', now(), now() - make_interval(secs => $2), $1, 'sig')`,
		sums, (off - time.Minute).Seconds()); err != nil {
		t.Fatal(err)
	}
	due := func(running string) string {
		t.Helper()
		s.forgetRollout() // the test changes releases in the database directly
		r, _, err := s.dueUpdate(ctx, db, "d1", running)
		if err != nil {
			t.Fatal(err)
		}
		if r == nil {
			return ""
		}
		return r.Version
	}
	if off > time.Minute && due("1.0.0") != "" {
		t.Fatal("offered before the device's offset")
	}
	// agents never downgrade: a pick that is not newer is refused, not dropped silently
	db.Exec(ctx, `UPDATE devices SET agent_version='2.0.0'`)
	var ue *userError
	if err := s.requestAgentUpdate(ctx, "admin@x", "d1", "2.0.0"); !errors.As(err, &ue) {
		t.Fatalf("pick of the running version: %v", err)
	}
	db.Exec(ctx, `UPDATE devices SET agent_version='1.0.0'`)
	if err := s.requestAgentUpdate(ctx, "admin@x", "d1", ""); err != nil {
		t.Fatal(err)
	}
	if v := due("1.0.0"); v != "2.0.0" {
		t.Fatalf("requested update: %q, want 2.0.0 at once", v)
	}
	db.Exec(ctx, `UPDATE devices SET update_requested=false`)
	db.Exec(ctx, `UPDATE agent_releases SET fetched_at = now() - make_interval(secs => $1)`, (off + time.Minute).Seconds())
	if v := due("1.0.0"); v != "2.0.0" {
		t.Fatalf("after the offset: %q, want the unapproved 2.0.0", v)
	}
	if v := due("2.0.0"); v != "" {
		t.Fatalf("device on the newest version got %q", v)
	}
	// a request on a current device ends at once, not with the next release
	db.Exec(ctx, `UPDATE devices SET update_requested=true`)
	if _, clear, err := s.dueUpdate(ctx, db, "d1", "2.0.0"); err != nil || !clear {
		t.Fatalf("request on a current device kept: %v", err)
	}
	db.Exec(ctx, `UPDATE devices SET update_requested=false`)
	// not rolled out before its signature is in place
	db.Exec(ctx, `UPDATE agent_releases SET sums_sig=''`)
	if v := due("1.0.0"); v != "" {
		t.Fatalf("unsigned release offered: %q", v)
	}
	db.Exec(ctx, `UPDATE agent_releases SET sums_sig='sig'`)
	db.Exec(ctx, `UPDATE agent_releases SET blocked=true`)
	if v := due("1.0.0"); v != "" {
		t.Fatalf("blocked release offered: %q", v)
	}
	// the console links to the outdated devices with agent:<newest
	db.Exec(ctx, `UPDATE devices SET agent_version='1.0.0-dirty'`)
	for f, want := range map[string]int{"agent:<2.0.0": 1, "agent:<1.0.0": 0, "agent:1.0.0-dirty": 1} {
		w, err := parseDeviceFilter(f, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM devices d WHERE `+w.sql(), w.args...).Scan(&n); err != nil || n != want {
			t.Fatalf("%s: %d devices, want %d (%v)", f, n, want, err)
		}
	}
}

// A release whose signature does not verify is stored without one, and a
// package the sums list but the release lacks keeps it incomplete.
func TestReleaseImportChecks(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := &Server{cfg: Config{ReleaseKey: hex.EncodeToString(pub)}}
	sums := strings.Repeat("a", 64) + "  " + api.PackageName("1.0.0", "amd64", "deb") + "\n" +
		strings.Repeat("b", 64) + "  " + api.PackageName("1.0.0", "arm64", "apk") + "\n"
	if sig := api.SignSums(priv, sums); s.releaseSig(sums, []byte(sig+"\n")) != sig {
		t.Fatal("valid signature dropped")
	}
	if s.releaseSig(sums+"x", []byte(api.SignSums(priv, sums))) != "" {
		t.Fatal("invalid signature kept")
	}
	got := missingPackages(sums, "1.0.0", map[string]string{api.PackageName("1.0.0", "amd64", "deb"): "https://x"})
	if len(got) != 1 || got[0] != api.PackageName("1.0.0", "arm64", "apk") {
		t.Fatalf("missing: %v", got)
	}
}

// L-12: a recorded release fetched again (after a restore) checks its
// packages against the recorded sums, not against sums the release
// carries now; the release's SHA256SUMS is not even read.
func TestRefetchUsesRecordedSums(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	ctx := context.Background()
	s.cfg.ReleaseDir = t.TempDir()
	pkg := api.PackageName("1.0.0", "amd64", "deb")
	good := []byte("signed package")
	recorded := fmt.Sprintf("%x  %s\n", sha256.Sum256(good), pkg)
	if _, err := db.Exec(ctx, `INSERT INTO agent_releases(version, published_at, sums, sums_sig) VALUES ('1.0.0', now(), $1, 'sig')`, recorded); err != nil {
		t.Fatal(err)
	}
	serve := []byte("replaced package")
	var paths []string
	old := releaseClient
	t.Cleanup(func() { releaseClient = old })
	releaseClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		body := serve
		if strings.HasSuffix(r.URL.Path, "SHA256SUMS") {
			body = []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(serve), pkg))
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	})}
	var rel ghRelease
	json.Unmarshal([]byte(`{"assets":[{"name":"limdm_1.0.0_SHA256SUMS","browser_download_url":"https://gh.test/limdm_1.0.0_SHA256SUMS"},
		{"name":"`+pkg+`","browser_download_url":"https://gh.test/`+pkg+`"}]}`), &rel)
	if err := s.fetchRelease(ctx, "1.0.0", rel); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("replaced package: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.cfg.ReleaseDir, "1.0.0", pkg)); !os.IsNotExist(err) {
		t.Fatalf("replaced package kept: %v", err)
	}
	serve = good
	if err := s.fetchRelease(ctx, "1.0.0", rel); err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if strings.HasSuffix(p, "SHA256SUMS") {
			t.Fatalf("release sums read: %v", paths)
		}
	}
}
