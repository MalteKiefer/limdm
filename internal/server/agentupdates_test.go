package server

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// The auto block counts install failures of the offered version since the
// last approval only, and a blocked pick falls back to the policy.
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
	db.Exec(ctx, `INSERT INTO agent_releases(version, published_at, sums, approved_at) VALUES ('1.1.0', now(), $1, now() - interval '30 days'),
		('1.2.0', now(), $1, now() - interval '30 days')`, sums)
	db.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('agent_updates', '{"auto":true,"delay_days":0,"spread_hours":0}')`)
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
	db.Exec(ctx, `UPDATE devices SET update_state='offered', update_version='1.1.0', update_at=now()`)
	// download failures and reports of a version never offered do not count
	report("d1", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "download x.deb: context deadline exceeded"})
	report("d2", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: `Get "https://mdm/api": EOF`})
	report("d3", api.UpdateResult{From: "1.0.0", To: "9.9.9", RolledBack: true})
	report("d4", api.UpdateResult{From: "1.0.0", To: "1.1.0", RolledBack: true})
	report("d5", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "dpkg failed"})
	if blocked() {
		t.Fatal("blocked by download failures or a version not offered")
	}
	report("d1", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "dpkg failed"})
	if !blocked() {
		t.Fatal("not blocked after three install failures")
	}
	// approving again starts the count over
	if err := s.releaseOp(ctx, session{Email: "admin@x"}, "1.1.0", "approve"); err != nil {
		t.Fatal(err)
	}
	db.Exec(ctx, `UPDATE devices SET update_state='offered', update_version='1.1.0', update_at=now() WHERE id='d2'`)
	report("d2", api.UpdateResult{From: "1.0.0", To: "1.1.0", Detail: "disk full"})
	if blocked() {
		t.Fatal("old failures counted after a new approval")
	}
	// a picked version blocked meanwhile: the pick is dropped, the policy offers the newest
	db.Exec(ctx, `UPDATE agent_releases SET blocked=true WHERE version='1.1.0'`)
	db.Exec(ctx, `UPDATE devices SET update_requested=true, update_target='1.1.0', update_state='' WHERE id='d3'`)
	var u *api.AgentUpdate
	tx(func(x *auditTx) (err error) { u, err = s.offerUpdate(ctx, x, "d3", "1.0.0"); return err })
	var target string
	db.QueryRow(ctx, `SELECT update_target FROM devices WHERE id='d3'`).Scan(&target)
	if u == nil || u.Version != "1.2.0" || target != "" {
		t.Fatalf("blocked pick: %+v target=%q", u, target)
	}
	// install.sh installs the newest approved version, without the GitHub API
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
