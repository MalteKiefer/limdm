package server

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// A check in resent after its answer was lost stores its events and
// recurring script results once; new items next to them still count.
func TestDropReplayed(t *testing.T) {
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
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1', 's', now(), 'pc1')`); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	run := func(req api.CheckinRequest) api.CheckinRequest {
		t.Helper()
		tx := mustBegin(t, db)
		defer tx.Rollback(ctx)
		if err := dropReplayed(ctx, tx, "d1", &req); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return req
	}
	first := api.CheckinRequest{Events: []string{"2026-01-02T03:04:05Z a", "2026-01-02T03:04:05Z tamper: b"},
		ScriptResults: []api.ScriptResult{{Name: "r", Start: at, End: at}}}
	if got := run(first); len(got.Events) != 2 || len(got.ScriptResults) != 1 {
		t.Fatalf("first delivery: %+v", got)
	}
	again := first
	again.Events = append(slices.Clone(first.Events), "2026-01-02T03:04:06Z c")
	if got := run(again); !slices.Equal(got.Events, []string{"2026-01-02T03:04:06Z c"}) || len(got.ScriptResults) != 0 {
		t.Fatalf("replay: %+v", got)
	}
	if got := sentResults([]api.CommandResult{{ID: 1}, {ID: 2}}, map[int64]bool{2: true}); len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("results of finished commands: %+v", got)
	}
}
