package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// An OIDC email must be a plain address: "local:<name>" would sign in as
// the local account.
func TestRoleForRefusesLocalNames(t *testing.T) {
	s := &Server{}
	s.rt.Store(&runtimeState{})
	for _, email := range []string{"local:admin", "local:a@b.test", "nobody", "Bob <bob@b.test>"} {
		if role := s.roleFor(context.Background(), email, true, "", nil); role != "" {
			t.Fatalf("%q signed in as %q", email, role)
		}
	}
}

// Account guards: env seeding follows the environment again, a reset revokes
// recovery codes, group derived admins do not count for the last admin
// guard, and a tenant admin cannot decide a request about a global account.
func TestAccountGuards(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	s.cfg.MultiTenant = true
	ctx := context.Background()

	s.cfg.Admins = []string{"bogus"}
	if err := s.seedConsoleUsers(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO console_users(email, role, from_env, disabled) VALUES ('alice@corp.test','auditor',true,true)`); err != nil {
		t.Fatal(err)
	}
	s.cfg.Admins = []string{"alice@corp.test"}
	if err := s.seedConsoleUsers(ctx); err != nil {
		t.Fatal(err)
	}
	var role string
	var disabled bool
	if err := db.QueryRow(ctx, `SELECT role, disabled FROM console_users WHERE email='alice@corp.test'`).Scan(&role, &disabled); err != nil || role != "admin" || disabled {
		t.Fatalf("listed again: %s disabled=%v %v", role, disabled, err)
	}

	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := localAdd(ctx, tx, [][]byte{bytes.Repeat([]byte{7}, 32)}, "ops", "admin", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO local_recovery_codes(name, hash) VALUES ('ops', 'h')`); err != nil {
		t.Fatal(err)
	}
	if _, err := localReset(ctx, tx, [][]byte{bytes.Repeat([]byte{7}, 32)}, "ops", ""); err != nil {
		t.Fatal(err)
	}
	var codes int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM local_recovery_codes WHERE name='ops'`).Scan(&codes); err != nil || codes != 0 {
		t.Fatalf("recovery codes after reset: %d %v", codes, err)
	}
	// alice and ops are admins; a group derived admin does not count
	if _, err := tx.Exec(ctx, `INSERT INTO console_users(email, role, from_group) VALUES ('g@corp.test','admin',true)`); err != nil {
		t.Fatal(err)
	}
	if n, err := enabledAdminsExcept(ctx, tx, "local:ops"); err != nil || n != 1 {
		t.Fatalf("admins besides ops: %d %v", n, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, FourEyes: true}})
	root := session{Email: "alice@corp.test", Role: "admin", Super: true}
	_, id, err := s.resetUser(ctx, root, "local:ops", "")
	if err != nil || id == 0 {
		t.Fatalf("reset request: %d %v", id, err)
	}
	tenantAdmin := session{Email: "t1@corp.test", Role: "admin", Tenant: 1}
	// a request about a global account belongs to no tenant: a tenant admin
	// neither sees nor decides it
	if _, _, err := s.decideApproval(ctx, tenantAdmin, id, "approve", ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("tenant admin decided a global reset: %v", err)
	}
	_, id, err = s.addUser(ctx, root, userAddition{Kind: "local", Login: "ops2", Role: "admin"}, "")
	if err != nil || id == 0 {
		t.Fatalf("add request: %d %v", id, err)
	}
	if _, _, err := s.decideApproval(ctx, tenantAdmin, id, "approve", ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("tenant admin decided a global addition: %v", err)
	}
	if _, _, err := s.resetUser(ctx, root, "local:ops", strings.Repeat("x", 501)); err == nil {
		t.Fatal("long reason accepted")
	} else if st, _ := errStatus(err); st != 422 {
		t.Fatalf("long reason: status %d", st)
	}
}
