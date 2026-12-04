package server

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
)

// TestAuditEntryTenant checks where audit entries land: the request's
// tenant, the tenant a global request names with withAuditTenant, the
// device's tenant, the acting account's tenant, else global.
func TestAuditEntryTenant(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db := resetDB(t, dsn)
	s := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, q := range []string{
		`INSERT INTO tenants(id, name) VALUES (2, 'a'), (3, 'b')`,
		`INSERT INTO console_users(email, role, tenant_id) VALUES ('a@a.test', 'admin', 2), ('root@msp.test', 'admin', NULL)`,
		`INSERT INTO local_admins(name, role, password_hash, totp_secret, tenant_id) VALUES ('bob', 'helpdesk', 'x', 'x', 3)`,
		`INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id) VALUES ('devb', 'b1', now() + interval '1 year', 'h', 3)`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		ctx                   context.Context
		actor, action, target string
		want                  string
	}{
		{ctx, "a@a.test", "login", "", "2"},                                         // tenant account outside a tenant request
		{ctx, "local:bob", "login.failed", "192.0.2.1", "3"},                        // local account, target is an address
		{ctx, "root@msp.test", "login", "", "global"},                               // global account
		{ctx, "root@msp.test", "command.lock", "devb", "3"},                         // the device decides
		{withAuditTenant(ctx, 2), "root@msp.test", "library.save", "x", "2"},        // global request on a tenant object
		{withTenant(withAuditTenant(ctx, 2), 3), "a@a.test", "view.save", "y", "3"}, // the request's tenant wins
		{ctx, "system", "approval.expire", "z", "global"},
	} {
		if err := s.auditAction(c.ctx, c.actor, c.action, c.target, "", nil); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := db.QueryRow(ctx, `SELECT coalesce(tenant_id::text, 'global') FROM audit_log WHERE action=$1 AND actor=$2 ORDER BY id DESC LIMIT 1`, c.action, c.actor).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s by %s on %q: tenant %s, want %s", c.action, c.actor, c.target, got, c.want)
		}
	}
	if broken, err := s.verifyAuditFrom(ctx, false); err != nil || broken != 0 {
		t.Fatalf("chain: broken=%d err=%v", broken, err)
	}
}
