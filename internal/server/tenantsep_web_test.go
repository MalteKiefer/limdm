package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// TestDeviceTenantID: the device list and detail name each device's tenant,
// so the console's view of all tenants can tell same named hosts apart.
func TestDeviceTenantID(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db := resetDB(t, dsn)
	s := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := db.Exec(ctx, `INSERT INTO tenants(id, name) VALUES (2, 'tenant-a')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id) VALUES
		('d1', 's', now(), 'pc', 1), ('d2', 's', now(), 'pc', 2)`); err != nil {
		t.Fatal(err)
	}
	list, err := s.listDevicesQuery(ctx, `true`, ` ORDER BY d.id`)
	if err != nil || len(list) != 2 || list[0].TenantID != 1 || list[1].TenantID != 2 {
		t.Fatalf("tenant ids: %v %+v", err, list)
	}
	d, err := s.apiDevice(ctx, "d2")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(d)
	if !strings.Contains(string(b), `"tenant_id":2`) {
		t.Fatalf("api device without tenant_id: %s", b)
	}
}
