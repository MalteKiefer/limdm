package server

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A tamper report that claims a console release is marked when the server
// never delivered an allow_uninstall to the device.
func TestCheckReleaseClaim(t *testing.T) {
	db := loadTestDB(t, 4)
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1','s',now(),'a'), ('d2','s',now(),'b')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO commands(device_id, type, status, created_by) VALUES
		('d1','allow_uninstall','sent','admin'), ('d2','allow_uninstall','pending','admin')`); err != nil {
		t.Fatal(err)
	}
	tx := mustBegin(t, db)
	defer func() { _ = tx.Rollback(ctx) }()
	now := time.Now()
	for _, tc := range []struct {
		dev, msg string
		at       time.Time
		marked   bool
	}{
		{"d1", "package removed with release from the console", now, false},
		{"d1", "package removed with release from the console", now.Add(48 * time.Hour), true},
		{"d1", "package removed with release from the console", now.Add(3 * time.Hour), true}, // a kept copy, rewritten
		{"d2", "release run by hand with release from the console", now, true},                // never delivered
		{"d2", "watchdog: limdm-agent.service was disabled, enabled again", now, false},
	} {
		got, err := checkReleaseClaim(ctx, tx, tc.dev, tc.at, tc.msg)
		if err != nil {
			t.Fatal(err)
		}
		if marked := strings.Contains(got, "sent no uninstall release"); marked != tc.marked {
			t.Errorf("%s %q at %v: got %q", tc.dev, tc.msg, tc.at, got)
		}
	}
}
