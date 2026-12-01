package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Device times stay within the previous check in and now.
func TestEventTime(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	since := now.Add(-5 * time.Minute)
	for _, tc := range []struct {
		ev   string
		at   time.Time
		text string
	}{
		{"2026-12-01T11:58:00Z agent started", now.Add(-2 * time.Minute), "agent started"},
		{"2027-06-01T00:00:00Z ahead", now, "ahead"},                      // clock ahead: would never expire
		{"2001-01-01T00:00:00Z behind", since.Add(-eventSlack), "behind"}, // clock behind or backdated
		{"no time", now, "no time"},
	} {
		at, text := eventTime(tc.ev, now, since)
		if !at.Equal(tc.at) || text != tc.text {
			t.Errorf("%q: %v %q", tc.ev, at, text)
		}
	}
	if at, _ := eventTime("2001-01-01T00:00:00Z x", now, time.Time{}); at.Year() != 2001 {
		t.Error("without a previous check in only the future is clamped")
	}
}

// A machine ID or serial other than the enrolled one becomes a tamper line,
// once per change.
func TestIdentityChange(t *testing.T) {
	db := loadTestDB(t, 4)
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname, machine_id, inventory) VALUES
		('d1','s',now(),'a','m1','{"serial":"S1"}'), ('d2','s',now(),'b','','{}')`); err != nil {
		t.Fatal(err)
	}
	tx := mustBegin(t, db)
	defer func() { _ = tx.Rollback(ctx) }()
	if ev, err := identityChange(ctx, tx, "d1", api.Inventory{MachineID: "m1", Serial: "S1"}); err != nil || ev != "" {
		t.Fatalf("same identity: %q %v", ev, err)
	}
	ev, err := identityChange(ctx, tx, "d1", api.Inventory{MachineID: "m2", Serial: "S2"})
	if err != nil || !strings.HasPrefix(ev, "tamper: ") || !strings.Contains(ev, "m2, enrolled with m1") || !strings.Contains(ev, "S2, before S1") {
		t.Fatalf("clone: %q %v", ev, err)
	}
	if ev, _ := identityChange(ctx, tx, "d1", api.Inventory{MachineID: "m2"}); ev != "" {
		t.Fatalf("the new machine ID is stored: %q", ev)
	}
	if ev, _ := identityChange(ctx, tx, "d2", api.Inventory{MachineID: "m9", Serial: "S9"}); ev != "" {
		t.Fatalf("nothing known before: %q", ev)
	}
}
