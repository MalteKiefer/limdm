package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestWipedDevice: the ok result of a wipe marks the device wiped and
// expires what was still queued for it; afterwards commands, bulk actions,
// agent updates and remote shells are refused, details stay editable.
func TestWipedDevice(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, RemoteShell: RemoteShellSettings{Enabled: true}}})
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1','s',now(),'pc1'), ('d2','s2',now(),'pc2');
		INSERT INTO commands(device_id, type, status, created_by) VALUES ('d1','wipe','sent','a'), ('d1','sync','pending','a'), ('d1','reboot','sent','a')`); err != nil {
		t.Fatal(err)
	}
	w := agentCall(s.checkin, "d1", "/api/v1/checkin", api.CheckinRequest{AgentVersion: "1.0.0",
		Results: []api.CommandResult{{ID: 1, OK: true, Output: "wipe started: luks"}}})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"type":"sync"`) {
		t.Fatalf("checkin: %d %s", w.Code, w.Body)
	}
	var wiped bool
	var open int
	if err := db.QueryRow(ctx, `SELECT wiped_at IS NOT NULL, (SELECT count(*) FROM commands WHERE device_id='d1' AND status IN ('pending','sent')) FROM devices WHERE id='d1'`).Scan(&wiped, &open); err != nil || !wiped || open != 0 {
		t.Fatalf("wiped=%v open=%d %v", wiped, open, err)
	}

	admin := apiCaller{Name: "admin@firma.de", Role: "admin"}
	sess := admin.sess()
	shellCaller := apiCaller{Name: "admin@firma.de", Role: "admin", Sess: &sess}
	for _, tc := range []struct {
		name string
		h    apiHandlerFunc
		pat  string
		path string
		body string
		c    apiCaller
		want int
	}{
		{"command", s.apiCommandCreate, "POST /api/v1/devices/{id}/commands", "/api/v1/devices/d1/commands", `{"type":"sync"}`, admin, http.StatusConflict},
		{"agent update", s.apiDeviceAgentUpdate, "POST /api/v1/devices/{id}/agent-update", "/api/v1/devices/d1/agent-update", `{}`, admin, http.StatusConflict},
		{"shell", s.apiShellStart, "POST /api/v1/devices/{id}/shell", "/api/v1/devices/d1/shell", `{}`, shellCaller, http.StatusConflict},
		{"bulk only wiped", s.apiDevicesBulk, "POST /api/v1/devices/bulk", "/api/v1/devices/bulk", `{"ids":["d1"],"action":"command:sync"}`, admin, http.StatusConflict},
		{"bulk agent update", s.apiDevicesBulk, "POST /api/v1/devices/bulk", "/api/v1/devices/bulk", `{"ids":["d1"],"action":"agent-update"}`, admin, http.StatusConflict},
		{"bulk tags", s.apiDevicesBulk, "POST /api/v1/devices/bulk", "/api/v1/devices/bulk", `{"ids":["d1"],"action":"tag-add","params":{"tag":"gone"}}`, admin, http.StatusAccepted},
	} {
		if rc := apiServe(tc.h, tc.pat, tc.path, tc.body, tc.c); rc.Code != tc.want || tc.want == http.StatusConflict && !strings.Contains(rc.Body.String(), "was wiped") {
			t.Errorf("%s: %d %s", tc.name, rc.Code, rc.Body)
		}
	}
	// a mixed selection queues for the others and reports the skipped one
	rc := apiServe(s.apiDevicesBulk, "POST /api/v1/devices/bulk", "/api/v1/devices/bulk", `{"ids":["d1","d2"],"action":"command:sync"}`, admin)
	if rc.Code != http.StatusAccepted || !strings.Contains(rc.Body.String(), `"skipped":1`) || !strings.Contains(rc.Body.String(), `"devices":1`) {
		t.Fatalf("mixed bulk: %d %s", rc.Code, rc.Body)
	}
	var queued int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM commands WHERE status='pending' AND device_id='d1'`).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("queued for the wiped device: %d %v", queued, err)
	}
	// the compliance lock skips it instead of failing the check in
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := s.queuePolicyCommand(ctx, tx, "d1", "lock", true); err != nil {
		t.Fatalf("policy lock: %v", err)
	}
	if rc := apiServe(s.apiDeviceGet, "GET /api/v1/devices/{id}", "/api/v1/devices/d1", "", admin); rc.Code != http.StatusOK || !strings.Contains(rc.Body.String(), `"wiped_at":"`) {
		t.Fatalf("detail: %d %s", rc.Code, rc.Body)
	}
}
