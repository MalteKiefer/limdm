package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestBulkRetired: a selection with retired devices acts on the active ones
// and reports the skipped ones; tags, blueprint, retire and delete follow
// their own rules, and the shared insert refuses retired devices.
func TestBulkRetired(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24}})
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname, retired) VALUES
		('a1','s1',now(),'pc1',false), ('a2','s2',now(),'pc2',false), ('r1','',now(),'old1',true), ('r2','',now(),'old2',true);
		INSERT INTO catalog_apps(slug, name, enabled, sources, scope) VALUES ('paused', 'Paused', false, '[]', '{}'), ('scoped', 'Scoped', true, '[]', '{999}')`); err != nil {
		t.Fatal(err)
	}
	admin := apiCaller{Name: "admin@firma.de", Role: "admin"}
	bulk := func(body string) (int, bulkResult, string) {
		t.Helper()
		rc := apiServe(s.apiDevicesBulk, "POST /api/v1/devices/bulk", "/api/v1/devices/bulk", body, admin)
		var res bulkResult
		_ = json.Unmarshal(rc.Body.Bytes(), &res)
		return rc.Code, res, rc.Body.String()
	}
	for _, tc := range []struct {
		name, body string
		code       int
		check      func(bulkResult) bool
	}{
		{"mixed sync", `{"ids":["a1","r1","a1"],"action":"command:sync"}`, 202, func(r bulkResult) bool { return r.Devices == 1 && r.SkippedRetired == 1 && r.Skipped == 1 }},
		{"sync again in the cooldown", `{"ids":["a1"],"action":"command:sync"}`, 202, func(r bulkResult) bool { return r.Devices == 0 && r.SkippedCooldown == 1 }},
		{"only retired", `{"ids":["r1","r2"],"action":"command:update"}`, 409, nil},
		{"tags on retired", `{"ids":["a1","r1"],"action":"tag-add","params":{"tag":"old"}}`, 202, func(r bulkResult) bool { return r.Devices == 2 && r.Skipped == 0 }},
		{"device specific command", `{"ids":["a1"],"action":"command:user_password","params":{"username":"x","password":"secret123456"}}`, 422, nil},
		{"paused app", `{"ids":["a1"],"action":"command:app_install","params":{"app":"paused"}}`, 422, nil},
		{"app outside the scope", `{"ids":["a1","a2"],"action":"command:app_install","params":{"app":"scoped"}}`, 202, func(r bulkResult) bool { return r.Devices == 0 && r.SkippedCatalog == 2 }},
		{"unknown device", `{"ids":["a1","nope"],"action":"command:update"}`, 422, nil},
		{"blueprint", `{"ids":["a1","r1"],"action":"blueprint","params":{"blueprint_id":"0"}}`, 202, func(r bulkResult) bool { return r.Devices == 1 && r.SkippedRetired == 1 }},
		{"unknown blueprint", `{"ids":["a1"],"action":"blueprint","params":{"blueprint_id":"99999"}}`, 422, nil},
		{"retire without the count", `{"ids":["a2","r1"],"action":"retire","params":{"confirm":"2"}}`, 422, nil},
		{"retire", `{"ids":["a2","r1"],"action":"retire","params":{"confirm":"1"}}`, 202, func(r bulkResult) bool { return r.Devices == 1 && r.SkippedRetired == 1 }},
		{"delete only active", `{"ids":["a1"],"action":"delete","params":{"confirm":"1"}}`, 409, nil},
		{"delete retired", `{"ids":["a1","r2"],"action":"delete","params":{"confirm":"1"}}`, 202, func(r bulkResult) bool { return r.Devices == 1 && r.SkippedActive == 1 }},
	} {
		code, res, body := bulk(tc.body)
		if code != tc.code || tc.check != nil && !tc.check(res) {
			t.Errorf("%s: %d %s", tc.name, code, body)
		}
	}
	var retired, gone bool
	if err := db.QueryRow(ctx, `SELECT (SELECT retired FROM devices WHERE id='a2'), NOT EXISTS(SELECT 1 FROM devices WHERE id='r2')`).Scan(&retired, &gone); err != nil || !retired || !gone {
		t.Fatalf("retired=%v deleted=%v %v", retired, gone, err)
	}

	// the API changes no assignment of a retired record, its tags stay editable
	for body, want := range map[string]int{`{"blueprint_id":null}`: 409, `{"primary_user":""}`: 409, `{"users":[]}`: 409, `{"tags":["old"]}`: 200} {
		if rc := apiServe(s.apiDevicePatch, "PATCH /api/v1/devices/{id}", "/api/v1/devices/r1", body, admin); rc.Code != want {
			t.Errorf("patch retired %s: %d %s", body, rc.Code, rc.Body)
		}
	}

	// every command path refuses a retired device
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := s.insertCommand(ctx, tx, "r1", "sync", "", "a"); !errors.Is(err, errDeviceRetired) {
		t.Fatalf("insert for a retired device: %v", err)
	}
}

// TestRetireFourEyes: retire repeats the host name, and with four eyes it
// becomes a request another admin approves.
func TestRetireFourEyes(t *testing.T) {
	db := loadTestDB(t, 4)
	s := loadTestServer(db)
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, FourEyes: true}})
	ctx := context.Background()
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1','s1',now(),'pc1'), ('d2','s2',now(),'pc2')`); err != nil {
		t.Fatal(err)
	}
	// the requester is checked again at approval: an enabled admin account
	if _, err := db.Exec(ctx, `INSERT INTO console_users(email, role) VALUES ('admin@firma.de', 'admin')`); err != nil {
		t.Fatal(err)
	}
	sess := session{Email: "admin@firma.de", Role: "admin", Super: true}
	admin := apiCaller{Name: "admin@firma.de", Role: "admin", Sess: &sess}
	retire := func(body string) (int, string) {
		rc := apiServe(s.apiDeviceRetire, "POST /api/v1/devices/{id}/retire", "/api/v1/devices/d1/retire", body, admin)
		return rc.Code, rc.Body.String()
	}
	if code, body := retire(`{}`); code != 422 {
		t.Fatalf("retire without the host name: %d %s", code, body)
	}
	if code, body := retire(`{"confirm":"PC1","reason":"sold"}`); code != 202 || !strings.Contains(body, `"pending"`) {
		t.Fatalf("retire under four eyes: %d %s", code, body)
	}
	if rc := apiServe(s.apiDevicesBulk, "POST /api/v1/devices/bulk", "/api/v1/devices/bulk", `{"ids":["d2"],"action":"retire","params":{"confirm":"1"}}`, admin); rc.Code != 202 || !strings.Contains(rc.Body.String(), `"approvals":1`) {
		t.Fatalf("bulk retire under four eyes: %d %s", rc.Code, rc.Body)
	}
	var id int64
	if err := db.QueryRow(ctx, `SELECT id FROM approvals WHERE action='device.retire' AND target='d1'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.decideApproval(ctx, admin.sess(), id, "approve", ""); err == nil {
		t.Fatal("the requester approved the own retire")
	}
	if _, _, err := s.decideApproval(ctx, session{Email: "boss@firma.de", Role: "admin", Super: true}, id, "approve", ""); err != nil {
		t.Fatalf("approve: %v", err)
	}
	var retired bool
	if err := db.QueryRow(ctx, `SELECT retired FROM devices WHERE id='d1'`).Scan(&retired); err != nil || !retired {
		t.Fatalf("approved retire: %v %v", retired, err)
	}
}
