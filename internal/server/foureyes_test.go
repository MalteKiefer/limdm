package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestAdminMappings(t *testing.T) {
	m := []RoleGroup{{Group: "it", Role: "admin"}, {Group: "scim-admins", Role: "admin"}, {Group: "support", Role: "helpdesk"}}
	if role, _ := mapRole(adminMappings(m, false, []string{"scim-admins"}), []string{"scim-admins", "support"}); role != "helpdesk" {
		t.Fatalf("a SCIM only group must not grant admin: %q", role)
	}
	if role, _ := mapRole(adminMappings(m, false, nil), []string{"it"}); role != "admin" {
		t.Fatalf("OIDC claim or Google groups grant admin without four eyes: %q", role)
	}
	if role, _ := mapRole(adminMappings(m, true, nil), []string{"it", "support"}); role != "helpdesk" {
		t.Fatalf("no admin from groups while four eyes is on: %q", role)
	}
	if len(m) != 3 {
		t.Fatal("the settings must not be changed")
	}
}

// TestFourEyesDeclarations: root effective library items, required catalog
// apps and admin API tokens wait for a second admin.
func TestFourEyesDeclarations(t *testing.T) {
	s, db, ui := evidenceServer(t)
	ctx := context.Background()
	prev := itemKey
	itemKey = testCmdKey
	t.Cleanup(func() { itemKey = prev })
	db.Exec(ctx, `INSERT INTO console_users(email, role) VALUES ('second@firma.de', 'admin')`)
	set := s.settings()
	set.FourEyes = true
	s.rt.Store(&runtimeState{set: set, auth: &oidcAuth{}})

	web := httptest.NewServer(s.AdminHandler())
	t.Cleanup(web.Close)
	second := consoleAPI(t, s, web.URL, session{Email: "second@firma.de", Role: "admin", IAT: time.Now(), Last: time.Now()})
	approve := func(id string) (int, string) { return second("POST", "/api/v1/approvals/"+id+"/approve", "") }
	lastID := func(action string) string {
		var id string
		db.QueryRow(ctx, `SELECT id::text FROM approvals WHERE action=$1 AND status='pending' ORDER BY id DESC LIMIT 1`, action).Scan(&id)
		return id
	}

	// a harmless item is saved at once, a script waits
	if code, _ := ui("POST", "/api/v1/library-items", `{"name":"motd","type":"`+api.TypeBanner+`","payload":{"motd": "hi"}}`); code != http.StatusCreated {
		t.Fatalf("banner: %d", code)
	}
	script := `{"scripts": [{"name": "x", "interval_hours": 24, "body": "#!/bin/sh\ntrue"}]}`
	if code, _ := ui("POST", "/api/v1/library-items", `{"name":"root-script","type":"`+api.TypeScripts+`","payload":`+script+`}`); code != http.StatusAccepted {
		t.Fatalf("script request: %d", code)
	}
	var n int
	db.QueryRow(ctx, `SELECT count(*) FROM library_items WHERE name IN ('motd', 'root-script')`).Scan(&n)
	id := lastID("library.save")
	if n != 1 || id == "" {
		t.Fatalf("the script must wait for approval: items=%d request=%q", n, id)
	}
	if code, _ := ui("POST", "/api/v1/approvals/"+id+"/approve", ""); code == http.StatusOK {
		t.Fatal("the requester approved their own request")
	}
	if code, _ := approve(id); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	var name, typ, sig string
	var payload []byte
	if err := db.QueryRow(ctx, `SELECT name, type, payload, signature FROM library_items WHERE name='root-script'`).Scan(&name, &typ, &payload, &sig); err != nil {
		t.Fatal(err)
	}
	if !itemSignatureOK(name, typ, payload, sig) {
		t.Fatal("the approved item must be signed")
	}

	// a required catalog entry waits, the app definition does not
	app := `{"id":"forced","name":"Forced","enabled":true,"sources":[{"kind":"flatpak","flatpak":"org.example.Forced"}]}`
	if code, _ := ui("POST", "/api/v1/software/apps", app); code != http.StatusOK {
		t.Fatalf("app: %d", code)
	}
	if code, _ := ui("POST", "/api/v1/software/catalogs", `{"name":"Forced","entries":[{"app":"forced","mode":"required"}],"targets":{"all_devices":true}}`); code != http.StatusAccepted {
		t.Fatalf("catalog request: %d", code)
	}
	db.QueryRow(ctx, `SELECT count(*) FROM catalogs WHERE name='Forced'`).Scan(&n)
	if id = lastID("catalog.assign"); n != 0 || id == "" {
		t.Fatalf("a required entry must wait: %d %q", n, id)
	}
	if code, _ := approve(id); code != http.StatusOK {
		t.Fatalf("approve catalog: %d", code)
	}
	db.QueryRow(ctx, `SELECT count(*) FROM catalog_entries WHERE app='forced' AND mode='required' AND signature <> ''`).Scan(&n)
	if n != 1 {
		t.Fatal("approved entry missing or unsigned")
	}
	// the app definition of a required app waits now
	if code, _ := ui("PUT", "/api/v1/software/apps/forced", `{"name":"Forced 2","enabled":true,"sources":[{"kind":"flatpak","flatpak":"org.example.Forced"}]}`); code != http.StatusAccepted {
		t.Fatalf("app of a required entry: %d", code)
	}

	// admin API tokens wait; the approver sees the token once
	if code, _ := ui("POST", "/api/v1/tokens", `{"name":"ci","role":"admin","days":30}`); code != http.StatusAccepted {
		t.Fatalf("token request: %d", code)
	}
	db.QueryRow(ctx, `SELECT count(*) FROM api_tokens`).Scan(&n)
	if id = lastID("token.add"); n != 0 || id == "" {
		t.Fatalf("an admin token must wait: %d %q", n, id)
	}
	if code, body := approve(id); code != 200 || !strings.Contains(body, "lma_") {
		t.Fatalf("approver must see the token once: %d", code)
	}
	var by string
	db.QueryRow(ctx, `SELECT created_by FROM api_tokens WHERE name='ci'`).Scan(&by)
	if by != "admin@firma.de" {
		t.Fatalf("token belongs to the requester, got %q", by)
	}
}

func TestSCIMNetworkList(t *testing.T) {
	nets, err := parseNets([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.rt.Store(&runtimeState{scim: nets})
	h := s.scimAuth(func(http.ResponseWriter, *http.Request) { t.Fatal("reached the handler") })
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/scim/v2/Users", nil)
	r.RemoteAddr = "192.0.2.1:4000"
	h(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("outside the SCIM networks: %d", w.Code)
	}
	if !netsContain(nets, "10.1.2.3") || !netsContain(nets, "::ffff:10.1.2.3") || netsContain(nets, "garbage") {
		t.Fatal("netsContain")
	}
}

// TestFourEyesArtifacts: an item that installs uploaded packages as root
// needs a second admin like a script.
func TestFourEyesArtifacts(t *testing.T) {
	s := &Server{}
	s.rt.Store(&runtimeState{set: Settings{FourEyes: true}})
	if !s.itemNeedsApproval(api.LibraryItem{Type: api.TypeArtifacts, Payload: []byte(`{"artifacts": []}`)}) {
		t.Fatal("com.limdm.artifacts saved without approval")
	}
}

// TestFourEyesCustomQuery: a custom check with an osquery query reads as
// root on every device; declarative checks save directly.
func TestFourEyesCustomQuery(t *testing.T) {
	s := &Server{}
	s.rt.Store(&runtimeState{set: Settings{FourEyes: true}})
	for payload, want := range map[string]bool{
		`{"checks": [{"id": "custom.q", "query": {"sql": "SELECT 1 FROM users", "expect": "rows"}}]}`: true,
		`{"checks": [{"id": "custom.p", "package": {"name": "telnet", "state": "absent"}}]}`:          false,
		`not json`: true,
	} {
		if got := s.itemNeedsApproval(api.LibraryItem{Type: api.TypeCustomChecks, Payload: []byte(payload)}); got != want {
			t.Errorf("%s: approval %v, want %v", payload, got, want)
		}
	}
}

// TestFourEyesLogRoots: custom log roots widen what the agent reads as
// root; without them a logging item saves directly.
func TestFourEyesLogRoots(t *testing.T) {
	s := &Server{}
	s.rt.Store(&runtimeState{set: Settings{FourEyes: true}})
	with := api.LibraryItem{Type: api.TypeLogging, Payload: []byte(`{"enabled": true, "roots": ["/opt/app/logs"], "files": ["/opt/app/logs/a.log"]}`)}
	if !s.itemNeedsApproval(with) || s.itemNeedsApproval(api.LibraryItem{Type: api.TypeLogging, Payload: []byte(`{"enabled": true, "journald": true}`)}) {
		t.Fatal("approval for log roots")
	}
	if d := itemDetail(with, "save"); !strings.HasPrefix(d, "custom log roots /opt/app/logs;") {
		t.Fatalf("audit detail %q", d)
	}
}

func TestGlobalRequest(t *testing.T) {
	two := int64(2)
	for _, c := range []struct {
		a    approval
		want bool
	}{
		{approval{Action: "catalog.save"}, true},
		{approval{Action: "catalog.assign", Payload: []byte(`{"tenant":1}`)}, true},
		{approval{Action: "catalog.assign", Payload: []byte(`{"tenant":2}`)}, false},
		{approval{Action: "token.add", Payload: []byte(`{"name":"ci","role":"admin"}`)}, true},
		{approval{Action: "token.add", Payload: mustJSON(tokenApproval{Name: "ci", Tenant: &two})}, false},
		{approval{Action: "library.save", Payload: []byte(`{"tenant":0}`)}, true},
		{approval{Action: "library.save", Payload: []byte(`{"tenant":2}`)}, false},
		{approval{Action: "command", Payload: []byte(`{}`)}, false},
	} {
		if got := globalRequest(c.a); got != c.want {
			t.Fatalf("%s %s: %v", c.a.Action, c.a.Payload, got)
		}
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
