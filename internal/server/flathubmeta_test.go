package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func testPNG(t *testing.T, c uint8) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for i := range img.Pix {
		img.Pix[i] = c
	}
	img.Set(0, 0, color.RGBA{c, 0, 0, 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// fakeFlathub answers Flathub's appstream API (flathubClient) and its icon
// server (releaseClient, getBytes) from apps; an ID in flaky fails with 500
// while flaky is set.
func fakeFlathub(t *testing.T, apps map[string]map[string]any, icons map[string][]byte, flaky *atomic.Bool) {
	t.Helper()
	oldF, oldR := flathubClient, releaseClient
	t.Cleanup(func() { flathubClient, releaseClient = oldF, oldR })
	respond := func(code int, body []byte) *http.Response {
		return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}
	}
	flathubClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		id, ok := strings.CutPrefix(r.URL.Path, "/api/v2/appstream/")
		if r.URL.Host != "flathub.org" || !ok {
			t.Errorf("unexpected request %s", r.URL)
			return respond(http.StatusBadRequest, nil), nil
		}
		if strings.Contains(id, "Flaky") && flaky.Load() {
			return respond(http.StatusInternalServerError, nil), nil
		}
		a, ok := apps[id]
		if !ok {
			return respond(http.StatusNotFound, []byte(`{"detail":"not found"}`)), nil
		}
		b, _ := json.Marshal(a)
		return respond(http.StatusOK, b), nil
	})}
	releaseClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		if b, ok := icons[r.URL.String()]; ok {
			return respond(http.StatusOK, b), nil
		}
		return respond(http.StatusNotFound, nil), nil
	})}
}

// A refresh updates Flathub's summary, category and icon of catalog apps
// on Flathub, keeps what an admin changed and never touches the name; the
// open requests for Flatpaks outside the catalog get Flathub's data.
func TestCatalogRefreshMeta(t *testing.T) {
	db := loadTestDB(t, 8)
	s := loadTestServer(db)
	ctx := context.Background()
	iconOne, iconTwo, adminIcon := testPNG(t, 10), testPNG(t, 20), testPNG(t, 30)
	var flaky atomic.Bool
	flaky.Store(true)
	icon := func(id string) string { return "https://dl.flathub.org/media/" + id + ".png" }
	fakeFlathub(t, map[string]map[string]any{
		"org.test.One":   {"id": "org.test.One", "name": "One \x1b[2JApp", "summary": "First app", "categories": []string{"Office"}, "icon": icon("one"), "developer": map[string]string{"name": "One Corp"}},
		"org.test.Two":   {"id": "org.test.Two", "name": "Two", "summary": "New summary", "categories": []string{"Graphics"}, "icon": icon("two"), "developer_name": "Two Ltd"},
		"org.test.Flaky": {"id": "org.test.Flaky", "name": "Flaky", "summary": "Sometimes there"},
	}, map[string][]byte{icon("one"): iconOne, icon("two"): iconTwo}, &flaky)

	src := func(id, remote string) string {
		b, _ := json.Marshal([]api.AppSource{{Kind: "flatpak", Flatpak: id, Remote: remote}})
		return string(b)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// migration 14: seeded texts nobody changed count as replaceable
	var seeded bool
	if err := db.QueryRow(ctx, `SELECT meta_summary = summary AND meta_category = category AND summary <> '' FROM catalog_apps WHERE slug='firefox'`).Scan(&seeded); err != nil || !seeded {
		t.Fatalf("seed baseline: %v %v", seeded, err)
	}
	exec(`DELETE FROM catalog_apps`)
	exec(`INSERT INTO catalog_apps(slug, name, mode, sources) VALUES ('one', 'My One', 'available', $1)`, src("org.test.One", ""))
	// an admin's summary and icon, a category still as last fetched
	exec(`INSERT INTO catalog_apps(slug, name, summary, category, mode, sources, icon, meta_summary, meta_category)
		VALUES ('two', 'Two', 'Admin text', 'Office', 'available', $1, $2, 'Old summary', 'Office')`, src("org.test.Two", "flathub"), adminIcon)
	exec(`INSERT INTO catalog_apps(slug, name, mode, sources) VALUES ('gone', 'Gone', 'available', $1)`, src("org.test.Gone", ""))
	exec(`INSERT INTO catalog_apps(slug, name, mode, sources) VALUES ('corp', 'Corp', 'available', $1)`, src("org.test.One", "corp"))
	exec(`INSERT INTO catalog_apps(slug, name, mode, sources) VALUES ('pkg', 'Pkg', 'available', '[{"kind":"package","debian":"pkg"}]')`)
	exec(`INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1', 's', now() + interval '1 day', 'pc1')`)

	// requests: recorded pending for Flathub, unchecked for another remote
	cat := &api.Catalog{Remotes: []api.CatalogRemote{{Name: "flathub", State: "allowed"}, {Name: "corp", State: "allowed"}}}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordAppRequests(ctx, tx, "d1", []api.AppRequest{
		{Flatpak: "org.test.Three", Name: "Device says three"}, {Flatpak: "org.test.Missing", Name: "Missing"},
		{Flatpak: "org.corp.App", Remote: "corp", Name: "Corp app"}, {Flatpak: "org.test.Flaky", Name: "Flaky"},
	}, cat); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	state := func(flatpak string) (st, name, dev string, icon bool) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT meta_state, meta_name, meta_developer, meta_icon IS NOT NULL FROM catalog_requests WHERE flatpak=$1`, flatpak).Scan(&st, &name, &dev, &icon); err != nil {
			t.Fatal(err)
		}
		return
	}
	if st, _, _, _ := state("org.test.Three"); st != "" {
		t.Fatalf("new Flathub request: state %q, want pending", st)
	}
	if st, _, _, _ := state("org.corp.App"); st != "unchecked" {
		t.Fatalf("request for another remote: state %q", st)
	}

	// lookup of new requests: Three is not on Flathub, Flaky errors
	if n := s.lookupRequestMeta(ctx, ""); n != 3 {
		t.Fatalf("looked up %d Flatpaks, want 3", n)
	}
	for id, want := range map[string]string{"org.test.Three": "not_found", "org.test.Missing": "not_found", "org.test.Flaky": "error", "org.corp.App": "unchecked"} {
		if st, _, _, _ := state(id); st != want {
			t.Errorf("%s: state %q, want %q", id, st, want)
		}
	}
	// the retry of iconLoop: Flathub answers now
	flaky.Store(false)
	if n := s.lookupRequestMeta(ctx, "", "error"); n != 1 {
		t.Fatalf("retried %d, want 1", n)
	}
	if st, name, _, _ := state("org.test.Flaky"); st != "found" || name != "Flaky" {
		t.Fatalf("retried: %q %q", st, name)
	}
	// a request recorded by a check in is looked up after the commit
	tx, _ = db.Begin(ctx)
	if _, err := recordAppRequests(ctx, tx, "d1", []api.AppRequest{{Flatpak: "org.test.One", Name: "Totally Not One"}}, cat); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(ctx)
	s.kickRequestMeta()
	for deadline := time.Now().Add(10 * time.Second); ; {
		st, name, dev, hasIcon := state("org.test.One")
		if st == "found" {
			if name != "One [2JApp" || dev != "One Corp" || !hasIcon {
				t.Fatalf("found: name %q developer %q icon %v", name, dev, hasIcon)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("kicked lookup did not finish: %q", st)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// the refresh: checks one, two and gone (Flathub sources), not corp or pkg
	res, err := s.refreshCatalogMeta(ctx, "admin@firma.de")
	if err != nil {
		t.Fatal(err)
	}
	if res != (catalogRefresh{Checked: 3, Updated: 2, Failed: 1, Requests: 4}) {
		t.Fatalf("refresh: %+v", res)
	}
	app := func(slug string) (name, summary, category string, icon []byte) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT name, summary, category, icon FROM catalog_apps WHERE slug=$1`, slug).Scan(&name, &summary, &category, &icon); err != nil {
			t.Fatal(err)
		}
		return
	}
	if n, sum, c, ic := app("one"); n != "My One" || sum != "First app" || c != "Office" || !bytes.Equal(ic, iconOne) {
		t.Fatalf("one: %q %q %q icon %v", n, sum, c, bytes.Equal(ic, iconOne))
	}
	if n, sum, c, ic := app("two"); n != "Two" || sum != "Admin text" || c != "Graphics" || !bytes.Equal(ic, adminIcon) {
		t.Fatalf("two keeps the admin's summary and icon: %q %q %q", n, sum, c)
	}
	if _, sum, _, ic := app("corp"); sum != "" || ic != nil {
		t.Fatal("an app of another remote was changed")
	}
	// again: nothing new; Flathub's next summary replaces its own last one
	if res, _ := s.refreshCatalogMeta(ctx, "admin@firma.de"); res.Updated != 0 || res.Failed != 1 {
		t.Fatalf("second refresh: %+v", res)
	}
	var audited int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='catalog.refresh'`).Scan(&audited); err != nil || audited != 2 {
		t.Fatalf("audited %d refreshes: %v", audited, err)
	}
	// one run at a time
	s.metaRefresh.Lock()
	if _, err := s.refreshCatalogMeta(ctx, "admin@firma.de"); !errors.Is(err, errRefreshRunning) {
		t.Fatalf("parallel refresh: %v", err)
	}
	s.metaRefresh.Unlock()

	// approval into the catalog takes Flathub's name, summary and icon, not the device's name
	var reqID int64
	if err := db.QueryRow(ctx, `SELECT id FROM catalog_requests WHERE flatpak='org.test.Flaky'`).Scan(&reqID); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE catalog_requests SET app_name='Evil name' WHERE id=$1`, reqID)
	var standard int64
	if err := db.QueryRow(ctx, `SELECT id FROM catalogs WHERE name='Standard'`).Scan(&standard); err != nil {
		t.Fatal(err)
	}
	if _, err := s.decideAppRequest(ctx, session{Email: "admin@firma.de", Role: "admin"}, reqID, "approve-all", false, standard); err != nil {
		t.Fatal(err)
	}
	var name, summary string
	if err := db.QueryRow(ctx, `SELECT name, summary FROM catalog_apps a, jsonb_array_elements(a.sources) src WHERE src->>'flatpak'='org.test.Flaky'`).Scan(&name, &summary); err != nil ||
		name != "Flaky" || summary != "Sometimes there" {
		t.Fatalf("approved app: %q %q %v", name, summary, err)
	}
}

// The refresh endpoint is for catalog admins with a CSRF token; request
// icons are served for the request's device only.
func TestCatalogRefreshAPI(t *testing.T) {
	db := loadTestDB(t, 8)
	s := loadTestServer(db)
	s.cfg.Admins, s.cfg.Auditors = []string{"admin@firma.de"}, []string{"audit@firma.de"}
	ctx := context.Background()
	if err := s.seedConsoleUsers(ctx); err != nil {
		t.Fatal(err)
	}
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, OIDCIssuer: "https://idp.test", OIDCClientID: "x"}, auth: &oidcAuth{}})
	fakeFlathub(t, map[string]map[string]any{}, nil, new(atomic.Bool))
	srv := httptest.NewServer(s.AdminHandler())
	defer srv.Close()
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1', 's', now() + interval '1 day', 'pc1'), ('d2', 's2', now() + interval '1 day', 'pc2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO catalog_requests(device_id, flatpak, remote, app_name, meta_state, meta_name, meta_developer, meta_icon) VALUES ('d1', 'org.test.One', 'flathub', 'x', 'found', 'One', 'One Corp', $1)`,
		testPNG(t, 5)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO tenants(id, name) VALUES (2, 'a') ON CONFLICT DO NOTHING; INSERT INTO console_users(email, role, tenant_id) VALUES ('t@a.test', 'admin', 2)`); err != nil {
		t.Fatal(err)
	}
	var reqID string
	_ = db.QueryRow(ctx, `SELECT id::text FROM catalog_requests`).Scan(&reqID)
	admin := session{Email: "admin@firma.de", Role: "admin", IAT: time.Now(), Last: time.Now()}
	auditor := session{Email: "audit@firma.de", Role: "auditor", IAT: time.Now(), Last: time.Now()}
	tenantAdmin := session{Email: "t@a.test", Role: "admin", Tenant: 2, IAT: time.Now(), Last: time.Now()}

	if code, body := consoleAPI(t, s, srv.URL, auditor)("POST", "/api/v1/software/refresh", ""); code != http.StatusForbidden {
		t.Fatalf("auditor: %d %s", code, body)
	}
	if code, body := consoleAPI(t, s, srv.URL, tenantAdmin)("POST", "/api/v1/software/refresh", ""); code != http.StatusForbidden {
		t.Fatalf("tenant admin: %d %s", code, body)
	}
	// without the CSRF token
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/software/refresh", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.seal(admin)})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("without CSRF: %d", resp.StatusCode)
	}
	code, body := consoleAPI(t, s, srv.URL, admin)("POST", "/api/v1/software/refresh", "")
	if code != http.StatusOK || !strings.Contains(body, `"checked":`) || !strings.Contains(body, `"requests":1`) {
		t.Fatalf("admin: %d %s", code, body)
	}
	// not on Flathub any more
	code, body = consoleAPI(t, s, srv.URL, auditor)("GET", "/api/v1/software/requests", "")
	if code != http.StatusOK || !strings.Contains(body, `"meta_state":"not_found"`) || !strings.Contains(body, `"meta_icon":false`) {
		t.Fatalf("requests: %d %s", code, body)
	}

	// the icon: on the request's device only
	if _, err := db.Exec(ctx, `UPDATE catalog_requests SET meta_state='found', meta_icon=$1`, testPNG(t, 5)); err != nil {
		t.Fatal(err)
	}
	if code, body := consoleAPI(t, s, srv.URL, auditor)("GET", "/devices/d1/requests/"+reqID+"/icon", ""); code != http.StatusOK || !strings.HasPrefix(body, "\x89PNG") {
		t.Fatalf("icon: %d", code)
	}
	if code, _ := consoleAPI(t, s, srv.URL, admin)("GET", "/devices/d2/requests/"+reqID+"/icon", ""); code != http.StatusNotFound {
		t.Fatalf("icon of another device: %d", code)
	}
	// d1 is in tenant 1: a tenant 2 admin gets no icon of it
	if code, _ := consoleAPI(t, s, srv.URL, tenantAdmin)("GET", "/devices/d1/requests/"+reqID+"/icon", ""); code != http.StatusNotFound {
		t.Fatalf("icon of another tenant's device: %d", code)
	}
	code, body = consoleAPI(t, s, srv.URL, admin)("GET", "/api/v1/devices/d1/detail", "")
	if code != http.StatusOK || !strings.Contains(body, `"meta_state":"found"`) || !strings.Contains(body, `"meta_icon":true`) {
		t.Fatalf("device detail: %d %s", code, body)
	}
}

// Guards of the request lookup: an icon download that fails or is empty
// keeps the stored icon, a fresh result is taken over for another device,
// a device has a bounded number of open Flatpak requests, and a lookup
// waiting for another gives up with its context.
func TestRequestMetaGuards(t *testing.T) {
	db := loadTestDB(t, 8)
	s := loadTestServer(db)
	ctx := context.Background()
	iconURL := "https://dl.flathub.org/media/icon.png"
	icons := map[string][]byte{iconURL: testPNG(t, 40)}
	fakeFlathub(t, map[string]map[string]any{
		"org.test.Icon": {"id": "org.test.Icon", "name": "Icon", "icon": iconURL},
	}, icons, new(atomic.Bool))
	if _, err := db.Exec(ctx, `DELETE FROM catalog_apps`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES
		('d1', 's1', now() + interval '1 day', 'pc1'), ('d2', 's2', now() + interval '1 day', 'pc2'), ('d3', 's3', now() + interval '1 day', 'pc3')`); err != nil {
		t.Fatal(err)
	}
	cat := &api.Catalog{}
	record := func(dev, flatpak string) bool {
		t.Helper()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := recordAppRequests(ctx, tx, dev, []api.AppRequest{{Flatpak: flatpak, Name: "x"}}, cat)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return len(rec) == 1
	}
	icon := func(dev string) (st string, png []byte) {
		t.Helper()
		if err := db.QueryRow(ctx, `SELECT meta_state, meta_icon FROM catalog_requests WHERE device_id=$1 AND flatpak='org.test.Icon'`, dev).Scan(&st, &png); err != nil {
			t.Fatal(err)
		}
		return
	}
	record("d1", "org.test.Icon")
	s.lookupRequestMeta(ctx, "")
	if st, png := icon("d1"); st != "found" || !bytes.Equal(png, icons[iconURL]) {
		t.Fatalf("lookup: %q icon %d bytes", st, len(png))
	}
	// the icon server fails, then answers with an empty file: the icon stays
	want := icons[iconURL]
	delete(icons, iconURL)
	s.lookupRequestMeta(ctx)
	icons[iconURL] = []byte{}
	s.lookupRequestMeta(ctx)
	if st, png := icon("d1"); st != "found" || !bytes.Equal(png, want) {
		t.Fatalf("after failed icon downloads: %q icon %d bytes", st, len(png))
	}
	// an empty icon never replaces a catalog icon fetched before
	if _, err := db.Exec(ctx, `INSERT INTO catalog_apps(slug, name, mode, sources, icon, meta_icon_hash) VALUES ('ic', 'Icon', 'available', '[{"kind":"flatpak","flatpak":"org.test.Icon"}]', $1, encode(sha256($1), 'hex'))`, want); err != nil {
		t.Fatal(err)
	}
	if res, err := s.refreshCatalogMeta(ctx, "admin@firma.de"); err != nil || res.Failed != 0 {
		t.Fatalf("refresh: %+v %v", res, err)
	}
	var stored []byte
	if err := db.QueryRow(ctx, `SELECT icon FROM catalog_apps WHERE slug='ic'`).Scan(&stored); err != nil || !bytes.Equal(stored, want) {
		t.Fatalf("catalog icon replaced by an empty file: %d bytes %v", len(stored), err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM catalog_apps WHERE slug='ic'`); err != nil {
		t.Fatal(err)
	}
	// another device: the result of the last day is taken over, no lookup
	record("d3", "org.test.Icon")
	if st, png := icon("d3"); st != "found" || !bytes.Equal(png, want) {
		t.Fatalf("taken over: %q icon %d bytes", st, len(png))
	}
	// at most maxOpenFlatpakRequests open Flatpak requests per device
	for i := range maxOpenFlatpakRequests {
		if !record("d2", "org.test.N"+string(rune('a'+i))) {
			t.Fatalf("request %d not recorded", i)
		}
	}
	if record("d2", "org.test.Over") {
		t.Fatal("request over the limit recorded")
	}
	// a lookup waiting for a running one gives up with its context
	s.metaLookup.Lock()
	wctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	start := time.Now()
	n := s.lookupRequestMeta(wctx, "")
	cancel()
	s.metaLookup.Unlock()
	if n != 0 || time.Since(start) > 5*time.Second {
		t.Fatalf("waiting lookup: %d after %v", n, time.Since(start))
	}
}
