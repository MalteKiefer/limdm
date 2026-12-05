package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestUserRequestNotDeviceState (BE-4): approving a user's request for an
// app of the user's own section with install never sets the device
// section's state, so the agent does not install it system wide as root.
func TestUserRequestNotDeviceState(t *testing.T) {
	f := newCatalogFix(t)
	f.app("gamma", 2, false)
	f.device("d2", 2, nil, `[{"username":"ann","email":"ann@two.test"}]`)
	f.catalog(f.t2, `{"name":"Wide","entries":[{"app":"gamma","mode":"available"}],"targets":{"all_devices":true}}`)
	if id, _, out := f.catalog(f.t2, `{"name":"Mine","entries":[{"app":"gamma","mode":"request"}],"targets":{"users":["ann@two.test"]}}`); id == 0 {
		t.Fatal(out)
	}
	f.exec(`INSERT INTO catalog_requests(device_id, app, username, status, install) VALUES ('d2', 'gamma', 'ann', 'approved', true)`)
	c := f.delivered("d2")
	if a, _ := findApp(c.Apps, "gamma"); a.Request != "" || a.Install {
		t.Fatalf("device section took ann's request: %+v", a)
	}
	if a, _ := findApp(userSection(c, "ann").Apps, "gamma"); a.Request != "approved" || !a.Install {
		t.Fatalf("ann's section: %+v", a)
	}
	// a request against the device section still counts for the device
	f.app("delta", 2, false)
	f.catalog(f.t2, `{"name":"Dev","entries":[{"app":"delta","mode":"request"}],"targets":{"all_devices":true}}`)
	f.exec(`INSERT INTO catalog_requests(device_id, app, username, status, install) VALUES ('d2', 'delta', 'ann', 'approved', true)`)
	if a, _ := findApp(f.delivered("d2").Apps, "delta"); a.Request != "approved" || !a.Install {
		t.Fatalf("device request: %+v", a)
	}
}

// TestRequestReachingCatalogs (FE-3, BE-6): pending requests name the
// catalogs the session may edit that reach the device or the requesting
// user, in the request list and on the device page.
func TestRequestReachingCatalogs(t *testing.T) {
	f := newCatalogFix(t)
	f.app("beta", 2, false)
	f.device("d2", 2, []string{"lab"}, `[{"username":"ann","email":"ann@two.test"}]`)
	f.device("d3", 3, nil, `[]`)
	lab, _, out := f.catalog(f.t2, `{"name":"Lab","entries":[],"targets":{"tags":["lab"]}}`)
	other, _, _ := f.catalog(f.t2, `{"name":"Office","entries":[],"targets":{"tags":["office"]}}`)
	mine, _, _ := f.catalog(f.t2, `{"name":"Ann","entries":[{"app":"beta","mode":"request"}],"targets":{"users":["ann@two.test"]}}`)
	shared, _, _ := f.catalog(f.root, `{"name":"All","shared":true,"entries":[],"targets":{"all_devices":true}}`)
	t3cat, _, _ := f.catalog(f.t3, `{"name":"Three","entries":[],"targets":{"all_devices":true}}`)
	if lab == 0 || other == 0 || mine == 0 || shared == 0 || t3cat == 0 {
		t.Fatal(out)
	}
	f.exec(`INSERT INTO catalog_requests(device_id, app, username) VALUES ('d2', 'beta', 'ann')`)
	f.exec(`INSERT INTO catalog_requests(device_id, flatpak, username, status) VALUES ('d2', 'org.test.Old', 'ann', 'denied')`)
	reach := func(call func(method, path, body string) (int, string)) map[string][]int64 {
		t.Helper()
		code, body := call("GET", "/api/v1/software/requests", "")
		var list struct{ Items []apiAppRequest }
		if err := json.Unmarshal([]byte(body), &list); code != 200 || err != nil {
			t.Fatalf("%d %s", code, body)
		}
		out := map[string][]int64{}
		for _, q := range list.Items {
			if q.ReachingCatalogs == nil {
				t.Fatalf("reaching_catalogs null: %s", body)
			}
			out[q.App+q.Flatpak] = q.ReachingCatalogs
		}
		return out
	}
	// tenant admin: own catalogs only, the shared one is not theirs to edit
	if got := reach(f.t2); !slices.Equal(got["beta"], []int64{lab, mine}) || len(got["org.test.Old"]) != 0 {
		t.Fatalf("tenant 2: %v (lab %d, mine %d)", got, lab, mine)
	}
	// global admin: the shared catalog too, never another tenant's
	// (and the seeded shared Standard catalog)
	if got := reach(f.root)["beta"]; !slices.Contains(got, lab) || !slices.Contains(got, mine) || !slices.Contains(got, shared) ||
		slices.Contains(got, other) || slices.Contains(got, t3cat) {
		t.Fatalf("global: %v", got)
	}
	_, body := f.t2("GET", "/api/v1/devices/d2/detail", "")
	var d struct {
		CatalogRequests []apiCatalogRequest `json:"catalog_requests"`
	}
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatal(err)
	}
	for _, q := range d.CatalogRequests {
		if want := map[string][]int64{"pending": {lab, mine}, "denied": {}}[q.Status]; !slices.Equal(q.ReachingCatalogs, want) || q.ReachingCatalogs == nil {
			t.Fatalf("device page %s: %v", q.Status, q.ReachingCatalogs)
		}
	}
}

// TestDeviceCatalogIcon (SRV-5): an agent gets icons of enabled apps its
// tenant may see and of its requests, nothing of other tenants.
func TestDeviceCatalogIcon(t *testing.T) {
	f := newCatalogFix(t)
	png := testPNG(t, 40)
	f.app("own", 2, false)
	f.app("foreign", 3, false)
	f.app("off", 2, false)
	f.app("asked", 2, false)
	f.exec(`UPDATE catalog_apps SET icon=$1 WHERE slug IN ('own', 'foreign', 'off', 'asked')`, png)
	f.exec(`UPDATE catalog_apps SET enabled=false WHERE slug IN ('off', 'asked')`)
	f.device("d2", 2, nil, `[]`)
	f.exec(`INSERT INTO catalog_requests(device_id, app, username) VALUES ('d2', 'asked', 'ann')`)
	get := func(slug string) int {
		r := httptest.NewRequest("GET", "/api/v1/catalog/icons/"+slug, nil)
		r.SetPathValue("id", slug)
		r = r.WithContext(context.WithValue(r.Context(), deviceKey, "d2"))
		w := httptest.NewRecorder()
		f.s.deviceCatalogIcon(w, r)
		return w.Code
	}
	for slug, want := range map[string]int{"own": 200, "foreign": 404, "off": 404, "asked": 200, "none": 404} {
		if got := get(slug); got != want {
			t.Errorf("%s: %d, want %d", slug, got, want)
		}
	}
}

// TestNewAppRequestLongID (NET-10): a Flatpak ID over 255 characters is
// refused instead of being cut, which slipped past the duplicate check.
func TestNewAppRequestLongID(t *testing.T) {
	f := newCatalogFix(t)
	f.device("d2", 2, nil, `[]`)
	long := "org.test." + strings.Repeat("a", 250)
	tx, err := f.db.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	for range 2 {
		if ok, err := recordNewAppRequest(f.ctx, tx, "d2", api.AppRequest{Flatpak: long, User: "ann"}, &api.Catalog{}); ok || err != nil {
			t.Fatalf("long ID recorded: %v %v", ok, err)
		}
	}
	if ok, err := recordNewAppRequest(f.ctx, tx, "d2", api.AppRequest{Flatpak: "org.test.Fine", User: "ann"}, &api.Catalog{}); !ok || err != nil {
		t.Fatalf("normal ID: %v %v", ok, err)
	}
}

// TestRequestLookupOrder (NET-5): Flatpaks never looked up come first, so
// none starves behind 500 others that keep failing.
func TestRequestLookupOrder(t *testing.T) {
	f := newCatalogFix(t)
	f.device("d2", 2, nil, `[]`)
	f.exec(`INSERT INTO catalog_requests(device_id, flatpak, username, meta_state, meta_at)
		SELECT 'd2', 'org.a.A' || i, 'ann', 'error', now() FROM generate_series(1, 500) i`)
	f.exec(`INSERT INTO catalog_requests(device_id, flatpak, username) VALUES ('d2', 'org.z.Z', 'ann')`)
	var asked atomic.Bool
	fakeFlathub(t, nil, nil, nil)
	inner := flathubClient.Transport
	flathubClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/org.z.Z") {
			asked.Store(true)
		}
		return inner.RoundTrip(r)
	})}
	if n := f.s.lookupRequestMeta(f.ctx, "", "error"); n != 500 {
		t.Fatalf("looked up %d", n)
	}
	if !asked.Load() {
		t.Fatal("the new request starved behind 500 failing ones")
	}
}

// TestFetchIconsStopsOnFailure (NET-1): the repository icon is tried only
// for apps Flathub does not know; a Flathub failure ends the run.
func TestFetchIconsStopsOnFailure(t *testing.T) {
	f := newCatalogFix(t)
	f.exec(`UPDATE catalog_apps SET icon_tried=now()`) // the seeded apps are out of the way
	f.exec(`INSERT INTO catalog_apps(slug, name, sources) VALUES
		('a1', 'A1', '[{"kind":"flatpak","flatpak":"org.t.Gone"}]'),
		('a2', 'A2', '[{"kind":"flatpak","flatpak":"org.t.Down"}]'),
		('a3', 'A3', '[{"kind":"flatpak","flatpak":"org.t.Later"}]')`)
	repoIcon := "https://dl.flathub.org/repo/appstream/x86_64/icons/128x128/"
	var calls []string
	var down atomic.Bool
	down.Store(true)
	flathubPause.Store(0)
	t.Cleanup(func() { flathubPause.Store(0) })
	old := flathubClient
	t.Cleanup(func() { flathubClient = old })
	png := testPNG(t, 50)
	flathubClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.String())
		code, body := http.StatusNotFound, []byte(`{}`)
		switch {
		case r.URL.String() == repoIcon+"org.t.Gone.png":
			code, body = http.StatusOK, png
		case strings.HasSuffix(r.URL.Path, "/org.t.Down") && down.Load():
			code = http.StatusInternalServerError
		}
		return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}, nil
	})}
	f.s.fetchIcons(f.ctx)
	want := []string{flathubAPI + "/appstream/org.t.Gone", repoIcon + "org.t.Gone.png", flathubAPI + "/appstream/org.t.Down"}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls %v, want %v", calls, want)
	}
	var withIcon int
	_ = f.db.QueryRow(f.ctx, `SELECT count(*) FROM catalog_apps WHERE slug IN ('a1', 'a2', 'a3') AND icon IS NOT NULL`).Scan(&withIcon)
	if withIcon != 1 {
		t.Fatalf("icons: %d", withIcon)
	}
	var tried int
	_ = f.db.QueryRow(f.ctx, `SELECT count(*) FROM catalog_apps WHERE slug IN ('a2', 'a3') AND icon_tried IS NULL`).Scan(&tried)
	if tried != 2 {
		t.Fatal("apps after the failure were marked as tried")
	}
}

// TestFlathubRedirect (NET-2): redirects stay on Flathub over HTTPS.
func TestFlathubRedirect(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://dl.flathub.org/media/x.png":  true,
		"https://flathub.org/api/v2/x":        true,
		"http://flathub.org/api/v2/x":         false,
		"https://evil.test/x":                 false,
		"https://flathub.org.evil.test/x":     false,
		"https://user:pw@dl.flathub.org/x":    false,
		"https://notflathub.org/x":            false,
		"https://169.254.169.254/latest/meta": false,
	} {
		p, _ := url.Parse(u)
		if err := flathubRedirect(&http.Request{URL: p}, nil); (err == nil) != ok {
			t.Errorf("%s: %v", u, err)
		}
	}
	p, _ := url.Parse("https://flathub.org/x")
	if flathubRedirect(&http.Request{URL: p}, make([]*http.Request, 5)) == nil {
		t.Error("endless redirects followed")
	}
}

// TestFlathubBusy (NET-3): a 429 pauses every call for Retry-After without
// asking Flathub again.
func TestFlathubBusy(t *testing.T) {
	flathubPause.Store(0)
	t.Cleanup(func() { flathubPause.Store(0) })
	old := flathubClient
	t.Cleanup(func() { flathubClient = old })
	var calls atomic.Int32
	flathubClient = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		h := http.Header{}
		h.Set("Retry-After", "120")
		return &http.Response{StatusCode: http.StatusTooManyRequests, Status: "429", Body: io.NopCloser(strings.NewReader("")), Header: h}, nil
	})}
	var a struct{}
	for range 3 {
		if err := flathubJSON(context.Background(), http.MethodGet, "/appstream/org.t.A", nil, &a); !errors.Is(err, errFlathubBusy) {
			t.Fatalf("err %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("Flathub asked %d times", calls.Load())
	}
	if left := time.Until(time.Unix(0, flathubPause.Load())); left < 110*time.Second || left > 121*time.Second {
		t.Fatalf("pause %v", left)
	}
	// an HTTP date, and an absurd value is capped at an hour
	flathubPause.Store(0)
	pauseFlathub(&http.Response{Header: http.Header{"Retry-After": {time.Now().Add(30 * time.Second).UTC().Format(http.TimeFormat)}}})
	if left := time.Until(time.Unix(0, flathubPause.Load())); left < 25*time.Second || left > 31*time.Second {
		t.Fatalf("date pause %v", left)
	}
	flathubPause.Store(0)
	pauseFlathub(&http.Response{Header: http.Header{"Retry-After": {"999999999"}}})
	if left := time.Until(time.Unix(0, flathubPause.Load())); left > time.Hour {
		t.Fatalf("pause not capped: %v", left)
	}
}

// TestEachFlathubPanic (SRV-6): a panic on one item costs only that item.
func TestEachFlathubPanic(t *testing.T) {
	s := loadTestServer(nil)
	var done atomic.Int32
	eachFlathub(s, []int{1, 2, 3, 4, 5, 6, 7, 8}, func(i int) {
		if i%3 == 0 {
			panic("unexpected Flathub data")
		}
		done.Add(1)
	})
	if done.Load() != 6 {
		t.Fatalf("done %d", done.Load())
	}
}

// TestRefreshOneInstance (SRV-6): a refresh another instance runs (its
// advisory lock) answers 409 here instead of running twice.
func TestRefreshOneInstance(t *testing.T) {
	f := newCatalogFix(t)
	unlock, err := clusterLock(f.ctx, f.db, lockCatalogRefresh, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.refreshCatalogMeta(f.ctx, "root@msp.test"); !errors.Is(err, errRefreshRunning) {
		t.Fatalf("err %v", err)
	}
	unlock()
	// a kicked lookup that cannot get the lock lets the next kick start one (R-MIG-4)
	unlock, err = clusterLock(f.ctx, f.db, lockCatalogLookup, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.s.metaKick.Store(true)
	short, stop := context.WithTimeout(f.ctx, 200*time.Millisecond)
	f.s.lookupRequestMeta(short, "")
	stop()
	unlock()
	if f.s.metaKick.Load() {
		t.Fatal("metaKick stuck after the lock was busy")
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	f.s.life.Store(&ctx)
	if f.s.lifeCtx().Err() == nil {
		t.Fatal("lookups kicked by check ins do not end with the server")
	}
}

// TestCheckinGzip (VPN-3): big answers are gzip compressed for clients that
// accept it, small ones and others stay plain.
func TestCheckinGzip(t *testing.T) {
	big := map[string]string{"catalog": strings.Repeat("Firefox web browser ", 2000)}
	for _, tc := range []struct {
		accept string
		v      any
		gz     bool
	}{{"gzip", big, true}, {"br, gzip;q=0.5", big, true}, {"gzip;q=0", big, false}, {"", big, false}, {"gzip", map[string]string{"a": "b"}, false}} {
		r := httptest.NewRequest("POST", "/api/v1/checkin", nil)
		r.Header.Set("Accept-Encoding", tc.accept)
		w := httptest.NewRecorder()
		writeJSONGzip(w, r, tc.v)
		body := w.Body.Bytes()
		if gz := w.Header().Get("Content-Encoding") == "gzip"; gz != tc.gz {
			t.Fatalf("%q: gzip %v", tc.accept, gz)
		}
		if tc.gz {
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if body, err = io.ReadAll(zr); err != nil {
				t.Fatal(err)
			}
			if w.Body.Len() > len(body)/4 {
				t.Fatalf("barely compressed: %d of %d", w.Body.Len(), len(body))
			}
		}
		var got map[string]string
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("%q: %v", tc.accept, err)
		}
	}
}
