package agent

import (
	"slices"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestRequestDecisions(t *testing.T) {
	old := &api.Catalog{Apps: []api.CatalogApp{{ID: "slack", Name: "Slack", Request: "pending"}, {ID: "zoom", Name: "Zoom", Request: "pending"}, {ID: "gimp", Request: "approved"}},
		Requests: []api.RequestState{{Flatpak: "org.example.Notes", Name: "Notes", Status: "pending"}}}
	cur := &api.Catalog{Apps: []api.CatalogApp{{ID: "slack", Name: "Slack", Request: "approved", Install: true}, {ID: "zoom", Name: "Zoom", Request: "pending"}, {ID: "gimp", Request: "approved"}},
		Requests: []api.RequestState{{Flatpak: "org.example.Notes", Name: "Notes", Status: "denied"}}}
	got := requestDecisions(old, cur)
	want := []requestDecision{{Name: "Slack", Status: "approved", Install: true}, {Name: "Notes", Status: "denied"}}
	if !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
	if requestDecisions(nil, cur) != nil {
		t.Fatal("no old catalog, no decisions")
	}
	now := time.Now()
	if requestPolling(0, now) || !requestPolling(now.Add(-time.Hour).Unix(), now) || requestPolling(now.Add(-25*time.Hour).Unix(), now) {
		t.Fatal("fast polling only while a request is open, for at most a day")
	}
}

func TestNotifyText(t *testing.T) {
	if got := notifyText("<a href=\"https://evil.example\">Update</a>\n\x1b[1mNow & here"); got != "&lt;a href=&#34;https://evil.example&#34;&gt;Update&lt;/a&gt;[1mNow &amp; here" {
		t.Fatalf("%q", got)
	}
}

func TestAutoInstall(t *testing.T) {
	a := &Agent{}
	req := api.CatalogApp{ID: "slack", Mode: api.AppOnRequest, Request: "approved", Install: true}
	if !a.autoInstall(api.CatalogApp{ID: "vpn", Mode: api.AppRequired}, false) || !a.autoInstall(req, false) {
		t.Fatal("required or approved with install not installed")
	}
	if a.autoInstall(api.CatalogApp{ID: "gimp", Mode: api.AppOnRequest, Request: "approved"}, false) {
		t.Fatal("approval without install installed")
	}
	all := api.CatalogApp{ID: "notes", Mode: api.AppAvailable, Request: "approved", Install: true}
	if !a.autoInstall(all, false) {
		t.Fatal("approved for everyone with install: not installed the first time")
	}
	a.autoInstall(all, true) // installed
	if a.autoInstall(all, false) {
		t.Fatal("available app installed again after the user removed it")
	}
	done := all
	done.Install = false // the server got the install report
	a.autoInstall(done, false)
	if !a.autoInstall(all, false) {
		t.Fatal("a new approval with install after a removal does not install")
	}
}
