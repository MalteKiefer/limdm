package api

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Older agents and servers must see the same bytes: the new fields are
// omitted when empty and the signed message ignores the display name.
func TestCatalogUsersWire(t *testing.T) {
	app := CatalogApp{ID: "gimp", Name: "GIMP", Mode: AppAvailable, Sources: []AppSource{{Kind: "flatpak", Flatpak: "org.gimp.GIMP"}}, Seq: 7}
	b, _ := json.Marshal(Catalog{Apps: []CatalogApp{app}, Requests: []RequestState{{Flatpak: "org.a.B"}}})
	for _, k := range []string{`"users"`, `"catalog"`, `"user"`} {
		if bytes.Contains(b, []byte(k)) {
			t.Errorf("empty %s sent: %s", k, b)
		}
	}
	if b, _ := json.Marshal(AppState{ID: "gimp"}); bytes.Contains(b, []byte(`"user"`)) {
		t.Errorf("empty user sent: %s", b)
	}

	named := app
	named.Catalog = "Design"
	if !bytes.Equal(CatalogAppSigned(app), CatalogAppSigned(named)) {
		t.Fatal("catalog name changes the signed message")
	}
	if !strings.HasPrefix(string(CatalogAppSigned(app)), "limdm-catalog-app-v1\n") {
		t.Fatal("message type changed")
	}

	in := `{"apps":[],"users":[{"username":"anna","apps":[{"id":"gimp","name":"GIMP","mode":"required","catalog":"Design","sources":[{"kind":"flatpak","flatpak":"org.gimp.GIMP"}]}],"requests":[{"flatpak":"org.a.B","name":"B","status":"pending","user":"anna"}]}],"hash":"h"}`
	var c Catalog
	if err := json.Unmarshal([]byte(in), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Users) != 1 || c.Users[0].Username != "anna" || c.Users[0].Apps[0].Catalog != "Design" || c.Users[0].Requests[0].User != "anna" {
		t.Fatalf("decoded %+v", c)
	}
}

func TestCatalogAllFlatpaks(t *testing.T) {
	fp := func(id, remote string) CatalogApp {
		return CatalogApp{Sources: []AppSource{{Kind: "flatpak", Flatpak: id, Remote: remote}}}
	}
	c := Catalog{
		Apps: []CatalogApp{fp("org.mozilla.firefox", "")},
		Users: []UserCatalog{
			{Username: "anna", Apps: []CatalogApp{fp("org.gimp.GIMP", ""), fp("org.x.Y", "fedora")}},
			{Username: "ben", Apps: []CatalogApp{fp("org.inkscape.Inkscape", "flathub")}},
		},
	}
	if f := c.Flatpaks("flathub"); !slices.Equal(f, []string{"org.mozilla.firefox"}) {
		t.Errorf("device: %v", f)
	}
	if f := c.Users[0].Flatpaks("flathub"); !slices.Equal(f, []string{"org.gimp.GIMP"}) {
		t.Errorf("anna: %v", f)
	}
	if f := c.AllFlatpaks("flathub"); !slices.Equal(f, []string{"org.mozilla.firefox", "org.gimp.GIMP", "org.inkscape.Inkscape"}) {
		t.Errorf("all: %v", f)
	}
	if f := c.AllFlatpaks("fedora"); !slices.Equal(f, []string{"org.x.Y"}) {
		t.Errorf("fedora: %v", f)
	}
}
