package api

import (
	"strings"
	"testing"
)

// The 0.49 source fields stay out of the signed message of an older app,
// so its stored signature still verifies.
func TestCatalogAppSignedStableFor049(t *testing.T) {
	a := CatalogApp{ID: "zoom", Name: "Zoom", Mode: AppAvailable, Sources: []AppSource{{Kind: "package", Debian: "zoom", Fedora: "zoom"}}}
	want := `limdm-catalog-app-v1` + "\n" + `{"id":"zoom","name":"Zoom","mode":"available","sources":[{"kind":"package","debian":"zoom","fedora":"zoom"}]}`
	if got := string(CatalogAppSigned(a)); got != want {
		t.Fatalf("got %s", got)
	}
	if RootRisk(a) {
		t.Fatal("package app is no root risk")
	}
	a.Sources[0].Post = &Hook{Body: "#!/bin/sh\ntrue\n"}
	if !RootRisk(a) || !strings.Contains(string(CatalogAppSigned(a)), `"post":{"body"`) {
		t.Fatal("a hook makes a signed root risk app")
	}
	if !RootRisk(CatalogApp{Sources: []AppSource{{Kind: AppKindUpload}}}) {
		t.Fatal("upload is root risk")
	}
}
