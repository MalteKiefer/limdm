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

func TestValidate049(t *testing.T) {
	sh := func(body string) *Hook { return &Hook{Body: "#!/bin/sh\n" + body} }
	sha := strings.Repeat("a", 64)
	ok := []AppSource{
		{Kind: AppKindPackage, Packages: map[string]string{"arch": "zoom", "alpine": "zoom"}},
		{Kind: AppKindScript, Install: sh("true"), Check: &Hook{Body: "#!/bin/sh\nexit 0", TimeoutMinutes: 1}, Params: map[string]string{"VERSION": "1"}},
		{Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "rpm", Arch: "x86_64", Size: 9, Families: []string{"suse"}}}, Post: sh("true"),
			Secrets: []SecretRef{{Name: "TOKEN", Version: 1}}, AllowReboot: true},
		{Kind: AppKindFlatpak, Flatpak: "org.test.App", Pre: sh("true")},
		{Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh", TimeoutMinutes: MaxPkgManagerTimeout, PkgManager: true}},
		{Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "xbps", Arch: "x86_64-musl", Size: 9}}},
	}
	for i, s := range ok {
		a := CatalogApp{ID: "x", Name: "X", Mode: AppAvailable, Sources: []AppSource{s}}
		if err := a.Validate(); err != nil {
			t.Errorf("ok %d: %v", i, err)
		}
	}
	bad := map[string]AppSource{
		"no shebang":          {Kind: AppKindScript, Install: &Hook{Body: "echo hi"}},
		"empty shebang":       {Kind: AppKindScript, Install: &Hook{Body: "#!\necho"}},
		"too long":            {Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh\n" + strings.Repeat("x", MaxHookBody)}},
		"timeout":             {Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh", TimeoutMinutes: 61}},
		"check timeout":       {Kind: AppKindScript, Install: sh(""), Check: &Hook{Body: "#!/bin/sh", TimeoutMinutes: 2}},
		"pkg manager cap":     {Kind: AppKindFlatpak, Flatpak: "org.test.App", Post: &Hook{Body: "#!/bin/sh", TimeoutMinutes: 20, PkgManager: true}},
		"pkg manager install": {Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh", PkgManager: true}}, // the 30 minute default is over the cap
		"musl spelling":       {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "xbps", Arch: "x86_64-musl-musl", Size: 9}}},
		"budget":              {Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh", TimeoutMinutes: 60}, Pre: sh("")},
		"limdm param":         {Kind: AppKindScript, Install: sh(""), Params: map[string]string{"limdm_x": "1"}},
		"param prefix":        {Kind: AppKindScript, Install: sh(""), Params: map[string]string{"PARAM_X": "1"}},
		"param and secret":    {Kind: AppKindScript, Install: sh(""), Params: map[string]string{"X": "1"}, Secrets: []SecretRef{{Name: "X", Version: 1}}},
		"secret version 0":    {Kind: AppKindScript, Install: sh(""), Secrets: []SecretRef{{Name: "X"}}},
		"params no script":    {Kind: AppKindPackage, Debian: "zoom", Params: map[string]string{"X": "1"}},
		"script no install":   {Kind: AppKindScript},
		"install on package":  {Kind: AppKindPackage, Debian: "zoom", Install: sh("")},
		"rpm no family":       {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "rpm", Arch: "x86_64", Size: 9}}},
		"deb on fedora":       {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "deb", Arch: "any", Size: 9, Families: []string{"fedora"}}}},
		"file upload":         {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "file", Arch: "any", Size: 9}}},
		"no arch":             {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "deb", Size: 9}}},
		"unknown family":      {Kind: AppKindPackage, Packages: map[string]string{"gentoo": "zoom"}},
		"bad names":           {Kind: AppKindPackage, Packages: map[string]string{"arch": "zoom;rm"}},
	}
	for name, s := range bad {
		a := CatalogApp{ID: "x", Name: "X", Mode: AppAvailable, Sources: []AppSource{s}}
		if err := a.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// recurring scripts reserve the prefixes too
	if ValidateScriptParams(map[string]string{"Param_A": "1"}, 0) == nil {
		t.Error("PARAM_ prefix accepted")
	}
}
