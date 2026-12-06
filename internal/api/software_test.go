package api

import (
	"strconv"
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
		{Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh\ntrue", TimeoutMinutes: MaxPkgManagerTimeout, PkgManager: true}},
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
		"timeout":             {Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh\ntrue", TimeoutMinutes: 61}},
		"check timeout":       {Kind: AppKindScript, Install: sh("true"), Check: &Hook{Body: "#!/bin/sh\ntrue", TimeoutMinutes: 2}},
		"pkg manager cap":     {Kind: AppKindFlatpak, Flatpak: "org.test.App", Post: &Hook{Body: "#!/bin/sh\ntrue", TimeoutMinutes: 20, PkgManager: true}},
		"pkg manager install": {Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh\ntrue", PkgManager: true}}, // the 30 minute default is over the cap
		"musl spelling":       {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "xbps", Arch: "x86_64-musl-musl", Size: 9}}},
		"budget":              {Kind: AppKindScript, Install: &Hook{Body: "#!/bin/sh\ntrue", TimeoutMinutes: 60}, Pre: sh("true")},
		"limdm param":         {Kind: AppKindScript, Install: sh("true"), Params: map[string]string{"limdm_x": "1"}},
		"param prefix":        {Kind: AppKindScript, Install: sh("true"), Params: map[string]string{"PARAM_X": "1"}},
		"param and secret":    {Kind: AppKindScript, Install: sh("true"), Params: map[string]string{"X": "1"}, Secrets: []SecretRef{{Name: "X", Version: 1}}},
		"secret version 0":    {Kind: AppKindScript, Install: sh("true"), Secrets: []SecretRef{{Name: "X"}}},
		"params no script":    {Kind: AppKindPackage, Debian: "zoom", Params: map[string]string{"X": "1"}},
		"script no install":   {Kind: AppKindScript},
		"install on package":  {Kind: AppKindPackage, Debian: "zoom", Install: sh("true")},
		"rpm no family":       {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "rpm", Arch: "x86_64", Size: 9}}},
		"deb on fedora":       {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "deb", Arch: "any", Size: 9, Families: []string{"fedora"}}}},
		"file upload":         {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "file", Arch: "any", Size: 9}}},
		"no arch":             {Kind: AppKindUpload, Uploads: []ArtifactRef{{SHA256: sha, Kind: "deb", Size: 9}}},
		"unknown family":      {Kind: AppKindPackage, Packages: map[string]string{"gentoo": "zoom"}},
		"bad names":           {Kind: AppKindPackage, Packages: map[string]string{"arch": "zoom;rm"}},
	}
	// a hook with nothing after its interpreter line exits 0 without doing
	// anything: an empty check would mark the app installed (novice H1)
	for _, phase := range HookPhases {
		for _, b := range []string{"#!/bin/sh", "#!/bin/sh\n", "#!/bin/sh\n \t\n\r\n"} {
			src := AppSource{Kind: AppKindScript, Install: sh("true")}
			h := &Hook{Body: b, TimeoutMinutes: 1}
			switch phase {
			case HookCheck:
				src.Check = h
			case HookPre:
				src.Pre = h
			case HookPost:
				src.Post = h
			case HookInstall:
				src.Install = h
			case HookUninstall:
				src.Uninstall = h
			}
			bad["empty "+phase+" "+strconv.Quote(b)] = src
		}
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

// TestHasScriptBodyComments: comments and blank lines after the interpreter
// line are no commands (an empty check would mark the app installed).
func TestHasScriptBodyComments(t *testing.T) {
	for body, want := range map[string]bool{
		"#!/bin/sh\n# todo":                  false,
		"#!/bin/sh\n\n  # later\n\t\n":       false,
		"#!/bin/sh\n# check\ntest -x /bin/x": true,
		"#!/bin/sh\n  true # ok":             true,
	} {
		if got := hasScriptBody(body); got != want {
			t.Errorf("%q: %v", body, got)
		}
	}
	h := &Hook{Body: "#!/bin/sh\n# todo\n", TimeoutMinutes: 1}
	if err := validateHook(h, HookCheck); err == nil {
		t.Fatal("comment only check accepted")
	}
}
