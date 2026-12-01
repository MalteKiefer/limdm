package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

func decl(id, typ, payload string) Declaration {
	return Declaration{Identifier: id, Type: typ, Payload: json.RawMessage(payload)}
}

func TestItemValidate(t *testing.T) {
	for _, it := range DefaultLibrary() {
		if err := it.Validate(); err != nil {
			t.Fatalf("default item %s invalid: %v", it.Name, err)
		}
	}
	bad := []LibraryItem{
		{Name: "p", Type: TypePackages, Payload: json.RawMessage(`{"install":["-o Dpkg::Pre-Invoke=evil"]}`)}, // option injection
		{Name: "f", Type: TypeFiles, Payload: json.RawMessage(`{"files":[{"path":"/etc/../root/x","content":""}]}`)},
		{Name: "u", Type: TypeUpdates, Payload: json.RawMessage(`{"mode":"sometimes"}`)},
		{Name: "x", Type: "com.limdm.unknown", Payload: json.RawMessage(`{}`)},
		{Name: "c", Type: TypeCompliance, Payload: json.RawMessage(`{"level":1,"typo":true}`)}, // unknown field
		{Name: "w", Type: TypeFirewall, Payload: json.RawMessage(`{"enforce":true,"allow":["22/tcp; rm -rf /"]}`)},
		{Name: "", Type: TypeAgent, Payload: json.RawMessage(`{"checkin_seconds":300}`)},
	}
	for _, it := range bad {
		if err := it.Validate(); err == nil {
			t.Errorf("%q accepted", it.Name)
		}
	}
}

func TestComposeSkipsInvalid(t *testing.T) {
	p, st := Compose([]Declaration{decl("u", TypeUpdates, `{"mode":"bad"}`), decl("s", TypeScreenLock, `{"idle_seconds":120}`)})
	if p.Updates.Mode != "" || st[0].Valid || p.ScreenLockSeconds != 120 || !st[1].Valid {
		t.Fatalf("got %+v %+v", p, st)
	}
}

func TestDefaultDeclarations(t *testing.T) {
	p, st := Compose(DefaultDeclarations())
	if p.Compliance.Level != 1 || p.Updates.Mode != "security" || p.ScreenLockSeconds != 300 {
		t.Fatalf("baseline: %+v", p)
	}
	for _, s := range st {
		if !s.Valid {
			t.Fatalf("invalid default declaration %+v", s)
		}
	}
}

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"24.04", "22.04", 1}, {"12", "12.0", 0}, {"v1.10.0", "1.9.9", 1}, {"41", "42", -1}, {"1.2.0-rc1", "1.2.0", -1}, {"1.2.0", "1.2.0-rc.1", 1},
		{"1.2.0-rc.1", "1.2.0-rc.2", -1}, {"1.2.0-3-gabc123", "1.2.0", 0}, {"1.2.0-dirty", "1.2.0", 0}, {"1.2.0+build", "1.2.0", 0}, {"1.2.1-rc1", "1.2.0", 1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s = %d", c.a, c.b, got)
		}
	}
}

func TestReleaseSums(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := strings.Repeat("ab", 32)
	sums := sum + "  limdm-agent_0.8.0_linux_amd64.deb\n" + strings.Repeat("cd", 32) + "  limdm-server_0.8.0_linux_amd64.deb\n"
	sig := SignSums(priv, sums)
	if VerifySums(pub, sums, sig) != nil {
		t.Fatal("valid signature rejected")
	}
	if VerifySums(pub, sums+"x", sig) == nil || VerifySums(pub, sums, "") == nil {
		t.Fatal("tampered or unsigned sums accepted")
	}
	if got, err := SumsEntry(sums, PackageName("0.8.0", "amd64", "deb")); err != nil || got != sum {
		t.Fatalf("entry: %q %v", got, err)
	}
	if _, err := SumsEntry(sums, "limdm-agent_0.8.0_linux_arm64.rpm"); err == nil {
		t.Fatal("missing entry found")
	}
	if !PackageRe.MatchString("limdm-agent_0.8.0_linux_arm64.rpm") || PackageRe.MatchString("../x.deb") {
		t.Fatal("package name pattern")
	}
	for name, want := range map[string]bool{
		PackageName("0.8.0", "amd64", "xbps"):           true,
		PackageName("0.8.0-rc.1", "arm64-musl", "xbps"): true,
		"limdm-agent_0.8.0_linux_amd64-glibc.xbps":      false,
		"limdm-agent_0.8.0_linux_x86_64.xbps":           false,
		"limdm-agent-0.8.0_1.x86_64.xbps":               false,
	} {
		if m := PackageRe.FindStringSubmatch(name); (m != nil) != want || (want && m[1] != strings.SplitN(name, "_", 3)[1]) {
			t.Errorf("%s: match %v", name, m)
		}
	}
}

func TestFilesRejectsDangerousTargets(t *testing.T) {
	for name, payload := range map[string]string{
		"setuid":        `{"files":[{"path":"/usr/local/bin/x","content":"x","mode":"4755"}]}`,
		"user home":     `{"files":[{"path":"/home/anna/.bashrc","content":"x"}]}`,
		"world tmp":     `{"files":[{"path":"/tmp/x","content":"x"}]}`,
		"relative path": `{"files":[{"path":"etc/x","content":"x"}]}`,
	} {
		if (LibraryItem{Name: "x", Type: TypeFiles, Payload: json.RawMessage(payload)}).Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := (LibraryItem{Name: "x", Type: TypeFiles, Payload: json.RawMessage(`{"files":[{"path":"/etc/issue","content":"x","mode":"0644"}]}`)}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPrivacyDefault(t *testing.T) {
	p, _ := Compose(nil)
	if p.Privacy.NetworkInfo || p.Privacy.LoggedInUsers {
		t.Fatal("without a privacy declaration nothing personal is collected")
	}
	p, _ = Compose([]Declaration{{Identifier: "p", Type: TypePrivacy, Payload: []byte(`{"network_info":true}`)}})
	if !p.Privacy.NetworkInfo || p.Privacy.LoggedInUsers {
		t.Fatalf("declaration switches only network_info on: %+v", p.Privacy)
	}
}

func TestDiskEncryptionExclude(t *testing.T) {
	d := &DiskEncryption{Exclude: []string{"/boot"}}
	for m, want := range map[string]bool{"/boot": true, "/boot/efi": true, "/bootx": false, "/": false, "/home": false} {
		if d.Excluded(m) != want {
			t.Errorf("%s: %v", m, !want)
		}
	}
	for payload, ok := range map[string]bool{
		`{"escrow":true,"rotate_after_view":false,"require_all":true,"exclude":["/boot"]}`: true,
		`{"escrow":true,"rotate_after_view":false,"exclude":["/"]}`:                        false,
		`{"escrow":true,"rotate_after_view":false,"exclude":["boot"]}`:                     false,
		`{"escrow":true,"rotate_after_view":false,"exclude":["/boot/../etc"]}`:             false,
	} {
		_, st := Compose([]Declaration{{Identifier: "d", Type: TypeDiskEncryption, Payload: []byte(payload)}})
		if st[0].Valid != ok {
			t.Errorf("%s: valid=%v", payload, st[0].Valid)
		}
	}
}

func TestFlatpakScope(t *testing.T) {
	for payload, ok := range map[string]bool{
		`{"remotes":[{"name":"flathub","url":"https://dl.flathub.org/repo/flathub.flatpakrepo","scope":"user"}],"install":[],"remove":[]}`:  true,
		`{"remotes":[{"name":"flathub","url":"https://dl.flathub.org/repo/flathub.flatpakrepo","scope":"other"}],"install":[],"remove":[]}`: false,
		`{"remotes":[{"name":"flathub","url":"https://dl.flathub.org/repo/","disabled":true}],"install":[],"remove":[]}`:                    true,
	} {
		_, st := Compose([]Declaration{{Identifier: "f", Type: TypeFlatpak, Payload: []byte(payload)}})
		if st[0].Valid != ok {
			t.Errorf("%s: valid=%v", payload, st[0].Valid)
		}
	}
}

func TestCatalogRemotes(t *testing.T) {
	for r, ok := range map[CatalogRemote]bool{
		{Name: "flathub", URL: "https://dl.flathub.org/repo/flathub.flatpakrepo", State: "allowed"}: true,
		{Name: "fedora", URL: "oci+https://registry.fedoraproject.org", State: "blocked"}:           true,
		{Name: "evil", URL: "http://plain.example/repo", State: "allowed"}:                          false,
		{Name: "bad name", URL: "https://x.example", State: "allowed"}:                              false,
		{Name: "x", URL: "https://x.example", State: "maybe"}:                                       false,
		{Name: "x", URL: "https://x.example/a b", State: "allowed"}:                                 false,
	} {
		if (r.Validate() == nil) != ok {
			t.Errorf("%+v: valid=%v", r, !ok)
		}
	}
	for fedora, ok := range map[string]bool{"NetworkManager-openconnect-gnome perl-DBI": true, "a;b": false} {
		app := CatalogApp{ID: "vpn", Name: "VPN", Mode: AppAvailable, Sources: []AppSource{{Kind: "package", Debian: "vpn", Fedora: fedora}}, Detect: []string{"python3-PyYAML"}}
		if (app.Validate() == nil) != ok {
			t.Errorf("%s: valid=%v", fedora, !ok)
		}
	}
	c := Catalog{Apps: []CatalogApp{
		{Sources: []AppSource{{Kind: "flatpak", Flatpak: "org.mozilla.firefox"}}},
		{Sources: []AppSource{{Kind: "flatpak", Flatpak: "org.fedoraproject.Thing", Remote: "fedora"}}},
	}}
	if f := c.Flatpaks("flathub"); len(f) != 1 || f[0] != "org.mozilla.firefox" {
		t.Fatalf("flathub: %v", f)
	}
	if f := c.Flatpaks("fedora"); len(f) != 1 || f[0] != "org.fedoraproject.Thing" {
		t.Fatalf("fedora: %v", f)
	}
}

func TestUserAndSoftwareCommands(t *testing.T) {
	ok := UserCommand{Username: "anna", FullName: "Anna Muster", Password: "correct horse battery"}
	if err := ok.Validate("user_create"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []UserCommand{{Username: "root", Password: "correct horse battery"}, {Username: "Anna", Password: "correct horse battery"},
		{Username: "anna", Password: "short"}, {Username: "anna", FullName: "a:b", Password: "correct horse battery"}} {
		if bad.Validate("user_create") == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if (UserCommand{Username: "anna"}).Validate("user_admin") != nil {
		t.Fatal("admin change needs no password")
	}
	// commands on existing accounts take the names distributions create
	// (dots, upper case); user_create keeps the strict pattern
	for _, n := range []string{"max.mustermann", "Anna"} {
		if err := (UserCommand{Username: n}).Validate("user_lock"); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	for _, n := range []string{"-r", "a b", "a:b", "a,b", "root", "1001", ".hidden", ""} {
		if (UserCommand{Username: n}).Validate("user_unlock") == nil {
			t.Errorf("accepted %q", n)
		}
	}
	for _, r := range []SoftwareRemove{{Kind: "package", Name: "vlc"}, {Kind: "snap", Name: "firefox"}, {Kind: "flatpak", Name: "org.gimp.GIMP", Installation: "system"},
		{Kind: "flatpak", Name: "org.gimp.GIMP", Installation: "anna"}, {Kind: "appimage", Name: "/home/anna/Applications/Obsidian.AppImage"}, {Kind: "appimage", Name: "~/Obsidian.AppImage"}, {Kind: "appimage", Name: "/var/home/anna/x.AppImage"},
		{Kind: "package", Name: "evince", Also: []string{"gnome-core", "libevince4"}}} {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	for _, r := range []SoftwareRemove{{Kind: "package", Name: "-rf /"}, {Kind: "appimage", Name: "/etc/passwd"}, {Kind: "appimage", Name: "/home/anna/../../etc/x.AppImage"}, {Kind: "appimage", Name: "~/a/x.AppImage"},
		{Kind: "flatpak", Name: "org.gimp.GIMP", Installation: "../root"}, {Kind: "rpm", Name: "vlc"},
		{Kind: "package", Name: "evince", Also: []string{"-y"}}, {Kind: "snap", Name: "firefox", Also: []string{"x"}}} {
		if r.Validate() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}

func TestLoginCanBeSwitchedOff(t *testing.T) {
	on := Declaration{Identifier: "sso", Type: TypeLogin, Payload: []byte(`{"issuer":"https://accounts.google.com","client_id":"x","mode":"session","reverify_hours":24,"offline_grace_hours":360}`)}
	off := Declaration{Identifier: "servers", Type: TypeLogin, Payload: []byte(`{"enabled":false}`)}
	p, st := Compose([]Declaration{on})
	if !p.Login.Enabled || !p.Login.Session() || p.Login.GraceHours != 168 || !st[0].Valid {
		t.Fatalf("on: %+v %+v", p.Login, st)
	}
	p, st = Compose([]Declaration{on, off})
	if p.Login.Enabled || !st[1].Valid {
		t.Fatalf("off must win: %+v %+v", p.Login, st)
	}
	if _, st := Compose([]Declaration{{Identifier: "bad", Type: TypeLogin, Payload: []byte(`{"issuer":"https://a","client_id":"x","mode":"login","offline_grace_hours":9999}`)}}); st[0].Valid {
		t.Fatal("grace above 720 hours accepted")
	}
}

func TestLoginModes(t *testing.T) {
	d := func(payload string) Declaration {
		return Declaration{Identifier: "sso", Type: TypeLogin, Payload: []byte(payload)}
	}
	p, st := Compose([]Declaration{d(`{"issuer":"https://accounts.google.com","client_id":"x"}`)})
	if !st[0].Valid || p.Login.Mode != "session" || !p.Login.LocalPassword || p.Login.ReverifyHours != 720 || p.Login.GraceHours != 168 {
		t.Fatalf("session defaults: %+v %+v", p.Login, st)
	}
	// a pre 0.11 item (local_password, no mode) keeps SSO at every login
	p, st = Compose([]Declaration{d(`{"issuer":"https://a","client_id":"x","local_password":false}`)})
	if !st[0].Valid || p.Login.Session() || p.Login.LocalPassword {
		t.Fatalf("legacy item: %+v %+v", p.Login, st)
	}
	if _, st := Compose([]Declaration{d(`{"issuer":"https://a","client_id":"x","mode":"kiosk"}`)}); st[0].Valid {
		t.Fatal("unknown mode accepted")
	}
	p, st = Compose([]Declaration{d(`{"issuer":"https://a","client_id":"x","mode":"login","local_password":true,"reverify_hours":24}`)})
	if !st[0].Valid || p.Login.Session() {
		t.Fatalf("login mode: %+v", p.Login)
	}
}

func TestFirewallPortRanges(t *testing.T) {
	for r, want := range map[string]bool{"22/tcp": true, "60000:61000/udp": true, "0/tcp": false, "99999/tcp": false, "2000:1000/tcp": false, "80:80/tcp": false} {
		if validPortRule(r) != want {
			t.Errorf("%s: want %v", r, want)
		}
	}
}

func TestTokenIgnoresHTMLEscapes(t *testing.T) {
	plain := Declaration{Identifier: "s", Type: TypeFiles, Payload: []byte(`{"files":[{"path":"/x","content":"a && b > c \\u0026 <"}]}`)}
	escaped := Declaration{Identifier: "s", Type: TypeFiles, Payload: []byte(`{"files":[{"path":"/x","content":"a && b > c \\u0026 <"}]}`)}
	if plain.Token() != escaped.Token() {
		t.Fatal("HTML escapes change the token")
	}
	other := Declaration{Identifier: "s", Type: TypeFiles, Payload: []byte(`{"files":[{"path":"/x","content":"a && b > c & <"}]}`)}
	if other.Token() == plain.Token() {
		t.Fatal("an escaped backslash sequence must stay distinct")
	}
}
