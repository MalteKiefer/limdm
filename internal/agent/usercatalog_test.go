package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// fakeFlatpak records every flatpak run as "<system|user:uid> args" and
// answers through reply.
type fakeFlatpak struct {
	mu    sync.Mutex
	calls []string
	slow  []string // queries (list, remotes) allowed more than flatpakRead
}

func (f *fakeFlatpak) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeFlatpak) has(call string) bool { return slices.Contains(f.list(), call) }

func useFakeFlatpak(t *testing.T, reply func(who string, args []string) (string, error)) *fakeFlatpak {
	t.Helper()
	f := &fakeFlatpak{}
	oldCmd, oldLookup := flatpakCmd, lookupUser
	flatpakCmd = func(u *api.Account, timeout time.Duration, args ...string) (string, error) {
		who := "system"
		if u != nil {
			who = u.Name + ":" + strconv.Itoa(u.UID)
		}
		f.mu.Lock()
		f.calls = append(f.calls, who+" "+strings.Join(args, " "))
		if (args[0] == "list" || args[0] == "remotes") && timeout > flatpakRead {
			f.slow = append(f.slow, who+" "+strings.Join(args, " "))
		}
		f.mu.Unlock()
		if reply != nil {
			return reply(who, args)
		}
		return "", nil
	}
	// homes root cannot see (NFS root_squash): nothing may stat them
	lookupUser = func(name string) (api.Account, error) {
		uid := map[string]int{"alice": 1001, "bob": 1002}[name]
		if uid == 0 {
			return api.Account{}, errors.New("unknown user")
		}
		return api.Account{Name: name, UID: uid, GID: uid, Home: "/nonexistent/" + name}, nil
	}
	t.Cleanup(func() { flatpakCmd, lookupUser = oldCmd, oldLookup })
	dir := t.TempDir() // hasCmd("flatpak") in ensureRemoteLocked
	if err := os.WriteFile(filepath.Join(dir, "flatpak"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return f
}

func flatpakApp(id, name, flatpak string, mode string) api.CatalogApp {
	return api.CatalogApp{ID: id, Name: name, Mode: mode, Sources: []api.AppSource{{Kind: "flatpak", Flatpak: flatpak}}}
}

func userCatalogAgent(t *testing.T) *Agent {
	t.Helper()
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.store.jobs = map[string]*appJob{}
	a.state.SignedData = true
	a.state.Users = []api.User{{Username: "alice", Email: "a@example.com"}, {Username: "bob", Email: "b@example.com"}}
	a.state.Catalog = &api.Catalog{
		Remotes: []api.CatalogRemote{{Name: "flathub", URL: flathubURL, State: "allowed", CatalogOnly: true}},
		Apps:    []api.CatalogApp{flatpakApp("firefox", "Firefox", "org.mozilla.firefox", api.AppAvailable)},
		Users: []api.UserCatalog{
			{Username: "alice", Apps: []api.CatalogApp{
				flatpakApp("gimp", "GIMP", "org.gimp.GIMP", api.AppRequired),
				flatpakApp("notes", "Notes", "org.example.Notes", api.AppAvailable),
				flatpakApp("slack", "Slack", "com.slack.Slack", api.AppOnRequest),
			}},
			{Username: "bob", Apps: []api.CatalogApp{flatpakApp("krita", "Krita", "org.kde.krita", api.AppRequired)}},
		},
	}
	return a
}

func TestVerifyCatalogUsers(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(app api.CatalogApp) api.CatalogApp {
		app.Signature = hex.EncodeToString(ed25519.Sign(key, api.CatalogAppSigned(app)))
		return app
	}
	a := userCatalogAgent(t)
	a.state.CommandKey = hex.EncodeToString(pub)
	a.state.Users = a.state.Users[:1] // alice only
	good := sign(flatpakApp("gimp", "GIMP", "org.gimp.GIMP", api.AppRequired))
	good.Seq = 5
	good = sign(good)
	forged := good
	forged.Mode = api.AppRequired
	forged.ID, forged.Sources = "evil", []api.AppSource{{Kind: "flatpak", Flatpak: "org.evil.App"}}
	c := &api.Catalog{Users: []api.UserCatalog{
		{Username: "alice", Apps: []api.CatalogApp{good, forged}},
		{Username: "mallory", Apps: []api.CatalogApp{good}},
	}}
	a.verifyCatalog(true, c)
	if len(c.Users) != 1 || c.Users[0].Username != "alice" || len(c.Users[0].Apps) != 1 || c.Users[0].Apps[0].ID != "gimp" {
		t.Fatalf("only alice's signed app may stay: %+v", c.Users)
	}
	old := good
	old.Seq = 4
	c = &api.Catalog{Users: []api.UserCatalog{{Username: "alice", Apps: []api.CatalogApp{sign(old)}}}}
	if a.verifyCatalog(true, c); len(c.Users[0].Apps) != 0 {
		t.Fatal("an older signed state of a user app was accepted")
	}
	c = &api.Catalog{Users: []api.UserCatalog{{Username: "mallory"}}}
	if a.verifyCatalog(false, c); len(c.Users) != 0 {
		t.Fatal("a section for a user off the list stays on a server that does not sign")
	}
}

func TestUserCatalogInstall(t *testing.T) {
	var fail error
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		switch {
		case args[0] == "remote-info":
			return "org.gnome.Platform/x86_64/46\n", nil
		case who == "alice:1001" && args[0] == "install":
			return "", fail
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	a.applyUserCatalog(a.state.Catalog.Users[0], "IT")
	calls := f.list()
	runtime := slices.Index(calls, "system install -y --noninteractive flathub runtime/org.gnome.Platform/x86_64/46")
	app := slices.Index(calls, "alice:1001 install -y --noninteractive flathub org.gimp.GIMP")
	if !f.has("alice:1001 list --app --columns=application,runtime") || !f.has("system remote-info --show-runtime flathub org.gimp.GIMP") ||
		runtime < 0 || app < runtime || !f.has("alice:1001 remote-add --if-not-exists flathub "+flathubURL) ||
		!f.has("system pin runtime/org.gnome.Platform/x86_64/46") {
		t.Fatalf("calls:\n%s", strings.Join(calls, "\n"))
	}
	if slices.ContainsFunc(calls, func(c string) bool { return strings.Contains(c, "--or-update") }) {
		t.Fatal("--or-update updates shared runtimes outside the update window")
	}
	if len(f.slow) > 0 {
		t.Fatalf("queries without the short timeout: %v", f.slow)
	}
	if slices.ContainsFunc(calls, func(c string) bool {
		return strings.Contains(c, "org.example.Notes") || strings.Contains(c, "com.slack.Slack")
	}) {
		t.Fatal("an available or unapproved app was installed")
	}
	if !slices.Equal(a.state.UserInstalled["alice"], []string{"org.gimp.GIMP"}) {
		t.Fatalf("UserInstalled %v", a.state.UserInstalled)
	}

	acct, _ := lookupUser("alice")
	gimp := a.state.Catalog.Users[0].Apps[0]
	fail = errors.New("flatpak install: exit status 1: org.gimp.GIMP is already installed")
	if err := a.installUserApp(&acct, gimp); err != nil {
		t.Fatalf("already installed is success: %v", err)
	}
	fail = errors.New("flatpak install: exit status 1: write: No space left on device")
	if err := a.installUserApp(&acct, gimp); err == nil || err.Error() != "no space in the user's home" {
		t.Fatalf("quota: %v", err)
	}
	pkg := api.CatalogApp{ID: "vpn", Sources: []api.AppSource{{Kind: "package", Debian: "vpn"}}}
	if err := a.installUserApp(&acct, pkg); err == nil || err.Error() != "no Flatpak source for a per user install" {
		t.Fatalf("package only app: %v", err)
	}

	for _, k := range []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		t.Setenv(k, "")
	}
	t.Setenv("https_proxy", "http://proxy.example:3128")
	t.Setenv("no_proxy", "localhost")
	if env, dropped := userProxyEnv(); dropped || !slices.Equal(env, []string{"https_proxy=http://proxy.example:3128", "no_proxy=localhost"}) {
		t.Fatalf("proxy without credentials: %v", env)
	}
	env, dropped := userFlatpakEnv(&acct)
	if dropped || !slices.Contains(env, "FLATPAK_USER_DIR=/nonexistent/alice/.local/share/flatpak") || !slices.Contains(env, "no_proxy=localhost") {
		t.Fatalf("user env %v", env)
	}
	t.Setenv("http_proxy", "http://user:secret@proxy.example:3128")
	if env, dropped := userProxyEnv(); env != nil || !dropped {
		t.Fatalf("proxy credentials passed to a user's run: %v", env)
	}
	if env, dropped := userFlatpakEnv(&acct); !dropped || slices.ContainsFunc(env, func(e string) bool { return strings.Contains(e, "proxy") }) {
		t.Fatalf("user env with a dropped proxy: %v", env)
	}
	base := errors.New("Could not resolve proxy")
	if err := proxyDropped(base, true); !errors.Is(err, base) || !strings.Contains(err.Error(), "proxy without credentials") {
		t.Fatalf("dropped proxy not named: %v", err)
	}
	if proxyDropped(base, false) != base || proxyDropped(nil, true) != nil { //nolint:errorlint // the error must come back unchanged, not wrapped
		t.Fatal("error changed without a dropped proxy")
	}
}

// The home cannot be read by root: the state comes from flatpak run as
// the user, so an installed app is not installed again every cycle.
func TestUserCatalogNoRootStat(t *testing.T) {
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		if who == "alice:1001" && args[0] == "list" {
			return "org.gimp.GIMP\n", nil
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	withSessions(t, "alice")
	for range 2 {
		a.applyUserCatalog(a.state.Catalog.Users[0], "IT")
	}
	if slices.ContainsFunc(f.list(), func(c string) bool { return strings.Contains(c, " install ") }) {
		t.Fatalf("installed again: %v", f.list())
	}
	st := a.userCatalogStates(nil)
	i := slices.IndexFunc(st, func(s api.AppState) bool { return s.ID == "gimp" && s.User == "alice" })
	if i < 0 || !st[i].Installed || st[i].Via != "flatpak" {
		t.Fatalf("states %+v", st)
	}
}

func TestEnforceUserAppsPerUser(t *testing.T) {
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		if who == "alice:1001" && args[0] == "list" {
			var b strings.Builder
			for _, id := range []string{"org.mozilla.firefox", "org.gimp.GIMP", "org.kde.krita", "org.inkscape.Inkscape", "org.evil.App"} {
				b.WriteString(id + "\t" + id + "\t1\tstable\tflathub\n")
			}
			return b.String(), nil
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	c := a.state.Catalog
	c.StoresReadOnly, c.RestrictFlathub = true, true
	a.state.UserInstalled = map[string][]string{"alice": {"org.inkscape.Inkscape"}}
	alice, _ := lookupUser("alice")
	a.enforceUserApps(&alice, c, a.managedRemotes(c), map[string]bool{})
	removed := func() []string {
		var out []string
		for _, c := range f.list() {
			if id, ok := strings.CutPrefix(c, "alice:1001 uninstall -y --noninteractive "); ok {
				out = append(out, id)
			}
		}
		return out
	}
	if got := removed(); !slices.Equal(got, []string{"org.kde.krita", "org.evil.App"}) {
		t.Fatalf("removed %v, want bob's app and the unknown one", got)
	}
	c.Users = c.Users[1:] // alice's section is gone (directory flap)
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	a.enforceUserApps(&alice, c, a.managedRemotes(c), map[string]bool{})
	if got := removed(); slices.Contains(got, "org.inkscape.Inkscape") || !slices.Contains(got, "org.gimp.GIMP") {
		t.Fatalf("removed %v: what the agent installed must stay", got)
	}
}

// A user remote named like a managed one but pointing elsewhere or
// without a signature check is deleted and its apps do not pass.
func TestDropForgedUserRemotes(t *testing.T) {
	home := t.TempDir()
	alice := api.Account{Name: "alice", UID: os.Getuid(), Home: home}
	writeConfig := func(verify string) {
		dir := filepath.Join(home, ".local/share/flatpak/repo")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "config"), []byte("[remote \"flathub\"]\nurl=x\ngpg-verify="+verify+"\n"), 0o644)
	}
	system := map[string]api.FlatpakRemoteInfo{"flathub": {Name: "flathub", URL: "https://dl.flathub.org/repo/"}}
	for _, c := range []struct {
		name, url, verify string
		forged            bool
	}{
		{"other repository", "https://evil.example/repo/", "true", true},
		{"no signature check", "https://dl.flathub.org/repo", "false", true},
		{"the managed remote", "https://dl.flathub.org/repo/", "true", false},
	} {
		f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
			if args[0] == "list" {
				return "org.mozilla.firefox\tFirefox\t1\tstable\tflathub\n", nil
			}
			return "", nil
		})
		writeConfig(c.verify)
		a := userCatalogAgent(t)
		cat := a.state.Catalog
		cat.StoresReadOnly = true
		present := map[string]api.FlatpakRemoteInfo{"flathub": {Name: "flathub", URL: c.url}}
		managed := a.managedRemotes(cat)
		got := a.dropForgedRemotes(&alice, cat, present, managed, system)
		a.enforceUserApps(&alice, cat, got, map[string]bool{})
		who := "alice:" + strconv.Itoa(alice.UID) + " "
		deleted := slices.Contains(f.list(), who+"remote-delete --force flathub")
		removed := slices.Contains(f.list(), who+"uninstall -y --noninteractive org.mozilla.firefox")
		if _, kept := got["flathub"]; kept == c.forged || deleted != c.forged || removed != c.forged || managed["flathub"].Name == "" {
			t.Errorf("%s: kept %v deleted %v removed %v: %v", c.name, kept, deleted, removed, f.list())
		}
	}
}

func TestRemoteFilterUnion(t *testing.T) {
	useFakeFlatpak(t, nil)
	old := filterDir
	filterDir = t.TempDir()
	t.Cleanup(func() { filterDir = old })
	a := userCatalogAgent(t)
	c := a.state.Catalog
	c.RestrictFlathub = true
	c.Users[1].Apps = append(c.Users[1].Apps, api.CatalogApp{ID: "kdeapp", Sources: []api.AppSource{{Kind: "flatpak", Flatpak: "org.kde.Other", Remote: "kde"}}})
	setRemoteFilter(nil, c, "flathub", a.managedRemotes(c)["flathub"], nil)
	b, err := os.ReadFile(filepath.Join(filterDir, "limdm-flathub.filter"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"org.mozilla.firefox", "org.gimp.GIMP", "org.example.Notes", "org.kde.krita"} {
		if !strings.Contains(string(b), "allow app/"+id+"\n") {
			t.Fatalf("%s missing in\n%s", id, b)
		}
	}
	if strings.Contains(string(b), "org.kde.Other") {
		t.Fatal("an app of another remote is in the filter")
	}
}

func TestDesktopCatalogPerUid(t *testing.T) {
	useFakeFlatpak(t, nil)
	old, oldPeer := uidName, peerName
	uidName = func(uid uint32) string { return map[uint32]string{1001: "alice", 1002: "bob"}[uid] }
	peerName = func(uid uint32) string {
		if n, ok := map[uint32]string{0: "root", 1001: "alice", 1002: "bob"}[uid]; ok {
			return n
		}
		return itoa(uid)
	}
	t.Cleanup(func() { uidName, peerName = old, oldPeer })
	a := userCatalogAgent(t)
	a.state.Catalog.Requests = []api.RequestState{{Flatpak: "org.a.A", User: "alice"}, {Flatpak: "org.b.B", User: "bob"}, {Flatpak: "org.d.D"}}
	a.state.AppRequests = []api.AppRequest{{Flatpak: "org.r.R", User: "root"}} // sudo limdm software request
	d := &desktopServer{a: a}
	info := &desktopInfo{Apps: a.desktopCatalog(nil), Requests: a.state.Catalog.Requests}
	info.UserApps = a.desktopUserCatalogs(info.Apps, nil)
	d.info.Store(info)
	ids := func(r DesktopResponse) (apps, reqs []string) {
		for _, x := range r.Apps {
			apps = append(apps, x.ID+"/"+x.Scope)
		}
		for _, x := range r.Requests {
			reqs = append(reqs, x.Flatpak)
		}
		return
	}
	for uid, want := range map[uint32][2][]string{
		1001: {{"firefox/", "gimp/user", "notes/user", "slack/user"}, {"org.a.A", "org.d.D"}},
		1002: {{"firefox/", "krita/user"}, {"org.b.B", "org.d.D"}},
		0:    {{"firefox/"}, {"org.d.D", "org.r.R"}},
		1003: {{"firefox/"}, {"org.d.D"}}, // not a device user
	} {
		apps, reqs := ids(d.serve(uid, DesktopRequest{Op: "catalog"}))
		if !slices.Equal(apps, want[0]) || !slices.Equal(reqs, want[1]) {
			t.Fatalf("uid %d: apps %v requests %v", uid, apps, reqs)
		}
	}
}

func TestStoreActionUserApp(t *testing.T) {
	installed := false
	var mu sync.Mutex
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if who == "alice:1001" && args[0] == "list" && installed {
			return "org.example.Notes\n", nil
		}
		if who == "alice:1001" && args[0] == "install" {
			installed = true
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	wait := func(key string) {
		t.Helper()
		for i := 0; a.store.job(key) != nil; i++ {
			if i > 500 {
				t.Fatal("job did not finish")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if r := a.storeAction("install", "notes", "bob", "", nil); r.Error != "not in the catalog" {
		t.Fatalf("bob installs alice's app: %+v", r)
	}
	if r := a.storeAction("install", "notes", "alice", "", nil); !r.OK {
		t.Fatal(r.Error)
	}
	wait(userKey("notes", "alice"))
	if !f.has("alice:1001 install -y --noninteractive flathub org.example.Notes") || !slices.Contains(a.state.UserInstalled["alice"], "org.example.Notes") {
		t.Fatalf("calls %v, UserInstalled %v", f.list(), a.state.UserInstalled)
	}
	if r := a.storeAction("remove", "notes", "alice", "", nil); !r.OK {
		t.Fatal(r.Error)
	}
	wait(userKey("notes", "alice"))
	if !f.has("alice:1001 uninstall -y --noninteractive org.example.Notes") || len(a.state.UserInstalled["alice"]) != 0 {
		t.Fatalf("calls %v, UserInstalled %v", f.list(), a.state.UserInstalled)
	}
	if r := a.storeAction("request", "slack", "alice", "for the team", nil); !r.OK {
		t.Fatal(r.Error)
	}
	if len(a.state.AppRequests) != 1 || a.state.AppRequests[0] != (api.AppRequest{App: "slack", User: "alice", Note: "for the team"}) {
		t.Fatalf("requests %+v", a.state.AppRequests)
	}
}

func TestUserRequestDecisions(t *testing.T) {
	sec := func(status string) []api.UserCatalog {
		return []api.UserCatalog{{Username: "alice", Apps: []api.CatalogApp{{ID: "slack", Name: "Slack", Request: status}}}}
	}
	old := &api.Catalog{Users: sec("pending"), Requests: []api.RequestState{{Flatpak: "org.a.A", Name: "A", Status: "pending", User: "bob"}}}
	cur := &api.Catalog{Users: sec("approved"), Requests: []api.RequestState{{Flatpak: "org.a.A", Name: "A", Status: "denied", User: "bob"}}}
	want := []requestDecision{{Name: "Slack", Status: "approved", User: "alice"}, {Name: "A", Status: "denied", User: "bob"}}
	if got := requestDecisions(old, cur); !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
}

// A per user install the agent made for alice does not make a device app
// installed: the device installs it system wide for everyone else.
func TestDeviceAppsIgnoreUserInstalls(t *testing.T) {
	a := userCatalogAgent(t)
	a.state.Catalog.Apps = append(a.state.Catalog.Apps, flatpakApp("gimp", "GIMP", "org.gimp.GIMP", api.AppRequired))
	a.state.UserInstalled = map[string][]string{"alice": {"org.gimp.GIMP"}}
	inv := []api.FlatpakApp{{ID: "org.gimp.GIMP", Installation: "alice"}, {ID: "org.mozilla.firefox", Installation: "bob"}}
	st := a.catalogStates(inv)
	if i := slices.IndexFunc(st, func(s api.AppState) bool { return s.ID == "gimp" }); i < 0 || st[i].Installed {
		t.Fatalf("alice's per user GIMP counted for the device: %+v", st)
	}
	if i := slices.IndexFunc(st, func(s api.AppState) bool { return s.ID == "firefox" }); i < 0 || !st[i].Installed {
		t.Fatalf("a user's own Flatpak no longer counts: %+v", st)
	}
	if fl := a.deviceFlatpaks(inv); fl["org.gimp.GIMP"] != "" || !a.autoInstall(a.state.Catalog.Apps[1], a.appState(a.state.Catalog.Apps[1], fl).Installed) {
		t.Fatal("the required device app would not be installed")
	}
}

// A home root cannot enter (NFS root_squash, mode 0700) still has its
// user installation updated and filtered: the user counts.
func TestFlatpakUsersClosedHome(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root enters every home")
	}
	dir := t.TempDir()
	closed, open, none := filepath.Join(dir, "closed"), filepath.Join(dir, "open"), filepath.Join(dir, "none")
	for _, h := range []string{closed, open + "/.local/share/flatpak", none} {
		if err := os.MkdirAll(h, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o755) })
	got := flatpakUsers([]api.Account{
		{Name: "carol", UID: 1003, Home: closed}, {Name: "dave", UID: 1004, Home: open}, {Name: "erin", UID: 1005, Home: none},
	}, false)
	var names []string
	for _, u := range got {
		names = append(names, u.Name)
	}
	if !slices.Equal(names, []string{"carol", "dave"}) {
		t.Fatalf("flatpak users %v", names)
	}
}

// A vendor remote without the runtime: it comes from another system remote.
func TestUserCatalogRuntimeOtherRemote(t *testing.T) {
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		switch {
		case args[0] == "remote-info":
			return "org.gnome.Platform/x86_64/46\n", nil
		case who == "system" && args[0] == "install" && slices.Contains(args, "vendor"):
			return "", errors.New("exit status 1: Nothing matches org.gnome.Platform in remote vendor")
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	a.state.Catalog.Remotes = append(a.state.Catalog.Remotes, api.CatalogRemote{Name: "vendor", URL: "https://flatpak.vendor.example/repo", State: "allowed"})
	app := api.CatalogApp{ID: "tool", Name: "Tool", Mode: api.AppRequired, Sources: []api.AppSource{{Kind: "flatpak", Flatpak: "com.vendor.Tool", Remote: "vendor"}}}
	acct, _ := lookupUser("alice")
	if err := a.installUserApp(&acct, app); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(f.list(), "\n"))
	}
	if !f.has("system install -y --noninteractive runtime/org.gnome.Platform/x86_64/46") ||
		!f.has("alice:1001 install -y --noninteractive vendor com.vendor.Tool") {
		t.Fatalf("calls:\n%s", strings.Join(f.list(), "\n"))
	}
}

func withSessions(t *testing.T, users ...string) {
	t.Helper()
	old := sessionUsers
	sessionUsers = func() map[string]bool {
		m := map[string]bool{}
		for _, u := range users {
			m[u] = true
		}
		return m
	}
	t.Cleanup(func() { sessionUsers = old })
}

// The check in never runs flatpak as a user (a stopped flatpak or a hung
// home would hold it up): it reports what the background run read last.
func TestUserCatalogStatesNeedSession(t *testing.T) {
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		if who == "alice:1001" && args[0] == "list" {
			return "org.gimp.GIMP\n", nil
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	withSessions(t, "alice")
	a.applyUserCatalog(a.state.Catalog.Users[0], "IT")
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	st := a.userCatalogStates(nil)
	if slices.ContainsFunc(f.list(), func(c string) bool { return strings.HasPrefix(c, "alice:") || strings.HasPrefix(c, "bob:") }) {
		t.Fatalf("the check in read a home: %v", f.list())
	}
	if i := slices.IndexFunc(st, func(s api.AppState) bool { return s.ID == "gimp" && s.User == "alice" }); i < 0 || !st[i].Installed {
		t.Fatalf("last state lost: %+v", st)
	}
}

// A network that comes up only after login (Wi-Fi of the user, 802.1X,
// VPN): no notification, and the next cycle tries again, not after an hour.
func TestUserCatalogNetworkDown(t *testing.T) {
	fail := errors.New("flatpak remote-info: exit status 1: error: Could not resolve hostname dl.flathub.org")
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		if args[0] == "remote-info" {
			return "", fail
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	sec := a.state.Catalog.Users[0]
	sec.Apps[0].Mode, sec.Apps[0].Request, sec.Apps[0].Install = api.AppOnRequest, "approved", true // the user is told
	a.applyUserCatalog(sec, "IT")
	j := a.store.job(userKey("gimp", "alice"))
	if j == nil || j.Err == "" || retryAfter(j.Err) != netRetry || tellUser(sec.Apps[0], errors.New(j.Err), nil) {
		t.Fatalf("job %+v", j)
	}
	a.store.jobs[userKey("gimp", "alice")].At = time.Now().Add(-netRetry - time.Second)
	fail = errors.New("flatpak remote-info: exit status 1: error: No remote refs found")
	a.applyUserCatalog(sec, "IT")
	if n := strings.Count(strings.Join(f.list(), "\n"), "remote-info"); n != 2 {
		t.Fatalf("not tried again after the short wait: %d runs", n)
	}
	j = a.store.job(userKey("gimp", "alice"))
	if retryAfter(j.Err) != appRetry || !tellUser(sec.Apps[0], fail, nil) || tellUser(sec.Apps[0], errors.New(j.Err), j) {
		t.Fatalf("a real failure is reported once and waits appRetry: %+v", j)
	}
}

// Directory users (SSSD, LDAP) come from getent; an account no one knows
// is a job error the console shows, not silence.
func TestUserCatalogAccounts(t *testing.T) {
	out := "root:x:0:0::/root:/bin/sh\nanna:*:150001:150001:Anna:/home/anna:/bin/bash\n"
	if acct, err := getentAccount(out, "anna"); err != nil || acct != (api.Account{Name: "anna", UID: 150001, GID: 150001, Home: "/home/anna"}) {
		t.Fatalf("%+v %v", acct, err)
	}
	if _, err := getentAccount(out, "ann"); !errors.Is(err, errNoAccount) {
		t.Fatalf("prefix matched: %v", err)
	}
	f := useFakeFlatpak(t, nil)
	lookupUser = func(string) (api.Account, error) { return api.Account{}, errNoAccount }
	a := userCatalogAgent(t)
	a.applyUserCatalog(a.state.Catalog.Users[0], "IT")
	if j := a.store.job(userKey("gimp", "alice")); j == nil || j.Err != errNoAccount.Error() {
		t.Fatalf("required app without a job error: %+v", j)
	}
	if a.store.job(userKey("notes", "alice")) != nil || len(f.list()) != 0 {
		t.Fatalf("an available app got an error or flatpak ran: %v", f.list())
	}
}

// A per user install never installs the flatpak package as root.
func TestUserInstallNeedsFlatpak(t *testing.T) {
	f := useFakeFlatpak(t, nil)
	t.Setenv("PATH", t.TempDir())
	a := userCatalogAgent(t)
	acct, _ := lookupUser("alice")
	if err := a.installUserApp(&acct, a.state.Catalog.Users[0].Apps[0]); err == nil || err.Error() != "flatpak is not installed" {
		t.Fatalf("%v", err)
	}
	if len(f.list()) != 0 {
		t.Fatalf("calls %v", f.list())
	}
}

// The cycle leaves the system installation alone while a background
// install changes it.
func TestApplyRemotesWaitsForInstall(t *testing.T) {
	f := useFakeFlatpak(t, nil)
	a := userCatalogAgent(t)
	flatpakSysMu.Lock()
	a.applyRemotes(a.state.Catalog)
	flatpakSysMu.Unlock()
	if len(f.list()) != 0 {
		t.Fatalf("ran while an install held the lock: %v", f.list())
	}
}

// A device install holds the system lock while it runs, so the cycle does
// not change the remote under it (R-AGT-3).
func TestDeviceInstallHoldsLock(t *testing.T) {
	held := make(chan bool, 1)
	useFakeFlatpak(t, func(who string, args []string) (string, error) {
		if who == "system" && args[0] == "install" {
			held <- !flatpakSysMu.TryLock()
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	if err := a.installApp(a.state.Catalog.Apps[0]); err != nil {
		t.Fatal(err)
	}
	if !<-held {
		flatpakSysMu.Unlock()
		t.Fatal("system install ran without the lock")
	}
}

// A runtime an agent installed app lacks is installed again and pinned;
// apps the user installed alone are left to the user.
func TestUserRuntimeRepair(t *testing.T) {
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		switch {
		case who == "alice:1001" && args[0] == "list":
			return "org.gimp.GIMP\torg.gnome.Platform/x86_64/46\norg.own.App\torg.kde.Platform/x86_64/6.7\n", nil
		case who == "system" && args[0] == "remote-info":
			return "org.gnome.Platform/x86_64/46\n", nil
		case who == "system" && args[0] == "list":
			return "org.mozilla.firefox/x86_64/stable\norg.freedesktop.Platform/x86_64/23.08\n", nil
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	a.state.UserInstalled = map[string][]string{"alice": {"org.gimp.GIMP"}}
	a.applyUserCatalog(a.state.Catalog.Users[0], "IT")
	if !f.has("system install -y --noninteractive flathub runtime/org.gnome.Platform/x86_64/46") || !f.has("system pin runtime/org.gnome.Platform/x86_64/46") ||
		slices.ContainsFunc(f.list(), func(c string) bool { return strings.Contains(c, "org.kde.Platform") }) {
		t.Fatalf("calls:\n%s", strings.Join(f.list(), "\n"))
	}
}

// A runtime repair that fails waits like a failed install instead of
// running again, under the system lock, at every cycle (R-AGT-1).
func TestUserRuntimeRepairBackoff(t *testing.T) {
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		switch {
		case who == "alice:1001" && args[0] == "list":
			return "org.gimp.GIMP\torg.gnome.Platform/x86_64/46\n", nil
		case who == "system" && args[0] == "remote-info":
			return "org.gnome.Platform/x86_64/46\n", nil
		case who == "system" && args[0] == "install":
			return "", errors.New("error: No remote refs found for org.gnome.Platform")
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	a.state.UserInstalled = map[string][]string{"alice": {"org.gimp.GIMP"}}
	for range 3 {
		a.applyUserCatalog(a.state.Catalog.Users[0], "IT")
	}
	n := 0
	for _, c := range f.list() {
		if strings.HasPrefix(c, "system remote-info --show-runtime") {
			n++ // one repair attempt: the app's remote, then any remote
		}
	}
	if n != 1 {
		t.Fatalf("runtime repair tried %d times:\n%s", n, strings.Join(f.list(), "\n"))
	}
}

// A home root cannot read: the filter is set once, not every cycle. A
// filter no longer needed becomes an allow all file, so a user remote
// that still points to it keeps working.
func TestRemoteFilterApplied(t *testing.T) {
	f := useFakeFlatpak(t, nil)
	old := filterDir
	filterDir = t.TempDir()
	t.Cleanup(func() { filterDir = old; appliedFilters.Clear() })
	appliedFilters.Clear()
	a := userCatalogAgent(t)
	c := a.state.Catalog
	c.RestrictFlathub = true
	alice, _ := lookupUser("alice")
	m := a.managedRemotes(c)
	for range 3 {
		setRemoteFilter(&alice, c, "flathub", m["flathub"], nil)
	}
	file := filepath.Join(filterDir, "limdm-flathub.filter")
	count := func(call string) int { return strings.Count(strings.Join(f.list(), "\n")+"\n", call+"\n") }
	if n := count("alice:1001 remote-modify --filter=" + file + " flathub"); n != 1 {
		t.Fatalf("filter set %d times:\n%s", n, strings.Join(f.list(), "\n"))
	}
	// a filter the user removed comes back after filterRecheck (R-AGT-2)
	appliedFilters.Store("user/alice/flathub", appliedFilter{file, time.Now().Add(-2 * filterRecheck)})
	setRemoteFilter(&alice, c, "flathub", m["flathub"], nil)
	if n := count("alice:1001 remote-modify --filter=" + file + " flathub"); n != 2 {
		t.Fatalf("filter not set again after the recheck time: %d", n)
	}
	// a read of the user's config that still hangs is not started again (R-AGT-5)
	path := alice.Home + "/.local/share/flatpak/repo/config"
	userReads.Store(path, true)
	if cfg := flatpakRepoConfig(&alice); cfg != "" {
		t.Fatalf("config read while a read hangs: %q", cfg)
	}
	userReads.Delete(path)
	c.RestrictFlathub = false
	openFilters(c, m)
	b, err := os.ReadFile(file)
	if err != nil || string(b) != allowAllFilter {
		t.Fatalf("filter file %q %v", b, err)
	}
	for range 2 {
		setRemoteFilter(&alice, c, "flathub", m["flathub"], nil)
	}
	if n := count("alice:1001 remote-modify --no-filter flathub"); n != 1 {
		t.Fatalf("filter lifted %d times", n)
	}
}

// The user's installation names the runtimes the repair looks at, but the
// user controls it: the runtime installed as root is the one the system
// remote names for the catalog app, never the text read as the user.
func TestUserRuntimeRepairIgnoresUserRuntime(t *testing.T) {
	f := useFakeFlatpak(t, func(who string, args []string) (string, error) {
		switch {
		case who == "alice:1001" && args[0] == "list":
			return "org.gimp.GIMP\t--from=https://evil.example/x.flatpakref\norg.own.App\torg.evil.Platform/x86_64/1\n", nil
		case who == "system" && args[0] == "remote-info":
			return "org.gnome.Platform/x86_64/46\n", nil
		}
		return "", nil
	})
	a := userCatalogAgent(t)
	a.state.UserInstalled = map[string][]string{"alice": {"org.gimp.GIMP", "org.own.App"}}
	a.applyUserCatalog(a.state.Catalog.Users[0], "IT")
	for _, c := range f.list() {
		if strings.Contains(c, "evil") {
			t.Fatalf("user supplied runtime used as root: %s\n%s", c, strings.Join(f.list(), "\n"))
		}
	}
	if !f.has("system install -y --noninteractive flathub runtime/org.gnome.Platform/x86_64/46") {
		t.Fatalf("runtime from the system remote not installed:\n%s", strings.Join(f.list(), "\n"))
	}
}

func TestInstallRuntimeRefShape(t *testing.T) {
	useFakeFlatpak(t, func(string, []string) (string, error) { return "", nil })
	for _, rt := range []string{"--from=x", "org.gnome.Platform", "app/org.x.Y/x86_64/1", "org.gnome.Platform/x86_64/46 --x", ""} {
		if err := installRuntime("flathub", rt); err == nil {
			t.Errorf("accepted %q", rt)
		}
	}
	if err := installRuntime("flathub", "org.gnome.Platform/x86_64/46"); err != nil {
		t.Fatal(err)
	}
}
