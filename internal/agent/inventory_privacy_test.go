package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// An enumerating directory must not put every employee into the status.
func TestMinimizeAccounts(t *testing.T) {
	users := []api.Account{
		{Name: "root", UID: 0, Source: "local", Admin: true},
		{Name: "anna", UID: 1000, GID: 1000, Source: "local", Home: "/home/anna"},
		{Name: "bob", UID: 20001, GID: 20001, Source: "nss", Home: "/home/bob"},   // home here
		{Name: "carl", UID: 20002, GID: 20000, Source: "nss", Home: "/home/carl"}, // directory only
		{Name: "dora", UID: 20003, GID: 20000, Source: "nss", Admin: true},        // admin
	}
	groups := []api.Group{
		{Name: "sudo", Source: "local", Members: []string{"anna", "carl", "dora"}},
		{Name: "staff", GID: 20000, Source: "nss", Members: []string{"carl"}},
		{Name: "sales", GID: 20500, Source: "nss", Members: []string{"carl"}},
	}
	u, g := minimizeAccounts(users, groups, func(h string) bool { return h == "/home/bob" })
	var names, gnames []string
	for _, a := range u {
		names = append(names, a.Name)
	}
	for _, x := range g {
		gnames = append(gnames, x.Name)
	}
	if !slices.Equal(names, []string{"root", "anna", "bob", "dora"}) || !slices.Equal(gnames, []string{"sudo", "staff"}) {
		t.Fatalf("users %v groups %v", names, gnames)
	}
	if !slices.Equal(g[0].Members, []string{"anna", "dora"}) || len(g[1].Members) != 0 {
		t.Fatalf("members not limited to reported accounts: %+v", g)
	}

	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bob"), 0o700); err != nil {
		t.Fatal(err)
	}
	in := homeListed()
	if !in(filepath.Join(dir, "bob")) || in(filepath.Join(dir, "carl")) || in("/") || in("") {
		t.Fatal("homeListed")
	}
}

// Without logged_in_users people's accounts lose name and home; system
// accounts and root keep theirs.
func TestScrubAccounts(t *testing.T) {
	accts := []api.Account{{Name: "anna", UID: 1000, Gecos: "Anna Muster", Home: "/home/anna"}, {Name: "root", Gecos: "root", Home: "/root"}}
	scrubAccounts(accts, api.Privacy{LoggedInUsers: true})
	if accts[0].Gecos == "" {
		t.Fatal("scrubbed with logged_in_users on")
	}
	scrubAccounts(accts, api.Privacy{})
	if accts[0].Gecos != "" || accts[0].Home != "" || accts[1].Home != "/root" {
		t.Fatalf("%+v", accts)
	}
}

// AppImages in a home are reported as ~/<file> without owner while
// logged_in_users is off, and removal finds the file again.
func TestAppImagePrivate(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "Dokumente", "Privat"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(home, "Dokumente", "Privat", "Tool.AppImage")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	accts := []api.Account{{Name: "anna", UID: 1000, Home: home}}
	var full, short bool
	for _, a := range appImageInventory(accts, false) {
		full = full || a.Path == p
	}
	for _, a := range appImageInventory(accts, true) {
		short = short || (a.Path == "~/Tool.AppImage" && a.Owner == "")
		if a.Path == p {
			t.Fatal("private inventory reports the home path")
		}
	}
	if !full || !short {
		t.Fatalf("full %v short %v", full, short)
	}
}
