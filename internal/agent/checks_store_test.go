package agent

import (
	"maps"
	"slices"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// store.sudo applies only while the store lock is on.
func TestStoreSudoNAWithoutLock(t *testing.T) {
	for _, c := range []*api.Catalog{nil, {StoresReadOnly: false}} {
		a := &Agent{}
		a.state.Catalog = c
		if st, d := runStoreSudo(a); st != na || d != "store lock off" {
			t.Errorf("catalog %+v: %s %q", c, st, d)
		}
	}
	if !slices.ContainsFunc(catalog, func(c check) bool { return c.ID == "store.sudo" && c.Run != nil }) {
		t.Error("store.sudo missing from the catalog")
	}
}

// Managed admins: central login admins, declared local users in an admin
// group (not locked) and the principals of declared sudo rules.
func TestLockAdmins(t *testing.T) {
	users := []api.User{{Username: "anna", Admin: true}, {Username: "bob"}}
	local := []api.LocalUser{
		{Name: "svc", Groups: []string{"wheel"}},
		{Name: "old", Groups: []string{"sudo"}, Locked: true},
		{Name: "kiosk", Groups: []string{"video"}},
	}
	sudo := &api.Sudo{Rules: []api.SudoRule{{Name: "ops", Principals: []string{"carl", "%ops"}}}}
	members := func(g string) []string {
		if g == "ops" {
			return []string{"dora"}
		}
		return nil
	}
	got := slices.Sorted(maps.Keys(lockAdmins(users, local, sudo, members)))
	if want := []string{"anna", "carl", "dora", "svc"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if len(lockAdmins(nil, nil, nil, members)) != 0 {
		t.Error("no declarations, no managed admins")
	}
}
