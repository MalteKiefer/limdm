package agent

import (
	"os"
	"path/filepath"
	"slices"

	"github.com/maltekiefer/limdm/internal/api"
)

// scrubAccounts drops the full names and homes of people's accounts while
// privacy.logged_in_users is off: the inventory keeps the account, its
// rights and password state, which is the compliance evidence, not who
// the person behind it is.
func scrubAccounts(accts []api.Account, priv api.Privacy) {
	if priv.LoggedInUsers {
		return
	}
	for i := range accts {
		if !accts[i].System && accts[i].UID != 0 {
			accts[i].Gecos, accts[i].Home = "", ""
		}
	}
}

// maxAccounts bounds the account list of the inventory.
// ponytail: plain cap, add a truncated flag to the inventory if a fleet hits it.
const maxAccounts = 500

// minimizeAccounts keeps the accounts that matter on this device: local
// ones, admins and directory accounts with a home here. A directory that
// enumerates (nslcd, sssd enumerate=true) otherwise puts the whole company
// with full names into every status. Groups keep only reported members
// and are dropped when they are directory groups without one. homeIn
// reports whether a home exists, without touching it (autofs).
func minimizeAccounts(users []api.Account, groups []api.Group, homeIn func(string) bool) ([]api.Account, []api.Group) {
	users = slices.DeleteFunc(users, func(a api.Account) bool {
		return a.Source != "local" && !a.Admin && !homeIn(a.Home)
	})
	if len(users) > maxAccounts {
		users = users[:maxAccounts]
	}
	reported := map[string]bool{}
	gids := map[int]bool{}
	for _, a := range users {
		reported[a.Name], gids[a.GID] = true, true
	}
	out := groups[:0]
	for _, g := range groups {
		g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return !reported[m] })
		if g.Source == "local" || len(g.Members) > 0 || gids[g.GID] {
			out = append(out, g)
		}
	}
	return users, out
}

// homeListed reports a home that its parent directory lists. Reading the
// parent once does not mount autofs homes the way a stat of each would.
func homeListed() func(string) bool {
	dirs := map[string]map[string]bool{}
	return func(home string) bool {
		if !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
			return false
		}
		parent, base := filepath.Split(filepath.Clean(home))
		if dirs[parent] == nil {
			dirs[parent] = map[string]bool{}
			if ents, err := os.ReadDir(parent); err == nil {
				for _, e := range ents {
					dirs[parent][e.Name()] = true
				}
			}
		}
		return dirs[parent][base]
	}
}
