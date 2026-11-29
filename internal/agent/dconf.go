package agent

import (
	"errors"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/maltekiefer/limdm/internal/api"
)

const (
	dconfCustom      = "/etc/dconf/db/local.d/70-limdm-custom"
	dconfCustomLocks = "/etc/dconf/db/local.d/locks/70-limdm-custom"
)

// dconfFiles renders a dconf declaration as a keyfile ([dir] key=value)
// and a locks file; empty strings remove them.
func dconfFiles(d *api.Dconf) (settings, locks string) {
	if d == nil || len(d.Settings)+len(d.Locks) == 0 {
		return "", ""
	}
	groups := map[string][]string{}
	for _, k := range sortedKeys(d.Settings) {
		dir, key := path.Split(k)
		groups[strings.Trim(dir, "/")] = append(groups[strings.Trim(dir, "/")], key+"="+d.Settings[k])
	}
	var b strings.Builder
	b.WriteString(managedHeader)
	for _, dir := range slices.Sorted(maps.Keys(groups)) {
		b.WriteString("\n[" + dir + "]\n" + strings.Join(groups[dir], "\n") + "\n")
	}
	settings = b.String()
	if len(d.Locks) > 0 {
		locks = managedHeader + strings.Join(slices.Sorted(slices.Values(d.Locks)), "\n") + "\n"
	}
	return settings, locks
}

// applyDconf writes the declared dconf defaults and locks next to the screen
// lock settings and compiles the database with the same umask repair.
func (a *Agent) applyDconf(d *api.Dconf) error {
	settings, locks := dconfFiles(d)
	c1, e1 := writeOrRemove(dconfCustom, settings, 0o644)
	c2, e2 := writeOrRemove(dconfCustomLocks, locks, 0o644)
	if err := errors.Join(e1, e2); err != nil {
		return err
	}
	// unchanged files: done, unless a failed install or update in an
	// earlier cycle left the compiled database older than its sources
	if !c1 && !c2 && (settings == "" || !dconfStale()) {
		return nil
	}
	if settings != "" {
		if err := a.installFor("dconf"); err != nil {
			return err
		}
	}
	if !hasCmd("dconf") {
		return nil
	}
	return dconfUpdate(true, settings != "")
}

var dconfLocalDB = "/etc/dconf/db/local"

// dconfStale reports whether the compiled local database is missing or
// older than our keyfiles or their directories (a removal changes those).
func dconfStale() bool {
	db, err := os.Stat(dconfLocalDB)
	if err != nil {
		return true
	}
	for _, p := range []string{dconfCustom, dconfCustomLocks, filepath.Dir(dconfCustom), filepath.Dir(dconfCustomLocks)} {
		if st, err := os.Stat(p); err == nil && st.ModTime().After(db.ModTime()) {
			return true
		}
	}
	return false
}
