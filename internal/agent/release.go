package agent

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Release undoes the software changes that would outlive the agent package
// (agent-preremove.sh, before a deb purge deletes the source backups):
// disabled sources come back, managed repositories and keys, holds, the
// store lock and the Flatpak filters go, and the desktop login is undone. Catalog app and osquery sources
// stay with their software. It runs inside the removing package
// transaction, so nothing here waits for the package manager's lock.
//
// The access LiMDM granted goes too: its sudoers rules, polkit rules and the
// sshd drop in with the key files of declared accounts, so nobody keeps root
// through them on a device that left management. Accounts and group
// memberships stay: the owner may sign in only through one of them, and
// removing it could lock them out of their own device.
func Release() error {
	h, err := detectHost()
	if err != nil {
		return err
	}
	a := &Agent{host: h, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if b, err := os.ReadFile(stateFile); err == nil {
		_ = json.Unmarshal(b, &a.state)
	}
	// the desktop login as if its declaration went away: the PAM hook goes
	// and the passwords the SSO rules locked unlock (not those IT locked,
	// nor while the device is locked)
	errs := []error{a.disableLogin(), a.applyRepoDisable(nil)}
	keyDir, srcDir := h.repoDirs()
	keyPrefix, keySuffix, srcSuffix := "RPM-GPG-KEY-limdm-", "", ".repo"
	if h.family == "debian" {
		keyPrefix, keySuffix, srcSuffix = "limdm-", ".asc", ".sources"
	}
	_, e1 := syncManaged(keyDir, keyPrefix, keySuffix, nil, append(appRepoFiles(keyDir), keyPrefix+"osquery"+keySuffix)...)
	_, e2 := syncManaged(srcDir, "limdm-", srcSuffix, nil, append(appRepoFiles(srcDir), "limdm-osquery"+srcSuffix)...)
	errs = append(errs, e1, e2)
	switch h.family {
	case "fedora", "arch": // config files only
		errs = append(errs, a.applyHolds(nil))
	case "debian", "suse":
		errs = append(errs, releaseHoldsLater(h.family, a.state.Held))
	}
	a.applyStoreLock(false)
	errs = append(errs, applySudo(nil), applyPolkit(nil), a.syncAuthorizedKeys(nil))
	if filters, _ := filepath.Glob("/etc/flatpak/limdm-*.filter"); len(filters) > 0 && hasCmd("flatpak") {
		accts, _ := nssAccounts()
		installs := []*api.Account{nil}
		for _, u := range flatpakUsers(accts, false) {
			installs = append(installs, &u)
		}
		for _, f := range filters {
			name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "limdm-"), ".filter")
			for _, inst := range installs {
				setRemoteFilter(inst, &api.Catalog{}, name, api.CatalogRemote{}, nil)
			}
			errs = append(errs, os.Remove(f))
		}
	}
	return errors.Join(errs...)
}

// releaseHoldsLater releases the holds LiMDM set (apt-mark, zypper locks)
// once the transaction removing the agent has ended: both wait for the
// package database lock that transaction holds.
func releaseHoldsLater(family string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	cmd := "apt-mark unhold --"
	if family == "suse" {
		cmd = "zypper --non-interactive removelock --"
	}
	if !systemd() { // one try, it may find the lock free (rpm -e called directly)
		_, err := run(time.Minute, "sh", append([]string{"-c", cmd + ` "$@"`, "sh"}, names...)...)
		return err
	}
	script := `for i in $(seq 60); do ` + cmd + ` "$@" && exit 0; sleep 10; done; exit 1`
	_, err := sh("systemd-run", append([]string{"--unit=limdm-release-holds", "--collect", "--quiet", "--on-active=30", "sh", "-c", script, "sh"}, names...)...)
	return err
}
