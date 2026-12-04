package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
//
// Trust and restrictions go as well: the CA certificates IT pushed stop
// being trusted, the dconf settings and locks LiMDM wrote (screen lock,
// declared dconf keys, the device lock lockdown) go, and a device lock or
// lost mode ends, so nobody stays locked out of a device nobody manages.
// Flatpak remotes of the catalog stay with the apps installed from them.
//
// What declarations wrote goes too, so nothing of the company keeps working
// on a device handed over: the NetworkManager profiles with their secrets
// (Wi-Fi PSK, EAP passwords, WireGuard and OpenVPN keys, the EAP-TLS device
// key), the proxy, DNS and NTP drop ins, the managed files and printer
// queues. Packages from uploaded artifacts stay like catalog apps. The
// distribution's own updates come back: unattended-upgrades runs daily
// again and snapd loses LiMDM's refresh hold or timer.
func Release() error {
	h, err := detectHost()
	if err != nil {
		return err
	}
	a := &Agent{host: h, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if b, err := os.ReadFile(stateFile); err == nil {
		_ = json.Unmarshal(b, &a.state)
	}
	return a.release(false)
}

// release is Release for an agent with its host and state loaded. keepLocks
// leaves a device lock or lost mode IT set in place (a retired device that
// was lost stays locked); package removal ends them.
func (a *Agent) release(keepLocks bool) error {
	h := a.host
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
		if h.family == "fedora" && hasCmd("dnf5") { // versionlock: dnf may need the lock of the transaction removing the agent
			errs = append(errs, a.dropDNFExclude(), releaseHoldsLater(h.family, a.state.Held))
			break
		}
		errs = append(errs, a.applyHolds(nil))
	case "debian", "suse", "void":
		errs = append(errs, releaseHoldsLater(h.family, a.state.Held))
	}
	a.applyStoreLock(false, false)
	// the distribution's own updates take over again: unattended-upgrades
	// runs daily, snapd refreshes without LiMDM's hold or timer
	errs = append(errs, a.applyDistroAutoUpgrade(api.Updates{}), a.applySnapRefresh(api.Updates{}))
	errs = append(errs, applySudo(nil), applyPolkit(nil), a.syncAuthorizedKeys(nil), a.applyCertificates(nil))
	if !keepLocks {
		errs = append(errs, releaseDeviceLock(a.state.UserLocked), setLockdown(false))
		if err := os.Remove(enrollMark); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	// dconf: the declared keys (compiles itself), then the screen lock files
	errs = append(errs, a.applyDconf(nil))
	if removed, err := removeStaleLockFiles(nil); removed || err != nil {
		errs = append(errs, err)
		if hasCmd("dconf") {
			errs = append(errs, dconfUpdate(true, false))
		}
	}
	errs = append(errs, a.applyNetwork(nil), os.RemoveAll(netDir), a.applyProxy(nil), a.applyDNS(nil), applyNTP(nil), a.applyPrinters(nil))
	// LiMDM's own nftables table (Alpine, Void) and its boot service, and
	// the management tunnel with its key
	errs = append(errs, releaseNftables(), removeTunnel())
	a.removeUndeclared(nil) // the managed files still as LiMDM wrote them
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

// errRetired: the server answered 410 Gone, IT retired the device.
var errRetired = errors.New("the device was retired")

// retiredProbe is how often a retired agent asks whether the server
// accepts the device again (an admin undid the retirement by hand).
var retiredProbe = 24 * time.Hour

// retire ends the management of a device IT retired, as handing it over
// or selling it expects: what Release undoes at package removal goes
// (sources, holds, sudo and polkit rules, the desktop login), an offline
// lock is lifted (the server answered, so it is contact), and the agent
// stops enforcing and checking in. A new enrollment starts it again.
// A device lock or lost mode IT set stays. The retired marker lets the
// package be removed without a console release, which a retired device
// can no longer receive.
func (a *Agent) retire(err error) {
	a.enforceOffline(true)
	a.lastError = err.Error()
	if a.state.Retired {
		return
	}
	a.state.Retired = true
	a.retired.Store(true)
	stopIdleLocks()
	if rerr := a.release(true); rerr != nil {
		a.event("device retired: releasing the management partly failed: %v", rerr)
	}
	a.event("device retired by IT: management released, the agent stays idle until the device is enrolled again")
	a.saveState()
	// after the state: a marker without a retired state counts as forged
	a.writeRetiredMarker(err)
}

// retiredWait idles for retiredProbe and then asks the server whether it
// accepts the device again; false when ctx ended.
func (a *Agent) retiredWait(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(retiredProbe):
	}
	if a.tunnel() != nil {
		// retire removed the tunnel and its key: the server is out of
		// reach, the device comes back only with a new bundle enrollment
		return true
	}
	var resp api.PollResponse
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	err := a.post(pctx, "/api/v1/poll", struct{}{}, &resp)
	if errors.Is(err, errRetired) {
		a.writeRetiredMarker(err) // a marker from before the server signed it
	}
	if err == nil {
		a.state.Retired = false
		a.retired.Store(false)
		_ = os.Remove(retiredMarker)
		a.event("the server accepts this device again: management resumes")
		a.saveState()
	}
	return true
}

// releaseDeviceLock ends a device lock, lost mode or offline lock LiMDM set
// (/etc/nologin with its text) and unlocks the passwords it locked for it;
// those IT locked per user (userLocked) stay locked.
func releaseDeviceLock(userLocked map[string]bool) error {
	if s := readFile(nologinFile); s == nologinText || s == offlineText || strings.HasPrefix(s, lostPrefix) {
		if err := os.Remove(nologinFile); err != nil {
			return err
		}
	}
	_ = os.Remove(lockAfterLost)
	var errs []error
	for _, u := range readLockUsers() {
		if passwordLocked(u) && !userLocked[u] {
			if _, err := sh("usermod", "-U", u); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := os.Remove(deviceLockUsers); err != nil && !os.IsNotExist(err) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// releaseHoldsLater releases the holds LiMDM set (apt-mark, zypper locks,
// xbps holds) once the transaction removing the agent has ended: all wait
// for the package database lock that transaction holds.
func releaseHoldsLater(family string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	cmd := "apt-mark unhold --"
	switch family {
	case "suse":
		cmd = "zypper --non-interactive removelock --"
	case "void":
		cmd = "xbps-pkgdb -m unhold --"
	case "fedora": // dnf5 versionlock
		cmd = "dnf versionlock delete"
	}
	if family == "void" && !systemd() {
		// xbps-remove holds the lock while it runs the agent's REMOVE script
		// and writes the package database at its end: a detached loop
		// outlives it and releases the holds afterwards
		c := exec.CommandContext(context.Background(), "sh", append([]string{"-c", `sleep 30; for i in $(seq 60); do ` + cmd + ` "$@" && exit 0; sleep 10; done; exit 1`, "sh"}, names...)...)
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			return err
		}
		return c.Process.Release()
	}
	if !systemd() { // one try, it may find the lock free (rpm -e called directly)
		_, err := run(time.Minute, "sh", append([]string{"-c", cmd + ` "$@"`, "sh"}, names...)...)
		return err
	}
	script := `for i in $(seq 60); do ` + cmd + ` "$@" && exit 0; sleep 10; done; exit 1`
	_, err := sh("systemd-run", append([]string{"--unit=limdm-release-holds", "--collect", "--quiet", "--on-active=30", "sh", "-c", script, "sh"}, names...)...)
	return err
}
