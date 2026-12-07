package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/maltekiefer/limdm/internal/api"
	"github.com/maltekiefer/limdm/internal/locale"
)

// Desktop login with an OIDC provider (Google Workspace or any provider that
// supports the device authorization grant, RFC 8628).
//
// pam_exec runs `limdm-agent pam-auth` before pam_unix. For centrally managed
// users it shows a verification URL and code via the PAM conversation, waits for
// the user to approve on a phone or second device, then verifies the ID token
// (signature, issuer, audience, email, hosted domain) against the user mapping.
// Unmanaged local users fall through to the normal password stack.
//
// ponytail: no offline login for managed users; add a cached credential when devices are often offline.

const (
	usersFile = "/etc/limdm/users.json" // username -> email
	loginFile = "/etc/limdm/login.json" // api.Login incl. client secret, root only
	pamDebian = "/usr/share/pam-configs/limdm"
	pamMarker = "/var/lib/limdm/pam.installed"
	authPrev  = "/var/lib/limdm/authselect.prev"
	authBase  = "/var/lib/limdm/authselect.base" // the profile custom/limdm was copied from
)

func readUsers() map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(usersFile)
	if err == nil && json.Unmarshal(b, &m) != nil {
		return map[string]string{} // corrupt mapping: nobody is managed, local passwords still work
	}
	return m
}

// applyUsers creates managed accounts, syncs admin group membership and
// locks accounts that were removed centrally (home directories are kept).
// With the login item switched off the signed list still revokes: removed
// and disabled people are locked and logged out, admin rights the list no
// longer grants go, and nobody is created, granted or enabled again.
func (a *Agent) applyUsers() error {
	login := a.pol.Login.Enabled
	if !login && !exists(usersFile) {
		return a.disableLogin() // the login never managed anyone here
	}
	var errs []error
	group := a.host.adminGroup()
	admins := groupMembers(group)
	prev := readUsers()
	cur := map[string]string{}
	for _, u := range a.users {
		if err := u.Validate(); err != nil {
			errs = append(errs, err)
			continue
		}
		cur[u.Username] = strings.ToLower(u.Email)
		if old, ok := prev[u.Username]; ok && old != cur[u.Username] {
			// another person now: the previous holder's confirmation and
			// local password must not carry over (syncPasswordLocks locks
			// it), also when the remap comes while the login item is off
			forgetSSO(u.Username)
		}
		if !login {
			if !u.Admin {
				errs = append(errs, a.revokeAdmin(u.Username))
			}
			continue
		}
		delete(a.state.DirRemoved, u.Username) // back in the list
		if _, err := user.Lookup(u.Username); err != nil {
			if _, err := os.Lstat("/home/" + u.Username); err == nil {
				// useradd -m keeps it with its owner, maybe another account's uid
				errs = append(errs, fmt.Errorf("%s: /home/%s already exists; move it away or remove it, then the account is created", u.Username, u.Username))
				continue
			}
			if _, err := sh("useradd", "-m", "-s", "/bin/bash", "-c", u.Email, u.Username); err != nil {
				errs = append(errs, err)
				continue
			}
			a.event("created user %s (%s)", u.Username, u.Email)
		} else if _, ok := prev[u.Username]; (!ok || accountExpired(u.Username)) && !a.state.UserLocked[u.Username] {
			if _, err := sh("usermod", "-e", "", u.Username); err != nil { // re-enable after an earlier removal
				errs = append(errs, err)
			}
		}
		if u.Admin {
			if !slices.Contains(admins, u.Username) {
				if err := a.host.grantAdmin(u.Username); err != nil {
					errs = append(errs, err)
				} else {
					a.event("granted admin to %s", u.Username)
				}
			}
			continue
		}
		errs = append(errs, a.revokeAdmin(u.Username))
	}
	// removed users: locked and forgotten; a failed lock is retried next cycle
	if a.state.RemovePending == nil {
		a.state.RemovePending = map[string]bool{}
	}
	for _, name := range removals(prev, cur, a.state.RemovePending) {
		if _, back := cur[name]; back {
			delete(a.state.RemovePending, name)
			continue
		}
		a.state.RemovePending[name] = true
		_, _ = sh("gpasswd", "-d", name, group) // fails when not a member, that is fine
		if _, err := sh("usermod", "-L", "-e", "1", name); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := endUserSessions(name); err != nil { // disabled in the directory: running sessions end too
			errs = append(errs, err)
		}
		forgetSSO(name) // coming back later must not skip the SSO confirmation
		if a.state.DirRemoved == nil {
			a.state.DirRemoved = map[string]bool{}
		}
		a.state.DirRemoved[name] = true // a helpdesk unlock must not bring it back
		delete(a.state.RemovePending, name)
		a.event("locked removed user %s", name)
	}
	b, _ := json.Marshal(cur)
	if _, err := writeIfChanged(usersFile, string(b), 0o600); err != nil {
		errs = append(errs, err)
	}
	if !login {
		// after the removals: only people still listed get their password back
		return errors.Join(append(errs, a.disableLogin())...)
	}
	pp := pamPolicy{Login: a.pol.Login, OfflineLockHours: a.pol.OfflineLockHours, CheckinSeconds: a.pol.CheckinSeconds}
	// from the policy: declaredProxy is still empty after a start until
	// applyExtra runs, later in the same cycle
	if p := a.pol.Extra.Proxy; p != nil && *p != (api.Proxy{}) {
		pp.Proxy = p
	}
	lb, _ := json.Marshal(pp)
	if _, err := writeIfChanged(loginFile, string(lb), 0o600); err != nil {
		errs = append(errs, err)
	}
	if err := a.installPAM(); err != nil {
		errs = append(errs, err)
	}
	// an automatic login would start a session of a managed user without
	// SSO and without a password (gdm-autologin is not the hooked stack)
	errs = append(errs, disableAutologin())
	a.syncPasswordLocks()
	return errors.Join(errs...)
}

// removals lists who leaves the managed users: in prev and no longer in
// cur, plus earlier removals whose lock failed. Names back in cur are listed
// too, so the caller drops them from pending.
func removals(prev, cur map[string]string, pending map[string]bool) []string {
	var out []string
	for name := range prev {
		if _, keep := cur[name]; !keep && !pending[name] {
			out = append(out, name)
		}
	}
	for name := range pending {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// revokeAdmin takes a listed non admin out of every group that reaches root,
// not only the one admin group granted.
func (a *Agent) revokeAdmin(name string) error {
	var errs []error
	revoked := false
	for _, g := range slices.Concat(adminGroups, rootEquivalentGroups) {
		if !slices.Contains(groupMembers(g), name) {
			continue
		}
		if _, err := sh("gpasswd", "-d", name, g); err != nil {
			errs = append(errs, err)
		} else {
			revoked = true
		}
	}
	if revoked {
		a.event("revoked admin from %s", name)
	}
	// other routes to root (primary group, sudo or doas rules) are not
	// the list's to remove: reported, not hidden
	if why := privileged(name); why != "" {
		errs = append(errs, fmt.Errorf("admin rights of %s not revoked: %s", name, why))
	}
	return errors.Join(errs...)
}

// lockedByIT: locked with user_lock (state user_locked) or expired, which
// user_lock and the removal of a managed user set (usermod -e 1).
func lockedByIT(name string, now time.Time) bool {
	var st struct {
		UserLocked map[string]bool `json:"user_locked"`
	}
	if b, err := os.ReadFile(stateFile); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	if st.UserLocked[name] {
		return true
	}
	for _, f := range shadowEntries() {
		if f[0] == name {
			return shadowExpired(f, now)
		}
	}
	return false
}

// shadowExpired applies the account expiry of a shadow entry (days since
// 1970) as pam_unix does: expired from that day on.
func shadowExpired(f []string, now time.Time) bool {
	if len(f) < 8 || f[7] == "" {
		return false
	}
	days, err := strconv.ParseInt(f[7], 10, 64)
	return err == nil && days >= 0 && now.Unix()/86400 >= days
}

func accountExpired(name string) bool {
	for _, f := range shadowEntries() {
		if f[0] == name && len(f) > 7 && f[7] == "1" {
			return true
		}
	}
	return false
}

// disableLogin undoes the desktop login when its declaration is gone: the PAM
// hook, and the password locks the SSO rules set. Without this, the policy
// file left behind kept locking managed users with no SSO left to unlock them.
func (a *Agent) disableLogin() error {
	if _, ok := readPAMPolicy(); !ok && !pamInstalled() {
		return nil
	}
	err := a.removePAM()
	if deviceLocked() || a.state.OfflineLocked {
		return err // the device lock decides now; the release follows after the unlock
	}
	a.syncSSODeny(nil) // the SSH denial of SSO locked users goes with the SSO rules
	for _, user := range unlockOnDisable(readUsers(), &a.state) {
		if passwordLocked(user) {
			// fails for accounts that never had a password; those need a reset
			if _, uerr := sh("usermod", "-U", user); uerr == nil {
				a.event("local password of %s unlocked: desktop login switched off", user)
			}
		}
	}
	// users.json stays: when the login comes back, people removed meanwhile
	// are still recognized as removed and locked
	if rerr := os.Remove(loginFile); rerr != nil && !os.IsNotExist(rerr) {
		err = errors.Join(err, rerr)
	}
	return err
}

// unlockOnDisable: managed users whose SSO lock goes with the login, not
// those IT locked or the directory removed (a removal still pending too).
func unlockOnDisable(users map[string]string, st *State) []string {
	var out []string
	for user := range users {
		if !st.UserLocked[user] && !st.DirRemoved[user] && !st.RemovePending[user] {
			out = append(out, user)
		}
	}
	slices.Sort(out)
	return out
}

func pamInstalled() bool { return exists(pamMarker) }

// pamActive checks the generated PAM stack, not just our marker, so a profile
// removed by pam-auth-update or authselect is detected and reinstalled.
func pamActive() bool {
	for _, f := range []string{"/etc/pam.d/common-auth", "/etc/pam.d/system-auth", "/etc/pam.d/base-auth"} {
		for l := range strings.SplitSeq(readFile(f), "\n") {
			if strings.Contains(l, "pam_exec.so") && strings.Contains(l, " pam-auth") {
				// older installs lack expose_authtok or the "auth" type and are replaced
				return strings.HasPrefix(strings.TrimSpace(l), "auth") && strings.Contains(l, "expose_authtok")
			}
		}
	}
	return false
}

func pamLine(exe string) string {
	return "pam_exec.so quiet stdout expose_authtok " + exe + " pam-auth"
}

// accountLine is the account phase gate (PAMAccount). It runs after any
// auth module, so pam_fprintd, pam_u2f, smartcards and pam_sss cannot skip
// the SSO rules or the device lock. The package scripts take it out before
// the binary goes: a missing binary fails the line like a refusal.
func accountLine(exe string) string {
	return "pam_exec.so quiet stdout " + exe + " pam-account"
}

// accountStackFile is the shared account stack of the family (authselect:
// the selected system-auth). gdm-fingerprint, gdm-smartcard and
// kde-fingerprint include it. "" when the family has none.
func accountStackFile(family string) string {
	return resolvedStack(map[string]string{"debian": "/etc/pam.d/common-account", "fedora": "/etc/pam.d/system-auth",
		"arch": "/etc/pam.d/system-auth", "alpine": "/etc/pam.d/base-account", "suse": "/etc/pam.d/common-account",
		"void": "/etc/pam.d/system-auth"}[family])
}

// accountGateActive: the gate is in the account stack, or there is no
// account stack to put it in.
func accountGateActive(family string) bool {
	f := accountStackFile(family)
	if f == "" {
		return true
	}
	for l := range strings.SplitSeq(readFile(f), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "account") && strings.Contains(l, "pam_exec.so") && strings.Contains(l, " pam-account") {
			return true
		}
	}
	return false
}

func (a *Agent) installPAM() error {
	if pamInstalled() && pamActive() && accountGateActive(a.host.family) {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if a.host.family == "debian" {
		// the profile ships with the package (/usr/share is package owned);
		// only older installs without it get it written here
		if !exists(pamDebian) {
			cfg := fmt.Sprintf("Name: LiMDM OIDC login\nDefault: no\nPriority: 300\nAuth-Type: Primary\nAuth:\n\t[success=end default=ignore]\t%s\n"+
				"Account-Type: Additional\nAccount:\n\trequired\t%s\n", pamLine(exe), accountLine(exe))
			if _, err := writeIfChanged(pamDebian, cfg, 0o644); err != nil {
				return err
			}
		}
		if _, err := sh("pam-auth-update", "--package", "--enable", "limdm"); err != nil {
			return err
		}
	} else if f := pamStackFile(a.host.family); f != "" {
		if err := editPAMStack(f, "auth       sufficient   "+pamLine(exe)); err != nil {
			return err
		}
		if af := accountStackFile(a.host.family); af != "" {
			if err := editAccountStack(af, "account    required     "+accountLine(exe)); err != nil {
				return err
			}
		}
	} else if a.host.family != "fedora" {
		return errors.New("no PAM stack found (Alpine needs linux-pam)")
	} else if err := authselectInstall(exe); err != nil {
		return err
	}
	if !pamActive() {
		// pam-auth-update leaves locally edited files alone and still succeeds
		return errors.New("the PAM hook is not in the auth stack after the install (locally edited PAM files?)")
	}
	if !pamInstalled() {
		a.event("installed PAM OIDC login")
	}
	if err := os.WriteFile(pamMarker, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		return err
	}
	if !accountGateActive(a.host.family) {
		// the marker stays: removePAM must still take the auth hook out
		return errors.New("the PAM account check is not in the account stack after the install (locally edited PAM files?)")
	}
	return nil
}

func (a *Agent) removePAM() error {
	if !pamInstalled() {
		return nil
	}
	if a.host.family == "debian" {
		if _, err := sh("pam-auth-update", "--package", "--remove", "limdm"); err != nil {
			return err
		}
	} else if f := pamStackFile(a.host.family); f != "" {
		if err := restorePAMStack(f); err != nil {
			return err
		}
		if af := accountStackFile(a.host.family); af != "" && af != f {
			if err := restorePAMStack(af); err != nil {
				return err
			}
		}
	} else {
		prev := strings.Fields(readTrim(authPrev))
		if len(prev) == 0 {
			prev = []string{"local"}
		}
		if _, err := sh("authselect", append([]string{"select"}, append(prev, "--force")...)...); err != nil {
			return err
		}
		// restored: a later uninstall must not select it again over what
		// IT changed meanwhile (realm join, with-faillock)
		if err := os.Remove(authPrev); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	a.event("removed PAM OIDC login")
	return os.Remove(pamMarker)
}

// authselectInstall clones the current authselect profile into custom/limdm and
// inserts the pam_exec line into system-auth and password-auth.
func authselectInstall(exe string) error {
	cur, err := sh("authselect", "current", "--raw")
	if err != nil {
		return err
	}
	fields := strings.Fields(cur)
	if len(fields) == 0 {
		return errors.New("authselect: no profile selected")
	}
	if fields[0] != "custom/limdm" {
		if err := os.WriteFile(authPrev, []byte(strings.Join(fields, " ")), 0o600); err != nil {
			return err
		}
		// the copy follows the base: a stale one would revert a later
		// change of the profile (sssd after realm join)
		if readTrim(authBase) != fields[0] || !exists("/etc/authselect/custom/limdm") {
			if err := os.RemoveAll("/etc/authselect/custom/limdm"); err != nil { // not selected now
				return err
			}
			if _, err := sh("authselect", "create-profile", "limdm", "-b", fields[0]); err != nil {
				return err
			}
			if err := os.WriteFile(authBase, []byte(fields[0]), 0o600); err != nil {
				return err
			}
		}
	}
	for _, f := range []string{"system-auth", "password-auth"} {
		p := "/etc/authselect/custom/limdm/" + f
		patched, err := insertPAMLine(readFile(p), "auth        sufficient                                   "+pamLine(exe))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if _, err := writeIfChanged(p, patched, 0o644); err != nil {
			return err
		}
	}
	// the account gate also in the stacks gdm-fingerprint and gdm-smartcard include
	for _, f := range []string{"system-auth", "password-auth", "fingerprint-auth", "smartcard-auth"} {
		p := "/etc/authselect/custom/limdm/" + f
		if !exists(p) {
			continue
		}
		patched, err := insertAccountLine(readFile(p), "account     required                                     "+accountLine(exe))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if _, err := writeIfChanged(p, patched, 0o644); err != nil {
			return err
		}
	}
	_, err = sh("authselect", append([]string{"select", "custom/limdm"}, append(fields[1:], "--force")...)...)
	return err
}

// insertPAMLine puts line before the first auth module that actually
// authenticates (after pam_env, pam_faildelay and faillock preauth).
func insertPAMLine(content, line string) (string, error) {
	if strings.Contains(content, line) {
		return content, nil
	}
	lines := strings.Split(withoutHook(content, " pam-auth"), "\n") // drop an older version of our line
	for i, l := range lines {
		f := strings.Fields(l)
		// "-auth" too: a line inserted after pam_systemd_home's
		// [success=2] would shift its jump onto pam_faillock authfail
		if len(f) < 3 || f[0] != "auth" && f[0] != "-auth" {
			continue
		}
		if strings.Contains(l, "pam_env.so") || strings.Contains(l, "pam_faildelay.so") || strings.Contains(l, "pam_faillock.so") {
			continue
		}
		return strings.Join(slices.Insert(lines, i, line), "\n"), nil
	}
	return "", errors.New("no auth module found")
}

// insertAccountLine puts the account gate first in the account stack, before
// any "sufficient" module (pam_localuser) could end the stack.
func insertAccountLine(content, line string) (string, error) {
	if strings.Contains(content, line) {
		return content, nil
	}
	lines := strings.Split(withoutHook(content, " pam-account"), "\n")
	for i, l := range lines {
		if f := strings.Fields(l); len(f) >= 3 && (f[0] == "account" || f[0] == "-account") {
			return strings.Join(slices.Insert(lines, i, line), "\n"), nil
		}
	}
	return "", errors.New("no account module found")
}

// PAMAuth is the pam_exec entry point. Exit code 0 grants access; 1 hands
// over to pam_unix, which only accepts a local password the agent left unlocked.
func PAMAuth() int {
	// pam_exec passes only the PAM environment, which has no PATH during
	// authentication: chpasswd, usermod and pwscore must be found anyway
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") //nolint:errcheck // valid name, cannot fail
	if os.Getenv("PAM_TYPE") != "auth" {
		return 1
	}
	pw := readAuthtok()
	service := os.Getenv("PAM_SERVICE")
	if !localService(service, os.Getenv("PAM_RHOST"), os.Getenv("PAM_TTY"), procSessionText("self")) {
		return 1 // remote or unknown service: never start a device flow, pam_unix decides
	}
	username := os.Getenv("PAM_USER")
	// the PAM environment rarely carries LANG: the system locale decides
	lang := locale.System()
	if os.Geteuid() != 0 {
		// a screen locker running as the user (swaylock, kscreenlocker):
		// the mapping and the client secret are root only, the agent runs
		// the checks and the flow for the calling user
		return pamAuthViaAgent(lang, username, pw)
	}
	now := time.Now()
	cfg, email, key, arg, flow := pamCheck(username, pw, now)
	// polkit authenticates the admin picked in the dialog (PAM_USER), not
	// the person typing: the typed text never becomes that admin's local
	// password and no SSO is recorded for them, only this one action is
	// answered. pam_unix behind the hook needs the admin's own password.
	polkit := !storesSSO(service)
	if polkit && key == pwRuleKey {
		key, arg, flow = "", "", true // no password rules for text that is never stored
	}
	if key != "" {
		fmt.Println(pamMessage(lang, key, arg))
		if ssoRequired(key, flow) {
			lockForSSO(username)
		}
		return 1
	}
	if !flow {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), flowTimeout(service))
	defer cancel()
	err := deviceLogin(idpContext(ctx, proxyFor(cfg.Proxy)), lang, cfg.Login, email)
	if err == nil && cfg.LocalPassword && !polkit {
		err = setLocalPassword(username, pw)
	}
	if err == nil && !polkit {
		// recorded in every mode, so the console shows who used SSO; only
		// with a local password does the record decide anything. The time
		// of the confirmation, not of the start: the account phase checks
		// that it is fresh (PAMAccount).
		if rerr := recordSSO(username, email, time.Now()); cfg.LocalPassword {
			err = rerr
		}
	}
	recordAuthEvent(username, email, err)
	if err != nil {
		lockForSSO(username)
		fmt.Println(locale.T(lang, "Login failed: %v", locale.T(lang, err.Error())))
		return 1
	}
	return 0
}

// Messages of the account phase gate (catalog keys).
const (
	ssoAccountKey = "Confirm your company account to keep using this device."
	lockedKey     = "locked by IT"
)

// accountServices are checked in the account phase besides pamServices:
// fingerprint and smartcard logins of the display managers.
var accountServices = []string{"gdm-fingerprint", "gdm-smartcard", "kde-fingerprint"}

// PAMAccount is the pam_exec entry point of the account phase, which runs
// after whichever auth module succeeded (password, fingerprint, U2F key,
// smartcard, pam_sss). Exit code 0 lets the login go on, 1 refuses it. Only
// the local login services and lockers are checked, every other service
// (sshd, sudo, cron) passes. Unmanaged accounts, a missing policy and an
// agent that cannot be asked pass as well, like the auth hook. A locker that
// never calls pam_acct_mgmt (i3lock, swaylock and other small lockers) is not
// covered: for it only the auth hook and the locked password remain.
func PAMAccount() int {
	os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") //nolint:errcheck // valid name, cannot fail
	service := os.Getenv("PAM_SERVICE")
	_, listed := pamServices[service]
	if os.Getenv("PAM_TYPE") != "account" || !listed && !slices.Contains(accountServices, service) {
		return 0
	}
	username := os.Getenv("PAM_USER")
	var key string
	if os.Geteuid() == 0 {
		// polkit answers for an admin picked in the dialog: only the device
		// lock applies there, its SSO is not the requester's to satisfy
		key = accountRefusal(username, storesSSO(service), time.Now())
	} else {
		key = accountViaAgent(username)
	}
	if key == "" {
		return 0
	}
	fmt.Println(pamMessage(locale.System(), key, ""))
	return 1
}

// accountViaAgent is PAMAccount for a locker running as the user: the
// device lock is read directly (/etc/nologin is public), the rest the agent
// decides for the calling user.
func accountViaAgent(username string) string {
	if lockRefuses(username) {
		return readFile(nologinFile)
	}
	if u, err := user.Current(); err != nil || u.Username != username {
		return "" // a locker only unlocks its own user, the auth hook does the same
	}
	resp, err := desktopCall(DesktopRequest{Op: "pam-account"})
	if err != nil || resp.Error != ssoAccountKey && resp.Error != lockedKey {
		return "" // agent unreachable or the peer not answered (xrdp): pass like the hook
	}
	return resp.Error
}

// accountRefusal decides the account phase for username; "" lets it pass,
// otherwise a message key. sso false checks only the device lock.
func accountRefusal(username string, sso bool, now time.Time) string {
	if lockRefuses(username) {
		return readFile(nologinFile)
	}
	if _, ok := readUsers()[username]; !ok || !sso {
		return ""
	}
	cfg, ok := readPAMPolicy()
	if !ok || !pamActive() {
		return "" // without the hook nothing could confirm SSO: syncPasswordLocks unlocks too
	}
	if lockedByIT(username, now) {
		return lockedKey
	}
	t, confirmed := readSSO()[username]
	if ssoLockWanted(cfg, username, now) && !freshConfirmation(t, confirmed, now) {
		return ssoAccountKey
	}
	return ""
}

// lockRefuses: the device is locked (console, compliance, lost mode or the
// offline lock) and username is not root. Covers directory (NSS) accounts
// and lockers that skip pam_nologin.
func lockRefuses(username string) bool {
	return (deviceLocked() || readFile(nologinFile) == offlineText) && !isRoot(username)
}

// isRoot: username has uid 0. Unknown names are not root.
func isRoot(username string) bool {
	u, err := user.Lookup(username)
	return err == nil && u.Uid == "0"
}

// storesSSO: a successful device flow of service sets the local password
// and records the confirmation for PAM_USER. Not for polkit, where PAM_USER
// is the admin picked in the dialog and someone else typed.
func storesSSO(service string) bool { return service != "polkit-1" }

// freshConfirmation: the auth hook (or the agent for a locker) recorded an
// SSO confirmation of this login moments ago. In pure SSO mode SSO stays due
// right after it, so only this tells the hook's success from a fingerprint.
// ponytail: a two minute window, a one shot token from the hook if a second
// factor within that window matters.
func freshConfirmation(t time.Time, confirmed bool, now time.Time) bool {
	d := now.Sub(t)
	return confirmed && d >= -time.Minute && d <= 2*time.Minute
}

// pwRuleKey refuses a password that cannot become the local password.
const pwRuleKey = "SSO confirmation required. Enter the password you want to use on this device, then confirm on your phone: %v"

// ssoRequired: pamCheck refused because only SSO may let the user in, so
// the fall through to pam_unix must not accept the old local password.
func ssoRequired(key string, flow bool) bool {
	return flow || key == pwRuleKey || key == offlineText || deviceLocked()
}

// lockForSSO locks the local password before the hook hands over to
// pam_unix; the agent would lock it only at its next cycle (or, offline
// after a boot, not before it reaches the network).
func lockForSSO(user string) {
	if !passwordLocked(user) {
		_, _ = sh("usermod", "-L", user)
	}
}

// flowTimeout is how long the hook waits for the confirmation: login gives
// up after LOGIN_TIMEOUT (login.defs, 60 s by default) and would leave the
// hook waiting for nobody.
func flowTimeout(service string) time.Duration {
	if service != "login" {
		return 5 * time.Minute
	}
	secs := 60
	for l := range strings.SplitSeq(readFile("/etc/login.defs"), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "LOGIN_TIMEOUT" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
				secs = n
			}
		}
	}
	return time.Duration(secs) * time.Second
}

// pamCheck makes the decisions before a device flow, for the hook and for
// the agent acting for a screen locker. A message key (with its argument)
// refuses; no key and flow false hand over to pam_unix.
func pamCheck(username, pw string, now time.Time) (cfg pamPolicy, email, key, arg string, flow bool) {
	email, ok := readUsers()[username]
	if !ok {
		return cfg, "", "", "", false // not centrally managed, fall through to local password
	}
	if cfg, ok = readPAMPolicy(); !ok {
		return cfg, email, "", "", false
	}
	if s := readFile(nologinFile); s != "" {
		return cfg, email, s, "", false // a lost mode text of IT is shown as written
	}
	if lastContactOverdue(cfg, now) {
		return cfg, email, offlineText, "", false
	}
	if lockedByIT(username, now) {
		// user_lock or a removal: SSO must neither let them in nor replace
		// the locked password; pam_unix refuses the locked one
		return cfg, email, "", "", false
	}
	if !ssoLockWanted(cfg, username, now) && !passwordLocked(username) {
		return cfg, email, "", "", false // bound and not overdue: pam_unix checks the local password
	}
	if cfg.LocalPassword {
		if err := checkLocalPassword(username, pw); err != nil {
			return cfg, email, pwRuleKey, err.Error(), false
		}
	}
	return cfg, email, "", "", true
}

func pamMessage(lang, key, arg string) string {
	if arg != "" {
		return locale.T(lang, key, locale.T(lang, arg))
	}
	return strings.TrimRight(locale.T(lang, key), "\n")
}

// idpContext makes the OIDC and OAuth2 calls under ctx use proxy.
func idpContext(ctx context.Context, proxy func(*http.Request) (*url.URL, error)) context.Context {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = proxy
	return oidc.ClientContext(ctx, &http.Client{Transport: t, Timeout: time.Minute})
}

// desktopCall sends one request to the agent's desktop socket.
var desktopCall = func(req DesktopRequest) (DesktopResponse, error) {
	var resp DesktopResponse
	c, err := net.DialTimeout("unix", desktopSocket, 5*time.Second)
	if err != nil {
		return resp, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return resp, err
	}
	err = json.NewDecoder(c).Decode(&resp)
	return resp, err
}

var pamPoll = 2 * time.Second

// pamAuthViaAgent is PAMAuth for a hook running as the user: the agent
// checks the caller (peer credentials) and runs the device flow; the hook
// shows the code and waits for a fresh confirmation.
func pamAuthViaAgent(lang, username, pw string) int {
	if u, err := user.Current(); err != nil || u.Username != username {
		return 1 // a locker only unlocks its own user; the agent acts for the caller
	}
	start := time.Now().Add(-2 * time.Second) // stored confirmation times may be rounded
	resp, err := desktopCall(DesktopRequest{Op: "pam-auth", Passphrase: pw})
	if err != nil {
		return 1
	}
	if resp.Error != "" {
		arg := ""
		if resp.SSO != nil {
			arg = resp.SSO.Error
		}
		fmt.Println(pamMessage(lang, resp.Error, arg))
		return 1
	}
	if resp.SSO == nil || !resp.SSO.Running {
		return 1 // unmanaged, or no flow needed: pam_unix decides
	}
	fmt.Println(locale.T(lang, "Confirm the sign in with your company account:\nOpen %s and enter the code %s", resp.SSO.URI, resp.SSO.Code))
	flow := resp.SSO.Flow // only the outcome of this flow counts, not one started elsewhere
	for deadline := time.Now().Add(5 * time.Minute); time.Now().Before(deadline); {
		time.Sleep(pamPoll)
		resp, err = desktopCall(DesktopRequest{Op: "sso-status"})
		if err != nil || resp.SSO == nil {
			return 1
		}
		if resp.SSO.Running && resp.SSO.Flow == flow {
			continue
		}
		if c := resp.SSO.Confirmed; resp.SSO.Flow == flow && resp.SSO.Error == "" && c != nil && c.After(start) {
			return 0
		}
		fmt.Println(locale.T(lang, "Login failed: %v", locale.T(lang, cmpOr(resp.SSO.Error, "not confirmed"))))
		return 1
	}
	return 1
}

func deviceLogin(ctx context.Context, lang string, cfg api.Login, email string) error {
	flow, err := startDeviceFlow(ctx, cfg)
	if err != nil {
		return err
	}
	// the mapped email is not shown: the user is not authenticated yet
	fmt.Println(locale.T(lang, "Confirm the sign in with your company account:\nOpen %s and enter the code %s", flow.URI, flow.Code))
	return flow.finish(ctx, cfg, email)
}

// deviceFlow is a started OAuth device authorization: the user opens URI
// and enters Code, finish waits for the confirmation and checks the account.
type deviceFlow struct {
	URI, Code string
	provider  *oidc.Provider
	oc        oauth2.Config
	da        *oauth2.DeviceAuthResponse
}

func startDeviceFlow(ctx context.Context, cfg api.Login) (*deviceFlow, error) {
	p, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, errors.New("identity provider unreachable")
	}
	ep := p.Endpoint()
	if ep.DeviceAuthURL == "" {
		return nil, errors.New("provider does not support the device authorization grant")
	}
	oc := oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Endpoint: ep,
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
	da, err := oc.DeviceAuth(ctx)
	if err != nil {
		// oauth2 appends the response body (an HTML page of a proxy, say):
		// one short line for the login screen and the event log
		return nil, fmt.Errorf("device authorization: %s", printable(oneLine(err.Error())))
	}
	uri := da.VerificationURIComplete
	if uri == "" {
		uri = da.VerificationURI
	}
	if err := checkVerification(uri, da.UserCode); err != nil {
		return nil, err
	}
	return &deviceFlow{URI: uri, Code: da.UserCode, provider: p, oc: oc, da: da}, nil
}

// checkVerification accepts what the identity provider wants shown: the
// tray hands the URI to xdg-open, which opens any scheme, and the CLI and
// lock screen print both.
func checkVerification(uri, code string) error {
	if u, err := url.Parse(uri); err != nil || u.Scheme != "https" || u.Host == "" || printable(uri) != uri ||
		code == "" || printable(code) != code {
		return errors.New("identity provider sent an invalid verification URI or code")
	}
	return nil
}

func (f *deviceFlow) finish(ctx context.Context, cfg api.Login, email string) error {
	tok, err := f.oc.DeviceAccessToken(ctx, f.da)
	if err != nil {
		return errors.New("not confirmed")
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := f.provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return errors.New("invalid ID token")
	}
	var c api.IDClaims
	if err := idt.Claims(&c); err != nil {
		return errors.New("invalid ID token")
	}
	return checkIdentity(cfg.Issuer, c, email, cfg.AllowedDomain)
}

// printable drops control characters (terminal escape sequences).
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func checkIdentity(issuer string, c api.IDClaims, wantEmail, domain string) error {
	gotEmail, ok := api.VerifiedEmail(issuer, c)
	if !ok {
		return errors.New("email not verified")
	}
	if !api.SameEmail(gotEmail, wantEmail) {
		return errors.New("account does not match this user")
	}
	if !api.DomainAllowed(issuer, gotEmail, c.HD, domain) {
		return errors.New("account is not in the allowed domain")
	}
	return nil
}

const authEvents = "/var/lib/limdm/auth-events.log"

func recordAuthEvent(username, email string, err error) {
	msg := fmt.Sprintf("%s login ok user=%s email=%s", time.Now().UTC().Format(time.RFC3339), username, email)
	if err != nil {
		msg = fmt.Sprintf("%s login failed user=%s email=%s: %v", time.Now().UTC().Format(time.RFC3339), username, email, err)
	}
	f, ferr := os.OpenFile(authEvents, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if ferr == nil {
		fmt.Fprintln(f, oneLine(msg)) // each line is one device event
		f.Close()
	}
}

// oneLine makes text from outside (identity provider answers) a single
// line of at most 300 bytes.
func oneLine(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), 300)
}

// pamServices run the SSO device flow: display managers, the text console
// and screen lockers at the device. sshd and other remote services are
// excluded, so an unauthenticated network client can neither start a device
// flow (code phishing, a root process waiting on the IdP) nor learn which
// accounts are managed. su, sudo and their variants are excluded too: any
// local or SSH user could make the device show another user's code and
// phish its confirmation. The value is true for polkit, which may
// authenticate as another (admin) user: it runs the flow only inside a
// local logind session with a seat. swaylock and i3lock are missing on
// purpose: they drop PAM text, so nobody would see the code while the
// unlock hangs for minutes; the tray confirms in the session instead.
var pamServices = map[string]bool{
	"login": false, "gdm-password": false, "lightdm": false, "sddm": false, "lxdm": false, "slim": false,
	"kde": false, "gnome-screensaver": false, "xscreensaver": false, "cinnamon-screensaver": false, "mate-screensaver": false,
	"xfce4-screensaver": false, "polkit-1": true,
	// greeters and lockers of compositors and window managers
	"greetd": false, "cosmic-greeter": false, "hyprlock": false, "gtklock": false, "waylock": false,
	"xsecurelock": false, "kscreensaver": false, "plasma-login": false, "lxqt-lockscreen": false,
}

// localService decides whether a PAM request may start a device flow:
// a listed service, no remote host (PAM_RHOST, any value), no pseudo
// terminal (PAM_TTY), and a calling process (its cgroup) that is neither in
// a remote logind session nor below the SSH daemon.
func localService(service, rhost, tty, cgroup string) bool {
	seat, ok := pamServices[service]
	if !ok || rhost != "" || strings.Contains(tty, "pts/") || remoteCgroup(cgroup) {
		return false
	}
	if s := logindSession(cgroup); s != nil {
		return s["SEAT"] != ""
	}
	// outside a session: login and display managers authenticate before it
	// exists, a locker only ever unlocks its own user
	return !seat
}

// pamStackFile is the shared auth stack edited directly on families without
// pam-auth-update or authselect: Arch's and Void's system-auth, Alpine's base-auth
// (with linux-pam), SUSE's common-auth. "" elsewhere. On SUSE common-auth
// links to pam-config's common-auth-pc; the target is edited so the link
// stays, and a pam-config run that drops the line is caught by pamActive.
func pamStackFile(family string) string {
	return resolvedStack(map[string]string{"arch": "/etc/pam.d/system-auth", "alpine": "/etc/pam.d/base-auth", "suse": "/etc/pam.d/common-auth",
		"void": "/etc/pam.d/system-auth"}[family])
}

// resolvedStack is f with its symlinks resolved, "" when it does not exist.
func resolvedStack(f string) string {
	if f == "" || !exists(f) {
		return ""
	}
	if t, err := filepath.EvalSymlinks(f); err == nil {
		return t
	}
	return f
}

// editPAMStack inserts the hook before the first auth module.
func editPAMStack(file, line string) error {
	next, err := insertPAMLine(readFile(file), line)
	if err != nil {
		return err
	}
	_, err = writeIfChanged(file, next, 0o644)
	return err
}

func editAccountStack(file, line string) error {
	next, err := insertAccountLine(readFile(file), line)
	if err != nil {
		return err
	}
	_, err = writeIfChanged(file, next, 0o644)
	return err
}

// restorePAMStack takes only the hook line out: a copy of the file from the
// install would drop every later change (pam_pwquality, pam-config --sss).
func restorePAMStack(file string) error {
	if _, err := writeIfChanged(file, withoutPAMLine(readFile(file)), 0o644); err != nil {
		return err
	}
	// backups of older agents are no longer restored
	if err := os.Remove(stateDir + "/pam-" + filepath.Base(file) + ".orig"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// withoutPAMLine drops LiMDM's auth hook and account gate.
func withoutPAMLine(content string) string {
	return withoutHook(content, " pam-auth", " pam-account")
}

// withoutHook drops the pam_exec lines that run one of the agent's ops.
func withoutHook(content string, ops ...string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(content, "\n"), func(l string) bool {
		return strings.Contains(l, "pam_exec.so") && slices.ContainsFunc(ops, func(op string) bool { return strings.Contains(l, op) })
	}), "\n")
}
