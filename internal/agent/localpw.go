package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Local password after SSO (api.Login.LocalPassword).
//
// pam_exec runs `limdm-agent pam-auth` with expose_authtok before pam_unix, so
// the hook receives the password the user typed:
//   - SSO confirmed within reverify_hours: the hook steps aside and pam_unix
//     checks the local password (offline, lock screen).
//   - otherwise: the hook runs the SSO device flow; on success the typed
//     password becomes the local password and the confirmation time is stored.
//
// The agent enforces the limits independently of the hook: it locks the local
// password of managed users whose confirmation is overdue, of every managed
// user when the server was unreachable for offline_lock_hours (then the whole
// device is locked through /etc/nologin), and always in pure SSO mode.

const (
	ssoFile          = stateDir + "/sso-verified.json" // username -> last SSO confirmation and its email
	offlineText      = "This device is locked because it could not reach the LiMDM server for too long.\nConnect it to the network; it unlocks automatically once the server is reachable.\n"
	minLocalPassword = 14
)

// pamPolicy is what the PAM hook reads (root only file).
type pamPolicy struct {
	api.Login
	OfflineLockHours int        `json:"offline_lock_hours,omitempty"`
	CheckinSeconds   int        `json:"checkin_seconds,omitempty"` // the hook knows how often the agent reaches the server
	Proxy            *api.Proxy `json:"proxy,omitempty"`           // declared proxy: pam_exec gives the hook no proxy environment
}

func readPAMPolicy() (pamPolicy, bool) {
	var p pamPolicy
	b, err := os.ReadFile(loginFile)
	if err != nil || json.Unmarshal(b, &p) != nil || !p.Enabled {
		return p, false
	}
	return p, true
}

// ssoRecord is one stored confirmation: when and for which company account.
type ssoRecord struct {
	At    time.Time `json:"at"`
	Email string    `json:"email,omitempty"`
}

// UnmarshalJSON also reads a bare time, the format before the email was
// stored.
func (r *ssoRecord) UnmarshalJSON(b []byte) error {
	type plain ssoRecord
	if json.Unmarshal(b, &r.At) == nil {
		return nil
	}
	return json.Unmarshal(b, (*plain)(r))
}

func loadSSO() map[string]ssoRecord {
	m := map[string]ssoRecord{}
	if b, err := os.ReadFile(ssoFile); err == nil {
		_ = json.Unmarshal(b, &m) // corrupt file: everybody needs SSO again
	}
	return m
}

func saveSSO(m map[string]ssoRecord) error {
	b, _ := json.Marshal(m)
	_, err := writeIfChanged(ssoFile, string(b), 0o600)
	return err
}

// readSSO returns the confirmations of the company accounts the users are
// mapped to now.
func readSSO() map[string]time.Time { return ssoConfirmed(loadSSO(), readUsers()) }

// ssoConfirmed drops a confirmation made for another email than the one
// mapped now: after a remap the previous holder's confirmation must not
// keep the account's local password working, also when the remap came
// while a flow ran or while the login item was off. Records from before
// the email was stored are kept.
func ssoConfirmed(m map[string]ssoRecord, users map[string]string) map[string]time.Time {
	out := map[string]time.Time{}
	for name, r := range m {
		if r.Email == "" || r.Email == users[name] {
			out[name] = r.At
		}
	}
	return out
}

// forgetSSO drops the confirmation of a removed user.
func forgetSSO(user string) {
	m := loadSSO()
	if _, ok := m[user]; !ok {
		return
	}
	delete(m, user)
	_ = saveSSO(m)
}

// deviceLocked: locked from the console or by the compliance policy. Local
// passwords are locked too, so screen lockers and sudo without pam_nologin
// cannot be used to get back in.
func deviceLocked() bool {
	s := readFile(nologinFile)
	return s == nologinText || strings.HasPrefix(s, lostPrefix)
}

func inLostMode() bool { return strings.HasPrefix(readFile(nologinFile), lostPrefix) }

// recordSSO stores a confirmation of user for email, the address mapped
// when the flow started.
func recordSSO(user, email string, at time.Time) error {
	m := loadSSO()
	m[user] = ssoRecord{At: at.UTC(), Email: email}
	return saveSSO(m)
}

// ssoDue reports whether user needs an SSO confirmation before the local password works.
func ssoDue(p pamPolicy, user string, now time.Time) bool {
	if clockSetBack(now) {
		return true
	}
	t, ok := readSSO()[user]
	return ssoDueAt(p, t, ok, serverOffline(p, now), now)
}

// ssoDueAt: a confirmation is due without one, after ReverifyHours, and
// offline (the server unreachable) only after the grace period on top, so
// travellers and login screens without network are not locked out.
func ssoDueAt(p pamPolicy, last time.Time, confirmed, offline bool, now time.Time) bool {
	if !p.LocalPassword || !confirmed || now.Before(last.Add(-clockTolerance)) {
		return true // a confirmation in the future: the clock was set back
	}
	age, reverify := now.Sub(last), time.Duration(p.ReverifyHours)*time.Hour
	if age <= reverify {
		return false
	}
	return !offline || age > reverify+p.Grace()
}

// ssoLockWanted: the local password of a managed user must be locked, so
// only an SSO confirmation at the login screen lets them in. Session mode:
// never confirmed, or overdue beyond the grace period while the device is
// online. Login mode: whenever a confirmation is due.
func ssoLockWanted(p pamPolicy, user string, now time.Time) bool {
	if !p.Session() || clockSetBack(now) {
		return ssoDue(p, user, now)
	}
	t, ok := readSSO()[user]
	return sessionLock(p, t, ok, serverOffline(p, now), now)
}

func sessionLock(p pamPolicy, last time.Time, confirmed, offline bool, now time.Time) bool {
	if !confirmed || now.Before(last.Add(-clockTolerance)) {
		return true
	}
	return !offline && now.Sub(last) > time.Duration(p.ReverifyHours+p.GraceHours)*time.Hour
}

// sessionDue: the desktop app should ask for a confirmation in the session.
func sessionDue(p pamPolicy, last time.Time, now time.Time) bool {
	return now.Sub(last) > time.Duration(p.ReverifyHours)*time.Hour
}

// clockTolerance is how far the clock may go back (a correction by NTP)
// before the agent treats it as set back on purpose.
const clockTolerance = 15 * time.Minute

// contactTimes reads the last server contact and the latest time the agent
// has seen from the agent state (zero when unknown).
func contactTimes() (last, seen time.Time) {
	var st struct {
		LastContact time.Time `json:"last_contact"`
		ClockSeen   time.Time `json:"clock_seen"`
	}
	if b, err := os.ReadFile(stateFile); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st.LastContact, st.ClockSeen
}

// clockBehind: now is earlier than the last contact or the latest time seen,
// beyond clockTolerance. Without network nothing corrects a clock set back,
// which would otherwise lift the offline lock and every SSO deadline.
func clockBehind(now, last, seen time.Time) bool {
	hw := last
	if seen.After(hw) {
		hw = seen
	}
	return !hw.IsZero() && now.Before(hw.Add(-clockTolerance))
}

func clockSetBack(now time.Time) bool {
	last, seen := contactTimes()
	return clockBehind(now, last, seen)
}

// serverOffline: the agent has not reached the LiMDM server for
// offlineAfter. The agent stores the last contact right after every check in
// (enforceOffline), so the hook and the next cycle read a current value.
func serverOffline(p pamPolicy, now time.Time) bool {
	last, _ := contactTimes()
	if last.IsZero() {
		return false // unknown: no grace
	}
	return now.Sub(last) > offlineAfter(p.CheckinSeconds)
}

// offlineAfter is how long without contact counts as offline: three check in
// intervals, at least 30 minutes. A fixed 30 minutes called every device with
// an interval near that offline before each check in.
func offlineAfter(checkinSeconds int) time.Duration {
	interval := time.Duration(checkinSeconds) * time.Second
	if interval <= 0 {
		interval = 5 * time.Minute // checkinInterval's default
	}
	return max(30*time.Minute, 3*interval)
}

// lastContactOverdue reads the agent state; used by the hook before the agent
// had a chance to lock after a long time switched off.
func lastContactOverdue(p pamPolicy, now time.Time) bool {
	if p.OfflineLockHours <= 0 {
		return false
	}
	last, seen := contactTimes()
	if last.IsZero() {
		return false
	}
	return clockBehind(now, last, seen) || now.Sub(last) > time.Duration(p.OfflineLockHours)*time.Hour
}

func checkLocalPassword(user, pw string) error {
	switch {
	case len(pw) < minLocalPassword:
		return fmt.Errorf("choose a password with at least %d characters", minLocalPassword)
	case strings.ContainsAny(pw, "\n\x00"):
		return fmt.Errorf("the password contains invalid characters")
	case strings.Contains(strings.ToLower(pw), strings.ToLower(user)):
		return fmt.Errorf("the password must not contain the user name")
	case !pwPolicyOK(pw):
		return errPWPolicy
	}
	return nil
}

var errPWPolicy = errors.New("the password does not meet the password rules of this device: mix upper and lower case letters, digits and symbols, and avoid dictionary words")

// pwPolicyOK checks pw against pam_pwquality (pwscore reads the same
// settings) before the SSO device flow: chpasswd applies it only after
// the confirmation. Without pam_pwquality in the stack or without pwscore
// there is nothing to check here. A variable for tests.
var pwPolicyOK = func(pw string) bool {
	if !pamHasPWQuality() || !hasCmd("pwscore") {
		return true
	}
	_, err := commandWithStdin(pw + "\n")("pwscore") // the user name check is done above
	return err == nil
}

func setLocalPassword(user, pw string) error {
	cmd := commandWithStdin(user + ":" + pw + "\n")
	out, err := cmd("chpasswd")
	if err != nil {
		return fmt.Errorf("chpasswd: %s", lastLines(out, 1))
	}
	return nil
}

// readAuthtok reads what pam_exec expose_authtok writes to stdin (NUL terminated).
func readAuthtok() string {
	s, _ := bufio.NewReader(os.Stdin).ReadString(0)
	return strings.TrimRight(s, "\x00\r\n")
}

// passwordLocked reports whether the shadow entry of user is locked ("!").
func passwordLocked(user string) bool {
	for _, f := range shadowEntries() {
		if f[0] == user {
			return strings.HasPrefix(f[1], "!") || f[1] == "*"
		}
	}
	return false
}

// syncPasswordLocks applies the rules above to every managed user.
func (a *Agent) syncPasswordLocks() {
	p, ok := readPAMPolicy()
	if !ok {
		a.syncSSODeny(nil)
		return
	}
	now := time.Now()
	// without the hook in the auth stack nothing could let a user in whose
	// password the SSO rules locked; the device locks still apply
	hook := pamActive()
	var denied []string
	for user := range readUsers() {
		if a.state.UserLocked[user] {
			continue // locked by IT (also expired, which sshd refuses); only user_unlock releases it
		}
		want := a.state.OfflineLocked || deviceLocked() || hook && ssoLockWanted(p, user, now)
		if want {
			denied = append(denied, user)
		}
		has := passwordLocked(user)
		switch {
		case want && !has:
			if _, err := sh("usermod", "-L", user); err == nil {
				a.event("local password of %s locked until the next SSO confirmation", user)
			}
		case !want && has:
			// fails for accounts that never had a password; they keep needing SSO
			if _, err := sh("usermod", "-U", user); err == nil {
				a.event("local password of %s unlocked", user)
			}
		}
	}
	a.syncSSODeny(denied)
}

// ssoDenyDropin keeps managed users whose password is locked for SSO out of
// SSH: with UsePAM sshd skips its own locked password check, and key logins
// never reach the pam-auth hook. DenyUsers lines add up across files.
const ssoDenyDropin = "/etc/ssh/sshd_config.d/00-limdm-sso.conf"

func (a *Agent) syncSSODeny(users []string) {
	bin := sshdBinary()
	if bin == "" {
		return
	}
	content := ""
	if len(users) > 0 {
		slices.Sort(users)
		content = managedHeader + "DenyUsers " + strings.Join(users, " ") + "\n"
	}
	old, readErr := os.ReadFile(ssoDenyDropin)
	changed, err := writeOrRemove(ssoDenyDropin, content, 0o600)
	if err == nil && changed {
		_ = os.MkdirAll("/run/sshd", 0o755) //nolint:gosec // privilege separation dir, missing with socket activation; sshd -t needs it
		if _, err = sh(bin, "-t"); err != nil {
			if readErr == nil {
				_ = os.WriteFile(ssoDenyDropin, old, 0o600) //nolint:gosec // constant path, restoring the previous file
			} else {
				_ = os.Remove(ssoDenyDropin)
			}
		} else {
			for _, unit := range []string{"ssh", "sshd"} {
				_ = svc("reload-or-restart", unit)
			}
		}
	}
	if err != nil {
		a.log.Error("SSH access of SSO locked users", "err", err)
	}
}

// enforceOffline locks the device after offline_lock_hours without server
// contact and unlocks it once a check in succeeds.
func (a *Agent) enforceOffline(contact bool) {
	if a.state.Retired && !contact {
		return // no server will ever answer a retired device: never lock it
	}
	now := time.Now().UTC().Round(0)
	back := clockBehind(now, a.state.LastContact, a.state.ClockSeen)
	if back && !a.state.OfflineLocked && bootGrace() {
		// right after boot with an unsynchronized clock: a reset RTC, not
		// tampering. The lock follows once the grace ends or sync stays off.
		back = false
	}
	if contact || a.state.LastContact.IsZero() {
		a.state.LastContact = now // zero: first start with this feature, do not lock right away
		a.state.ClockSeen, back = now, false
		// on disk at once: syncPasswordLocks below and the PAM hook read
		// the contact from the state file, which the cycle writes only at its end
		a.saveState()
	}
	if now.After(a.state.ClockSeen) {
		a.state.ClockSeen = now // high water mark: a clock set back offline cannot lift the lock
	}
	h := a.pol.OfflineLockHours
	overdue := h > 0 && (back || now.Sub(a.state.LastContact) > time.Duration(h)*time.Hour)
	if overdue {
		// /etc/nologin leaves screen lockers and sudo open: the passwords
		// of every person go too, also of accounts the SSO rules do not cover
		// (every cycle, so accounts added meanwhile and older states are covered)
		if _, err := lockPasswords(); err != nil {
			a.event("offline lock: %v", err)
		}
	}
	switch {
	case overdue && !a.state.OfflineLocked:
		a.state.OfflineLocked = true
		if !deviceLocked() { // a manual lock and lost mode keep their own message
			if _, err := writeIfChanged(nologinFile, offlineText, 0o644); err != nil {
				a.event("offline lock: %v", err)
			}
		}
		_, _ = sh("loginctl", "lock-sessions")
		a.event("device locked: no server contact for more than %d hours", h)
	case !overdue && a.state.OfflineLocked:
		a.state.OfflineLocked = false
		if readFile(nologinFile) == offlineText {
			os.Remove(nologinFile)
		}
		if !deviceLocked() { // a manual lock or lost mode releases them on its own unlock
			if _, err := a.releasePasswords(); err != nil {
				a.event("offline lock: %v", err)
			}
		}
		a.event("device unlocked: server reachable again")
	}
	a.syncPasswordLocks()
}

// annotateSSO marks managed accounts in the inventory.
func annotateSSO(accts []api.Account) {
	users, seen := readUsers(), readSSO()
	for i := range accts {
		if _, ok := users[accts[i].Name]; !ok {
			continue
		}
		accts[i].SSO = true
		if t, ok := seen[accts[i].Name]; ok {
			accts[i].LastSSO = &t
		}
		accts[i].PwdLocked = passwordLocked(accts[i].Name)
	}
}
