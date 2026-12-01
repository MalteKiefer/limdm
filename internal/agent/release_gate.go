package agent

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// The console's uninstall release (allow_uninstall) is the signed command
// itself, kept in uninstallRelease with the time it arrived. A file made
// by hand carries no signature of the pinned command key, so touching it
// no longer passes for a release from the console.

const (
	// removalReleased is the exit code of "removal-check" for a removal with
	// the console's release; 0 means none is needed (never enrolled, retired).
	removalReleased = 3
	identityMissing = stateDir + "/identity-missing" // the missing device key last reported
)

// uninstallGrant is the content of uninstallRelease.
type uninstallGrant struct {
	Command  api.Command `json:"command"`
	Received time.Time   `json:"received"`
}

// allowUninstall is the "allow_uninstall" command: removal is possible for one hour.
func allowUninstall(c api.Command) (string, error) {
	b, _ := json.Marshal(uninstallGrant{Command: c, Received: time.Now().UTC()})
	if err := os.WriteFile(uninstallRelease, b, 0o600); err != nil {
		return "", err
	}
	return "package removal allowed for one hour", nil
}

// uninstallAllowed: the console's release arrived less than one hour ago.
func uninstallAllowed(now time.Time) bool {
	b, err := os.ReadFile(uninstallRelease)
	if err != nil {
		return false
	}
	var cfg Config
	_ = json.Unmarshal([]byte(readFile(configFile)), &cfg)
	ok, _ := grantValid(b, readFile(stateFile), cfg.DeviceID, now)
	return ok
}

// grantValid checks a release file against the saved state: an
// allow_uninstall command signed by the pinned command key (any while no
// key is pinned, as for every command), received within the hour and
// created at most a day ago. forged reports a file that is no release at
// all, not merely an expired one.
func grantValid(grant []byte, state, deviceID string, now time.Time) (ok, forged bool) {
	var g uninstallGrant
	if json.Unmarshal(grant, &g) != nil || g.Command.Type != "allow_uninstall" {
		return false, true
	}
	var st struct {
		Key       string    `json:"command_key"`
		Prev      string    `json:"command_key_prev"`
		PrevUntil time.Time `json:"command_key_prev_until"`
	}
	_ = json.Unmarshal([]byte(state), &st)
	if st.Key != "" {
		var keys []ed25519.PublicKey
		for _, k := range []string{st.Key, st.Prev} {
			if b, err := hex.DecodeString(k); err == nil && len(b) == ed25519.PublicKeySize && (k == st.Key || now.Before(st.PrevUntil)) {
				keys = append(keys, b)
			}
		}
		if !signedBy(keys, api.CommandSigned(deviceID, g.Command), g.Command.Signature) {
			return false, true
		}
	}
	// the arrival time is not signed: the signed creation time bounds what
	// keeping an old release and rewriting it could reach
	if age := now.Sub(g.Command.CreatedAt); age > 24*time.Hour || age < -time.Hour {
		return false, false
	}
	return !now.Before(g.Received.Add(-time.Minute)) && now.Sub(g.Received) <= time.Hour, false
}

// checkUninstallGrant removes a release file that no longer counts, and
// reports one that is no signed console release (made by hand), like
// checkRetiredMarker.
func (a *Agent) checkUninstallGrant() {
	b, err := os.ReadFile(uninstallRelease)
	if err != nil {
		return
	}
	ok, forged := grantValid(b, readFile(stateFile), a.cfg.DeviceID, time.Now())
	if !ok && os.Remove(uninstallRelease) == nil && forged {
		a.tamperEvent("agent: uninstall release without a signed console command found, removed")
	}
}

// enrolledDevice: the device was enrolled, also when its key was moved
// away. Enrolled only sees the key; the gates of removal, release, a new
// enrollment and the watchdog must not take a missing key for a device
// that never enrolled.
func enrolledDevice() bool {
	return Enrolled() || exists(configFile) || stateEnrollment(readFile(stateFile))
}

func stateEnrollment(state string) bool {
	var st struct {
		Enrollment string `json:"enrollment"`
	}
	return json.Unmarshal([]byte(state), &st) == nil && st.Enrollment != ""
}

// RemovalCheck is the "removal-check" command of the package scripts: 0
// when removing the agent needs no release (never enrolled, retired by
// IT), removalReleased with the console's release, 1 otherwise.
func RemovalCheck() int {
	switch {
	case !enrolledDevice(), RetiredRelease():
		return 0
	case uninstallAllowed(time.Now()):
		return removalReleased
	}
	return 1
}

// missingIdentity reports, once, an enrolled device whose key is gone: the
// agent cannot check in any more and the server only sees it go silent.
func missingIdentity() []string {
	msg := ""
	if enrolledDevice() && !Enrolled() {
		msg = identityFile + " is missing on an enrolled device"
	}
	return reportOnce(identityMissing, msg)
}
