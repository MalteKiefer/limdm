package agent

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

// retiredMarker releases a retired device for package removal: the
// removal hooks (limdm-check-release.sh, agent-preremove.sh) and "release"
// accept it in place of the console release, which a retired device can
// no longer receive (the server answers 410 to every call).
const retiredMarker = stateDir + "/retired"

// retiredRelease: IT retired this device, so removing the agent needs no
// console release. The marker alone does not count: the state must say so,
// and the marker must hold the server's signed retirement (retiredError),
// which a retired flag written into the state by hand lacks.
// RetiredRelease is retiredRelease for the package scripts: a marker the
// state does not back is someone's attempt to skip the console release, and
// IT hears about it.
func RetiredRelease() bool {
	if retiredRelease() {
		return true
	}
	if exists(retiredMarker) {
		_ = TamperReportWait("retired marker without a retired state or signed retirement: package removal without release attempted", 30*time.Second)
	}
	return false
}

func retiredRelease() bool {
	if !exists(retiredMarker) {
		return false
	}
	state := readFile(stateFile)
	return stateRetired(state) && retiredProofValid(readFile(retiredMarker), state, markedDeviceID(), time.Now())
}

// stateRetired reads the retired flag of a saved state.
func stateRetired(state string) bool {
	var st struct {
		Retired bool `json:"retired"`
	}
	return json.Unmarshal([]byte(state), &st) == nil && st.Retired
}

// checkRetiredMarker removes a retired marker the state does not back (a
// device that is managed again, or a marker made by hand) and reports it.
func (a *Agent) checkRetiredMarker() {
	if a.state.Retired || !exists(retiredMarker) {
		return
	}
	if os.Remove(retiredMarker) == nil {
		a.tamperEvent("agent: removal release of a retired device found on a managed device, removed")
	}
}

// stopIdleLocks ends the agent's idle lockers in every graphical session
// (retire: the screen lock policy no longer applies).
func stopIdleLocks() {
	for _, s := range graphicalSessions() {
		if argvUser(s.user) != nil {
			continue // never started for such a name (screenlock.go)
		}
		_, _ = run(10*time.Second, "systemctl", "--user", "--machine="+s.user+"@.host", "stop", "limdm-idle-lock")
	}
	idleMu.Lock()
	defer idleMu.Unlock()
	for uid, p := range idleFallback {
		_ = p.Kill()
		delete(idleFallback, uid)
	}
}

// reportWait bounds how long a new enrollment waits for the current server
// to receive its tamper report.
const reportWait = 30 * time.Second

// CheckReenroll guards "enroll" on a device that is already enrolled: a new
// enrollment ends the management by the current server like a removal, so
// it needs the console release (or a retired device), or force. The current
// server is told before the identity is replaced.
func CheckReenroll(force bool) error {
	if !enrolledDevice() || retiredRelease() {
		return nil
	}
	switch {
	case uninstallAllowed(time.Now()):
		_ = TamperReportWait("enrolled again with release from the console", reportWait)
	case force:
		_ = TamperReportWait("enrolled again with --force-reenroll, without release from the console", reportWait)
	default:
		_ = TamperReport("new enrollment attempted without release from the console")
		// the WireGuard rollout: the release must reach the device while
		// it still checks in (before the hub takes the agent port)
		return errors.New("refused: this device is enrolled; ask IT to allow the uninstall (release for re-enrollment) for this device in the console " +
			"and let it check in once, or pass --force-reenroll (reported to IT)")
	}
	return nil
}
