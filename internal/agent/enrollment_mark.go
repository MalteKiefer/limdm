package agent

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// enrollMark keeps the enrollment (device ID and pinned command keys) a
// second time, outside /etc/limdm and /var/lib/limdm: deleting both
// directories must not turn an enrolled device into one that never
// enrolled (removal, a new enrollment and the watchdog need no release
// then), and a state without its command key must not accept an unsigned
// release. Package removal (Release) removes it. A variable for tests.
var enrollMark = "/var/lib/limdm-enrollment.json"

// enrollmentMark is the content of enrollMark; the key fields read the
// saved state too.
type enrollmentMark struct {
	DeviceID  string    `json:"device_id,omitempty"`
	Key       string    `json:"command_key,omitempty"`
	Prev      string    `json:"command_key_prev,omitempty"`
	PrevUntil time.Time `json:"command_key_prev_until,omitzero"`
}

func readEnrollmentMark() (m enrollmentMark) {
	_ = json.Unmarshal([]byte(readFile(enrollMark)), &m)
	return m
}

// keepEnrollmentMark writes enrollMark from the running agent's enrollment.
// ponytail: refreshed once a cycle, so a release signed with a key rolled
// over in this cycle counts from the next one.
func (a *Agent) keepEnrollmentMark() {
	if a.cfg.DeviceID == "" || !Enrolled() {
		return
	}
	b, _ := json.Marshal(enrollmentMark{a.cfg.DeviceID, a.state.CommandKey, a.state.CommandKeyPrev, a.state.CommandKeyPrevUntil})
	if _, err := writeIfChanged(enrollMark, string(b), 0o600); err != nil {
		a.log.Error("write the enrollment mark", "err", err)
	}
}

// markedDeviceID is the device ID of agent.json, else of the mark.
func markedDeviceID() string {
	var cfg Config
	if json.Unmarshal([]byte(readFile(configFile)), &cfg) == nil && cfg.DeviceID != "" {
		return cfg.DeviceID
	}
	return readEnrollmentMark().DeviceID
}

// pinnedKeys are the command keys a release must be signed with: those of
// the mark for this device, else those of the saved state. pinned is false
// while no key was ever pinned (unsigned commands count then, as for every
// command); a key removed from state.json does not make it so.
func pinnedKeys(state, deviceID string, now time.Time) (keys []ed25519.PublicKey, pinned bool) {
	var st enrollmentMark
	_ = json.Unmarshal([]byte(state), &st)
	if m := readEnrollmentMark(); m.Key != "" && (deviceID == "" || m.DeviceID == deviceID) {
		st = m
	}
	if st.Key == "" {
		return nil, false
	}
	for _, k := range []string{st.Key, st.Prev} {
		if b, err := hex.DecodeString(k); err == nil && len(b) == ed25519.PublicKeySize && (k == st.Key || now.Before(st.PrevUntil)) {
			keys = append(keys, b)
		}
	}
	return keys, true
}

// retiredError is errRetired with the server's signed retirement proof.
type retiredError struct{ proof string }

func (e retiredError) Error() string        { return errRetired.Error() }
func (e retiredError) Is(target error) bool { return target == errRetired }

// retiredProofValid checks a retired marker's content: the server's signed
// statement that it retired deviceID (api.RetiredHeader), by a pinned key.
func retiredProofValid(proof, state, deviceID string, now time.Time) bool {
	keys, pinned := pinnedKeys(state, deviceID, now)
	if !pinned {
		return true
	}
	usec, sig, ok := strings.Cut(strings.TrimSpace(proof), " ")
	n, err := strconv.ParseInt(usec, 10, 64)
	return ok && err == nil && signedBy(keys, api.RetiredSigned(deviceID, time.UnixMicro(n)), sig)
}

// writeRetiredMarker keeps the proof of a 410 answer as the retired marker.
// A valid marker stays when the answer has no valid proof (older server).
func (a *Agent) writeRetiredMarker(err error) {
	var re retiredError
	proof := ""
	if errors.As(err, &re) && len(re.proof) < 512 {
		proof = re.proof
	}
	state := readFile(stateFile)
	if exists(retiredMarker) && (proof == "" || !retiredProofValid(proof, state, a.cfg.DeviceID, time.Now())) {
		return
	}
	if werr := os.WriteFile(retiredMarker, []byte(proof), 0o600); werr != nil {
		a.log.Error("write the retired marker", "err", werr)
	}
}
