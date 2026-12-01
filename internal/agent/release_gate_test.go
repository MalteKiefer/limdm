package agent

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// The uninstall release counts only as the signed console command, received
// within the hour; a file made by hand (touch, an old timestamp) is forged.
func TestGrantValid(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC().Round(time.Second)
	state := `{"command_key":"` + hex.EncodeToString(pub) + `"}`
	grant := func(key ed25519.PrivateKey, dev string, typ string, created, received time.Time) []byte {
		c := api.Command{ID: 7, Type: typ, CreatedAt: created}
		c.Signature = api.SignCommand(key, dev, c)
		b, _ := json.Marshal(uninstallGrant{Command: c, Received: received})
		return b
	}
	for _, tc := range []struct {
		name       string
		grant      []byte
		state      string
		ok, forged bool
	}{
		{"signed, fresh", grant(priv, "dev", "allow_uninstall", now.Add(-time.Minute), now.Add(-10*time.Minute)), state, true, false},
		{"signed, expired", grant(priv, "dev", "allow_uninstall", now.Add(-2*time.Hour), now.Add(-2*time.Hour)), state, false, false},
		{"delivered late", grant(priv, "dev", "allow_uninstall", now.Add(-3*time.Hour), now.Add(-time.Minute)), state, true, false},
		{"kept for a day and rewritten", grant(priv, "dev", "allow_uninstall", now.Add(-25*time.Hour), now), state, false, false},
		{"other key", grant(other, "dev", "allow_uninstall", now, now), state, false, true},
		{"other device", grant(priv, "dev2", "allow_uninstall", now, now), state, false, true},
		{"other command", grant(priv, "dev", "unlock", now, now), state, false, true},
		{"old format (touch)", []byte(now.Format(time.RFC3339)), state, false, true},
		{"empty (touch)", nil, state, false, true},
		{"no key pinned", grant(other, "dev", "allow_uninstall", now, now), `{}`, true, false},
	} {
		ok, forged := grantValid(tc.grant, tc.state, "dev", now)
		if ok != tc.ok || forged != tc.forged {
			t.Errorf("%s: got ok=%v forged=%v, want ok=%v forged=%v", tc.name, ok, forged, tc.ok, tc.forged)
		}
	}
}

// A state of an enrollment marks the device enrolled without its key file.
func TestStateEnrollment(t *testing.T) {
	for state, want := range map[string]bool{
		`{"enrollment":"https://mdm.example.com d1"}`: true,
		`{"enrollment":""}`:                           false,
		`{}`:                                          false,
		``:                                            false,
	} {
		if got := stateEnrollment(state); got != want {
			t.Errorf("%q: got %v, want %v", state, got, want)
		}
	}
}
