package agent

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// The enrollment mark keeps the pinned key when state.json loses it: an
// unsigned release then counts as forged, and only the server's signed
// retirement releases a retired device.
func TestEnrollmentMarkKeys(t *testing.T) {
	old := enrollMark
	t.Cleanup(func() { enrollMark = old })
	enrollMark = filepath.Join(t.TempDir(), "mark.json")
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC().Round(time.Second)
	unsigned, _ := json.Marshal(uninstallGrant{Command: api.Command{ID: 1, Type: "allow_uninstall", CreatedAt: now}, Received: now})
	proof := func(k ed25519.PrivateKey, dev string) string {
		return strconv.FormatInt(now.UnixMicro(), 10) + " " + hex.EncodeToString(ed25519.Sign(k, api.RetiredSigned(dev, now)))
	}

	// no mark, no key: as before, unsigned counts
	if ok, _ := grantValid(unsigned, `{}`, "dev", now); !ok || !retiredProofValid("", `{}`, "dev", now) {
		t.Fatal("no key pinned: unsigned refused")
	}
	b, _ := json.Marshal(enrollmentMark{DeviceID: "dev", Key: hex.EncodeToString(pub)})
	if err := os.WriteFile(enrollMark, b, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, proof, dev string
		want             bool
	}{
		{"signed", proof(priv, "dev"), "dev", true},
		{"config gone", proof(priv, "dev"), "", false}, // signed for "dev", checked against ""
		{"other key", proof(other, "dev"), "dev", false},
		{"other device", proof(priv, "dev2"), "dev", false},
		{"old marker", now.Format(time.RFC3339), "dev", false},
		{"empty", "", "dev", false},
	} {
		if got := retiredProofValid(tc.proof, `{}`, tc.dev, now); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
	if ok, forged := grantValid(unsigned, `{}`, "dev", now); ok || !forged {
		t.Errorf("command key removed from the state: unsigned release ok=%v forged=%v", ok, forged)
	}
	// a key written into the state does not replace the marked one
	otherPub := other.Public().(ed25519.PublicKey)
	if keys, pinned := pinnedKeys(`{"command_key":"`+hex.EncodeToString(otherPub)+`"}`, "dev", now); !pinned || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Errorf("keys %v pinned %v", keys, pinned)
	}
	// a mark of another enrollment leaves the state's keys
	if keys, _ := pinnedKeys(`{"command_key":"`+hex.EncodeToString(otherPub)+`"}`, "dev2", now); len(keys) != 1 || !keys[0].Equal(otherPub) {
		t.Errorf("other device: keys %v", keys)
	}
	if !errors.Is(fmt.Errorf("%w: x", retiredError{"p"}), errRetired) {
		t.Error("retiredError is no errRetired")
	}
}
