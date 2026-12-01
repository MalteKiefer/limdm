package server

import (
	"crypto/ed25519"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// The 410 answer to a retired device carries a retirement signed by the
// command key, which the agent keeps as its removal release.
func TestRetiredProof(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	if (&Server{}).retiredProof("d1") != "" {
		t.Error("proof without a command key")
	}
	usec, sig, ok := strings.Cut((&Server{cmdKey: priv}).retiredProof("d1"), " ")
	n, err := strconv.ParseInt(usec, 10, 64)
	if !ok || err != nil || !api.VerifySigned(pub, api.RetiredSigned("d1", time.UnixMicro(n)), sig) {
		t.Errorf("proof %q %q does not verify", usec, sig)
	}
}
