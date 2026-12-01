package server

import (
	"encoding/hex"
	"strconv"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// retiredProof signs that the server retired the device, sent with the 410
// answer (api.RetiredHeader). The agent keeps it as the release for package
// removal; a retired flag written into its state by hand carries none.
func (s *Server) retiredProof(id string) string {
	if s.cmdKey == nil {
		return ""
	}
	at := time.Now()
	sig, err := signEd25519(s.cmdKey, api.RetiredSigned(id, at))
	if err != nil {
		return ""
	}
	return strconv.FormatInt(at.UnixMicro(), 10) + " " + hex.EncodeToString(sig)
}
