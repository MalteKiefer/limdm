package api

import (
	"fmt"
	"time"
)

// RetiredHeader carries the server's signed statement in its 410 answer
// that it retired the device: "<unix microseconds> <hex signature>" by the
// command key over RetiredSigned. The agent keeps it as the proof that lets
// the package go without a console release.
const RetiredHeader = "Limdm-Retired"

// RetiredSigned is the message a retirement proof signs.
func RetiredSigned(deviceID string, at time.Time) []byte {
	return fmt.Appendf(nil, "limdm-retired-v1\n%s\n%d", deviceID, at.UnixMicro())
}
