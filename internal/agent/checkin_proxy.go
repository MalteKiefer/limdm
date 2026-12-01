package agent

import (
	"context"
	"net/http"
)

// proxiedTo reports whether the agent's requests to server go through a
// proxy (declared or from the environment). The server then sees the
// proxy's address as the peer and must not take it for the device's
// public address or locate it. A direct fallback after a failed proxy
// still counts: a missing location is better than a wrong one.
func proxiedTo(server string) bool {
	r, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server, nil) // never sent
	if err != nil {
		return false
	}
	u, err := agentProxy(r)
	return err == nil && u != nil
}
