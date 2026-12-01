package agent

import (
	"encoding/json"
	"os"
	"time"
)

// A declared Flatpak remote whose add fails (no key, no network) is not
// tried every cycle: the failure is kept by name and URL, across agent
// restarts, and tried again after remoteRetry or at once when the URL
// changes. Meanwhile the failure stays a compliance reason without a new
// event each cycle.

const remoteRetry = 6 * time.Hour

// remoteFailFile is replaced in tests.
var remoteFailFile = stateDir + "/flatpak-remote-failures.json"

type remoteFail struct {
	URL string    `json:"url"`
	At  time.Time `json:"at"`
	Err string    `json:"err"`
}

func loadRemoteFails() map[string]remoteFail {
	m := map[string]remoteFail{}
	if b, err := os.ReadFile(remoteFailFile); err == nil {
		_ = json.Unmarshal(b, &m) // a corrupt file only means one more try
	}
	return m
}

func saveRemoteFails(m map[string]remoteFail) {
	if len(m) == 0 {
		_ = os.Remove(remoteFailFile)
		return
	}
	if b, err := json.Marshal(m); err == nil {
		_, _ = writeIfChanged(remoteFailFile, string(b), 0o600)
	}
}

// remoteBackedOff returns the kept failure of name when url is unchanged
// and the retry time has not come yet. Wall clock: a suspend counts.
func remoteBackedOff(m map[string]remoteFail, name, url string, now time.Time) (remoteFail, bool) {
	f, ok := m[name]
	return f, ok && f.URL == url && now.Sub(f.At) < remoteRetry && now.After(f.At)
}

// reason records a compliance reason without an event: the event was sent
// when the failure was new.
func (a *Agent) reason(typ, msg string) {
	if a.reasons != nil {
		a.reasons[typ] = append(a.reasons[typ], msg)
	}
}
