package agent

import (
	"strconv"

	"github.com/maltekiefer/limdm/internal/api"
)

// systemJournalMatches limit the system journal sections of the diagnostics
// bundle to system lines: uids below 1000 and the kernel, audit and driver
// lines that have no uid. Lines of people's sessions (opened files, URLs,
// USB devices) stay on the device unless the logging declaration ships
// user journals anyway. journalctl ORs matches on the same field and
// across a "+".
// ponytail: fixed UID_MIN 1000 like personalLine.
func systemJournalMatches(l *api.Logging) []string {
	if l != nil && l.Enabled && l.UserJournals {
		return nil
	}
	m := make([]string, 0, 1006)
	for uid := range 1000 {
		m = append(m, "_UID="+strconv.Itoa(uid))
	}
	return append(m, "+", "_TRANSPORT=kernel", "+", "_TRANSPORT=audit", "+", "_TRANSPORT=driver")
}
