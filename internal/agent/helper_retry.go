package agent

// helperFails counts failed starts of the desktop helper in the user's
// service manager per uid (ensureHelpers, one goroutine).
var helperFails = map[string]int{}

// helperTries is how many minutes systemd-run gets before the helper starts
// directly: a user manager still starting after login, or a dropped bus
// connection, fails once. The direct start runs outside the user manager
// (no restart on failure, the agent's SELinux context) and stays for the
// whole session, so it is the last resort.
const helperTries = 3

// helperRetry reports whether a failed systemd-run start is tried again
// next minute instead of falling back to the direct start.
func helperRetry(uid string, haveSystemdRun bool) bool {
	if !haveSystemdRun {
		return false
	}
	helperFails[uid]++
	return helperFails[uid] < helperTries
}
