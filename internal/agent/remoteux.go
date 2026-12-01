package agent

import (
	"path/filepath"
	"strings"
	"time"
)

// staleStatus: the last check in is older than three check in intervals,
// at least 15 minutes. A LastCheckin of this run keeps the monotonic clock,
// so a suspended laptop does not count the suspend.
func staleStatus(last *time.Time, everySec int, now time.Time) bool {
	if last == nil || everySec <= 0 {
		return false
	}
	return now.Sub(*last) > max(3*time.Duration(everySec)*time.Second, 15*time.Minute)
}

// osLabel joins the OS name and version; PRETTY_NAME carries the version
// on most distributions ("Ubuntu 26.10"), rolling ones lack it.
func osLabel(name, version string) string {
	if version == "" || strings.Contains(name, version) {
		return strings.TrimSpace(name)
	}
	return strings.TrimSpace(name + " " + version)
}

// noShebangHint explains a failed script without a shebang that ran with
// a /bin/sh other than bash (dash on Debian and Ubuntu): the same script
// passes where /bin/sh is bash (Fedora, Arch, openSUSE).
func noShebangHint(body string, exitCode int, sh string) string {
	if exitCode <= 0 || strings.HasPrefix(body, "#!") || sh == "" || filepath.Base(sh) == "bash" {
		return ""
	}
	return "limdm: the script has no shebang line and ran with /bin/sh, which is " + sh +
		" on this device; start it with #!/bin/bash if it uses bash syntax\n"
}
