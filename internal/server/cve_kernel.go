package server

import (
	"regexp"
	"strings"
)

// kernelABIRe is the ABI of a Debian or Ubuntu kernel release
// ("7.3.0-11" of 7.3.0-11-generic, "6.12.38+deb13" of 6.12.38+deb13-amd64).
var kernelABIRe = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9]+|\+[a-z]+[0-9]+)`)

// otherKernelABI reports whether the package name belongs to a kernel ABI
// other than the running kernel (linux-modules-7.3.0-9-generic while
// 7.3.0-11-generic runs). Debian and Ubuntu keep each ABI as its own
// package that is never upgraded: matching old ABIs would report CVEs that
// no update clears, while the running ABI's packages still show what the
// running kernel misses until the reboot. Unknown running kernel: false.
func otherKernelABI(name, running string) bool {
	if !strings.HasPrefix(name, "linux-") {
		return false
	}
	run := kernelABIRe.FindString(running)
	if run == "" || !strings.HasPrefix(running, run) {
		return false
	}
	for _, m := range kernelABIRe.FindAllStringIndex(name, -1) {
		// the ABI stands between dashes: linux-modules-7.3.0-9-generic
		if m[0] > 0 && name[m[0]-1] == '-' && (m[1] == len(name) || name[m[1]] == '-') {
			return name[m[0]:m[1]] != run
		}
	}
	return false
}
