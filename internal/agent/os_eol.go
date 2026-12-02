package agent

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// distroInfoDir holds the release tables of distro-info-data (Debian,
// Ubuntu); a variable for tests.
var distroInfoDir = "/usr/share/distro-info"

// proMachineToken exists while the machine is attached to Ubuntu Pro.
const proMachineToken = "/var/lib/ubuntu-advantage/private/machine-token.json" //nolint:gosec // a file path, not a credential

// releaseEOL is the last day of security support of version in a
// distro-info CSV: the latest of eol, eol-server (Ubuntu LTS) and eol-lts
// (Debian LTS), plus eol-esm when esm is set (Ubuntu Pro attached). ok is
// false when the table has no date for the release.
func releaseEOL(csv, version string, esm bool) (end time.Time, ok bool) {
	lines := strings.Split(strings.TrimSpace(csv), "\n")
	if len(lines) < 2 || version == "" {
		return time.Time{}, false
	}
	header := strings.Split(lines[0], ",")
	cols := []string{"eol", "eol-server", "eol-lts"}
	if esm {
		cols = append(cols, "eol-esm")
	}
	for _, l := range lines[1:] {
		f := strings.Split(l, ",")
		if v := strings.Fields(f[0]); len(v) == 0 || v[0] != version {
			continue
		}
		for i, h := range header {
			if i >= len(f) || !slices.Contains(cols, h) {
				continue
			}
			if t, err := time.Parse(time.DateOnly, strings.TrimSpace(f[i])); err == nil && t.After(end) {
				end, ok = t, true
			}
		}
	}
	return end, ok
}

// osEOL checks the running release against its end of security support:
// distro-info for Debian and Ubuntu, else SUPPORT_END of os-release (Fedora,
// openSUSE, CentOS Stream and others). Fail after it, a warning in the
// detail 30 days before.
func (h *host) osEOL(now time.Time) (status, detail string) {
	esm := h.ID == "ubuntu" && exists(proMachineToken)
	var end time.Time
	ok := false
	if h.ID == "ubuntu" || h.ID == "debian" {
		end, ok = releaseEOL(readFile(distroInfoDir+"/"+h.ID+".csv"), h.Version, esm)
	}
	if !ok {
		t, err := time.Parse(time.DateOnly, strings.TrimSpace(h.supportEnd))
		end, ok = t, err == nil
	}
	if !ok {
		return "", ""
	}
	day := end.Format(time.DateOnly)
	switch {
	case now.After(end.AddDate(0, 0, 1)):
		how := ""
		if h.ID == "ubuntu" && !esm {
			how = " (upgrade the release, or attach Ubuntu Pro where ESM covers it)"
		}
		return fail, fmt.Sprintf("%s reached its end of life on %s and gets no security updates%s", h.Name, day, how)
	case now.After(end.AddDate(0, 0, -30)):
		return pass, "end of life on " + day + ", upgrade the release"
	}
	return pass, ""
}
