package server

import "testing"

// Rolling SUSE releases and Fedora have no CVE source: listed as
// uncovered, not as clean. Leap and SLES name CVEs through their patches.
func TestNoCVESource(t *testing.T) {
	for id, want := range map[string]bool{"opensuse-tumbleweed": true, "opensuse-slowroll": true, "opensuse-microos": true,
		"opensuse-leap": false, "sles": false, "fedora": true, "rhel": false, "debian": false} {
		if noCVESource(id) != want {
			t.Errorf("%s: %v", id, !want)
		}
		if _, _, _, tracked := cveRelease(id, "20261128", "opensuse suse", ""); want && tracked {
			t.Errorf("%s: tracked by a feed", id)
		}
	}
}
