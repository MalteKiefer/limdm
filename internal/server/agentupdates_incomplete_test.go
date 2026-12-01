package server

import "testing"

// An incomplete install stays a local fault with the install's output
// appended; other details are no incomplete install.
func TestInstallIncomplete(t *testing.T) {
	for d, want := range map[string]bool{
		"package installation did not complete":                                 true,
		"the package install did not complete":                                  true,
		"package installation did not complete: ERROR: libfoo not found":        true,
		"the package install did not complete: pkgdb locked":                    true,
		"package installation did not complete because":                         false,
		"agent 1.2.3 did not stay running; the binaries of 1.2.2 were restored": false,
	} {
		if got := installIncomplete(d); got != want {
			t.Errorf("%q: %v", d, got)
		}
	}
}
