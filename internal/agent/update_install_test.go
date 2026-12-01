package agent

import (
	"strings"
	"testing"
)

// A failed detached install names the cause from the end of its output.
func TestInstallFailure(t *testing.T) {
	const d = "package installation did not complete"
	if got := installFailure(d, ""); got != d {
		t.Fatalf("no output: %q", got)
	}
	out := "[*] Updating repository\nERROR: libfoo>=2 not found\nTransaction aborted due to unresolved dependencies.\n"
	if got := installFailure(d, out); got != d+": [*] Updating repository | ERROR: libfoo>=2 not found | Transaction aborted due to unresolved dependencies." {
		t.Fatalf("output: %q", got)
	}
	if got := installFailure(d, strings.Repeat("ä", 400)); len(got) > 600 || !strings.HasPrefix(got, d+": ") {
		t.Fatalf("long: %d", len(got))
	}
}
