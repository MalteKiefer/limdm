package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// An osquery repository set up by someone else is found; LiMDM's own file
// does not count, so ensureOsquery keeps rewriting it.
func TestAptHasOsquerySource(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"none":   {"sources.list.d/ubuntu.sources": "URIs: http://archive.ubuntu.com/ubuntu\n"},
		"own":    {"sources.list.d/limdm-osquery.sources": "URIs: https://pkg.osquerypackages.com/deb\n"},
		"fleet":  {"sources.list.d/osquery.list": "deb [signed-by=/k] https://pkg.osquerypackages.com/deb deb main\n"},
		"legacy": {"sources.list": "deb https://pkg.osquerypackages.com/deb deb main\n"},
	} {
		dir := t.TempDir()
		for f, body := range files {
			p := filepath.Join(dir, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got, want := aptHasOsquerySource(dir), name == "fleet" || name == "legacy"; got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}
