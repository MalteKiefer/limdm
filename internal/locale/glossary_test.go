package locale

import (
	"strings"
	"testing"
)

// TestGermanGlossary keeps one German term per concept in the CLI, the tray
// and the app: a sync is "Synchronisation", never "Check in".
func TestGermanGlossary(t *testing.T) {
	c, err := parse("de")
	if err != nil {
		t.Fatal(err)
	}
	po := parsePo(t, readFile(t, "../../packaging/locale/de.po"))
	for name, cat := range map[string]map[string][]string{"de.json": c, "de.po": po} {
		for k, forms := range cat {
			for _, f := range forms {
				if strings.Contains(strings.ToLower(f), "check in") {
					t.Errorf("%s: %q: %q says Check in, use Synchronisation", name, k, f)
				}
			}
		}
	}
}
