package locale

import (
	"os"
	"strings"
	"testing"
)

// The desktop app and tray use icons of the Adwaita theme. Adwaita 46 and
// later no longer ship these names, so the app showed empty slots (seen on
// Void Linux with adwaita-icon-theme 49).
func TestNoRemovedAdwaitaIcons(t *testing.T) {
	removed := []string{"emblem-documents-symbolic", "emblem-synchronizing-symbolic", "emblem-ok-symbolic", "emblem-default-symbolic", "emblem-system-symbolic"}
	for _, f := range []string{"../../packaging/limdm-desktop-ui", "../../cmd/limdm-desktop/tray.go", "../../cmd/limdm-desktop/main.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range removed {
			if strings.Contains(string(b), `"`+name+`"`) {
				t.Errorf("%s uses %s, which current Adwaita no longer ships", f, name)
			}
		}
	}
}
