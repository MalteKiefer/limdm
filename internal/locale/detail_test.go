package locale

import (
	"strconv"
	"strings"
	"testing"
)

// Every detail prefix has a translation, and device data after it stays.
func TestDetail(t *testing.T) {
	for _, l := range Languages[1:] {
		for _, p := range DetailPrefixes {
			if T(l, p) == p {
				t.Errorf("%s: %q not translated", l, p)
			}
		}
	}
	if got := Detail("de", "update status unknown: zypper failed"); got != "Update Status unbekannt: zypper failed" {
		t.Errorf("%q", got)
	}
	if got := Detail("de", "something the agent said"); got != "something the agent said" {
		t.Errorf("%q", got)
	}
}

// The GTK app translates the same prefixes through its gettext catalogs.
func TestDetailPrefixesInApp(t *testing.T) {
	app := readFile(t, "../../packaging/limdm-desktop-ui")
	for _, p := range DetailPrefixes {
		if !strings.Contains(app, strconv.Quote(p)+",") {
			t.Errorf("DETAIL_PREFIXES lacks %q", p)
		}
	}
	for _, l := range Languages[1:] {
		po := parsePo(t, readFile(t, "../../packaging/locale/"+l+".po"))
		for _, p := range DetailPrefixes {
			if f := po[p]; len(f) != 1 || f[0] == "" {
				t.Errorf("%s.po: %q missing", l, p)
			}
		}
	}
}
