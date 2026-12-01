package agent

import (
	"slices"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestSystemJournalMatches(t *testing.T) {
	m := systemJournalMatches(nil)
	if !slices.Contains(m, "_UID=0") || !slices.Contains(m, "_UID=999") || slices.Contains(m, "_UID=1000") || !slices.Contains(m, "_TRANSPORT=kernel") {
		t.Fatalf("system matches: %d entries", len(m))
	}
	if systemJournalMatches(&api.Logging{Enabled: true, UserJournals: true}) != nil {
		t.Fatal("user journals shipped anyway: no filter needed")
	}
	if systemJournalMatches(&api.Logging{UserJournals: true}) == nil {
		t.Fatal("a disabled logging item does not open the filter")
	}
}

// The CIS numbers belong to the Ubuntu 24.04 benchmark; elsewhere the
// label says the mapping is by title.
func TestCISEdition(t *testing.T) {
	if cisEdition("ubuntu", "24.04") != cisBenchmark {
		t.Fatal("ubuntu 24.04")
	}
	for _, h := range [][2]string{{"ubuntu", "26.10"}, {"fedora", "43"}, {"debian", "13"}} {
		if got := cisEdition(h[0], h[1]); got != "closest: "+cisBenchmark+", map by title on "+h[0]+" "+h[1] {
			t.Errorf("%v: %s", h, got)
		}
	}
}
