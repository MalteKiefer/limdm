package agent

import "testing"

func TestTamperPending(t *testing.T) {
	const msg = "package removed with release from the console"
	queued := []byte("2026-11-29T10:00:00Z " + msg + "\n")
	saved := []byte(`{"events":["2026-11-29T10:00:01Z tamper: ` + msg + `"]}`)
	sent := []byte(`{"events":["2026-11-29T10:00:01Z declarations updated"]}`)
	for _, c := range []struct {
		name       string
		log, state []byte
		want       bool
	}{
		{"still in tamper.log", queued, sent, true},
		{"collected, not yet sent", nil, saved, true},
		{"sent", nil, sent, false},
		{"other message in log", []byte("2026-11-29T10:00:00Z something else\n"), nil, false},
	} {
		if got := tamperPending(c.log, c.state, msg); got != c.want {
			t.Errorf("%s: pending %v, want %v", c.name, got, c.want)
		}
	}
}
