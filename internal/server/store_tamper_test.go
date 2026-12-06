package server

import "testing"

// Package transactions outside LiMDM and removed guards are tamper
// attempts; other store lock events are not.
func TestStoreLockTamper(t *testing.T) {
	for msg, want := range map[string]bool{
		"package transaction outside LiMDM by alice: install htop vim":                          true,
		"store lock guard /etc/apt/apt.conf.d/50limdm-lock removed or changed, restored":        true,
		"store lock: permission denied":                                                         false,
		"software stores read only: true":                                                       false,
		"command 3 (script) executed, error=<nil>: package transaction outside LiMDM by x: a b": false,
	} {
		if got := storeLockTamper(msg); got != want {
			t.Errorf("%q: %v, want %v", msg, got, want)
		}
	}
}
