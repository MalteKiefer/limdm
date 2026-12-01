package server

import (
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestCheckChangesRemediated(t *testing.T) {
	pass := api.CheckResult{ID: "net.tcp", Status: "pass"}
	fixed := api.CheckResult{ID: "net.tcp", Status: "pass", Remediated: true}
	for _, tc := range []struct {
		name     string
		old, cur []api.CheckResult
		want     []string
	}{
		{"fixed in the cycle", []api.CheckResult{pass}, []api.CheckResult{fixed}, []string{"remediated", "pass"}},
		{"still the same remediation", []api.CheckResult{fixed}, []api.CheckResult{fixed}, nil},
		{"no longer remediated", []api.CheckResult{fixed}, []api.CheckResult{pass}, nil},
		{"failed", []api.CheckResult{pass}, []api.CheckResult{{ID: "net.tcp", Status: "fail"}}, []string{"fail"}},
		{"new and remediated", nil, []api.CheckResult{fixed}, []string{"remediated", "pass"}},
	} {
		var got []string
		for _, c := range checkChanges(tc.old, tc.cur) {
			got = append(got, c.Status)
		}
		if len(got) != len(tc.want) || (len(got) > 0 && got[0] != tc.want[0]) || (len(got) > 1 && got[1] != tc.want[1]) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
