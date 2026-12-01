package agent

import (
	"encoding/json"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// ubuntuPro reads the Ubuntu Pro state (attached, enabled services such as
// esm-infra, esm-apps and livepatch) for the inventory: ESM and Livepatch
// decide whether CVEs of an LTS release are fixed. nil without the pro
// client or when it fails.
func ubuntuPro() *api.UbuntuPro {
	if !hasCmd("pro") {
		return nil
	}
	out, err := run(time.Minute, "pro", "status", "--format", "json")
	if err != nil {
		return nil
	}
	return parseProStatus(out)
}

func parseProStatus(out string) *api.UbuntuPro {
	var st struct {
		Attached *bool `json:"attached"`
		Services []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"services"`
	}
	if json.Unmarshal([]byte(out), &st) != nil || st.Attached == nil {
		return nil
	}
	p := &api.UbuntuPro{Attached: *st.Attached}
	for _, s := range st.Services {
		if s.Status == "enabled" {
			p.Services = append(p.Services, s.Name)
		}
	}
	return p
}
