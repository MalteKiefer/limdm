package agent

import (
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// Without network_info, SSIDs, BSSIDs and addresses leave the device only
// masked; addresses in security lines stay.
func TestMaskNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"Config: added 'ssid' value 'QuantFi'":                                                  "Config: added 'ssid' value ***",
		"wlp2s0: Trying to authenticate with 12:34:56:ab:cd:0e (SSID='Home Net' freq=5500 MHz)": "wlp2s0: Trying to authenticate with *** (SSID=*** freq=5500 MHz)",
		"wlp2s0: Trying to associate with SSID 'QuantFi'":                                       "wlp2s0: Trying to associate with SSID ***",
		"dhcp4 (wlp2s0): address 192.168.1.23 gateway fe80::1ff:fe23:4567:890a":                 "dhcp4 (wlp2s0): address *** gateway ***",
		"Started at 12:30:45, std::string ok":                                                   "Started at 12:30:45, std::string ok",
	} {
		if got := maskNetwork(in, true); got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
	}
	if got := maskNetwork("Failed password for root from 203.0.113.9", false); got != "Failed password for root from 203.0.113.9" {
		t.Errorf("security line masked: %q", got)
	}

	c := newLogCollector(t.TempDir())
	if err := c.configure(api.Logging{Enabled: true, Journald: true}); err != nil {
		t.Fatal(err)
	}
	l := api.LogLine{Source: api.LogSourceJournald, Unit: "NetworkManager.service", Priority: 6, Message: "address 10.1.2.3",
		Fields: map[string]string{"_UID": "0"}}
	c.noNet = true
	if !c.keep(&l) || l.Message != "address ***" {
		t.Fatalf("network_info off: %q", l.Message)
	}
	l.Message = "address 10.1.2.3"
	c.noNet = false
	if !c.keep(&l) || l.Message != "address 10.1.2.3" {
		t.Fatalf("network_info on: %q", l.Message)
	}
}
