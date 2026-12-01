package agent

import (
	"os"
	"strings"

	"github.com/maltekiefer/limdm/internal/api"
)

// netconfigFile is where SUSE's netconfig (used by wicked on Leap 15 and
// SLES 15) takes the static resolver settings; a variable for tests.
var netconfigFile = "/etc/sysconfig/network/config"

func netconfigInUse() bool {
	return unitActive("wicked") && hasCmd("netconfig") && exists(netconfigFile)
}

// netconfigDNSValues: the policy STATIC uses only the declared servers, not
// those of DHCP, like the routing domain ~. of systemd-resolved.
func netconfigDNSValues(d *api.DNS) map[string]string {
	return map[string]string{
		"NETCONFIG_DNS_POLICY":            "STATIC",
		"NETCONFIG_DNS_STATIC_SERVERS":    strings.Join(d.Servers, " "),
		"NETCONFIG_DNS_STATIC_SEARCHLIST": strings.Join(d.Domains, " "),
	}
}

// syncNetconfigDNS sets the keys, or (want nil) restores the values found
// before, and rewrites resolv.conf on a change.
func (a *Agent) syncNetconfigDNS(want map[string]string) error {
	if want == nil && a.state.SUSEDNS == nil {
		return nil
	}
	b, err := os.ReadFile(netconfigFile)
	if err != nil {
		return err
	}
	s, owned := syncSysconfig(string(b), want, a.state.SUSEDNS)
	changed, err := writeIfChanged(netconfigFile, s, 0o644)
	if err != nil {
		return err
	}
	a.state.SUSEDNS = owned
	if changed && hasCmd("netconfig") {
		_, err = sh("netconfig", "update", "-f")
	}
	return err
}
