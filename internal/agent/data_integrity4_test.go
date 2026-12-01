package agent

import (
	"slices"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// openvpn.service of Debian and Ubuntu runs /bin/true: it is no tunnel.
func TestOpenVPNUmbrellaUnitIgnored(t *testing.T) {
	for _, v := range vpnClients {
		if slices.Contains(v.Units, "openvpn.service") {
			t.Fatalf("%s counts the umbrella unit", v.Name)
		}
	}
}

func TestTunLayer3(t *testing.T) {
	for flags, want := range map[string]bool{"0x1001\n": true, "0x1002\n": false, "0x5002": false, "0x1": true, "": false, "junk": false} {
		if tunLayer3(flags) != want {
			t.Errorf("%q: want %v", flags, want)
		}
	}
}

// NetworkManager VPN and WireGuard connections, LiMDM's OpenVPN profiles
// among them, appear in the VPN inventory with their tunnel.
func TestNMVPNs(t *testing.T) {
	active := parseNMConns("u1:802-11-wireless:QuantFi:activated\nu2:vpn:limdm-office:activated\nu3:wireguard:wg-home:activating\nu4:vpn:ipsec:activated\n")
	details := map[string][2]string{"u2": {"tun0", "org.freedesktop.NetworkManager.openvpn"}, "u3": {"wg-home", ""}, "u4": {"", "org.freedesktop.NetworkManager.strongswan"}}
	got := nmVPNs(active, func(u string) (string, string) { return details[u][0], details[u][1] })
	want := []api.VPN{
		{Name: "OpenVPN", Service: "NetworkManager: limdm-office", Active: true, Interface: "tun0"},
		{Name: "WireGuard", Service: "NetworkManager: wg-home", Active: false, Interface: "wg-home"},
		{Name: "strongSwan (IPsec)", Service: "NetworkManager: ipsec", Active: true},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
	if vpnPluginName("org.freedesktop.NetworkManager.fortisslvpn") != "fortisslvpn" || vpnPluginName("") != "VPN" {
		t.Error("plugin names")
	}
}

// snap list shortens the channel; snapd's API has it whole.
func TestParseSnapdTracking(t *testing.T) {
	m := parseSnapdTracking(strings.NewReader(`{"type":"sync","status-code":200,"result":[{"name":"firefox","tracking-channel":"latest/stable/ubuntu-26.10","revision":"7177"},{"name":"bare","tracking-channel":"latest/stable"}]}`))
	if m["firefox"] != "latest/stable/ubuntu-26.10" || m["bare"] != "latest/stable" {
		t.Fatalf("%v", m)
	}
	if parseSnapdTracking(strings.NewReader("<html>")) != nil {
		t.Fatal("garbage")
	}
}
