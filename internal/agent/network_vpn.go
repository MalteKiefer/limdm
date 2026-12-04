package agent

import (
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// tunLayer3 reports whether /sys/class/net/<if>/tun_flags marks a tun
// (IFF_TUN, layer 3) device as VPN clients use, not a tap (IFF_TAP) one as
// hypervisors attach to VMs.
func tunLayer3(flags string) bool {
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(flags), "0x"), 16, 32)
	return err == nil && v&0x3 == 0x1
}

// nmActive lists NetworkManager's active connections; the File field holds
// the connection state (activating, activated, ...).
func nmActive() []nmConn {
	if !hasCmd("nmcli") {
		return nil
	}
	out, err := run(30*time.Second, "nmcli", "-t", "-f", "UUID,TYPE,NAME,STATE", "connection", "show", "--active")
	if err != nil {
		return nil
	}
	return parseNMConns(out)
}

// nmIPIface returns the IP interface (tun0 for OpenVPN) and the VPN plugin
// service of an active connection.
func nmIPIface(uuid string) (iface, service string) {
	iface, _ = run(15*time.Second, "nmcli", "-g", "GENERAL.IP-IFACE", "connection", "show", "uuid", uuid)
	service, _ = run(15*time.Second, "nmcli", "-g", "vpn.service-type", "connection", "show", "uuid", uuid)
	return strings.TrimSpace(iface), strings.TrimSpace(service)
}

// nmVPNs turns active NetworkManager VPN and WireGuard connections (LiMDM's
// OpenVPN profiles among them) into VPN inventory. They run without a systemd
// unit of their own.
func nmVPNs(active []nmConn, details func(uuid string) (iface, service string)) []api.VPN {
	var out []api.VPN
	for _, c := range active {
		if c.Type != "vpn" && c.Type != "wireguard" {
			continue
		}
		iface, service := details(c.UUID)
		if iface == wgIface { // NetworkManager lists LiMDM's management tunnel as external
			continue
		}
		name := "WireGuard"
		if c.Type == "vpn" {
			name = vpnPluginName(service)
		}
		out = append(out, api.VPN{Name: name, Service: "NetworkManager: " + c.Name, Active: c.File == "activated", Interface: iface})
	}
	return out
}

// vpnPluginName names a NetworkManager VPN plugin by its service type
// (org.freedesktop.NetworkManager.openvpn).
func vpnPluginName(service string) string {
	plugin := service[strings.LastIndex(service, ".")+1:]
	switch plugin {
	case "openvpn":
		return "OpenVPN"
	case "strongswan":
		return "strongSwan (IPsec)"
	case "libreswan":
		return "Libreswan (IPsec)"
	case "openconnect":
		return "OpenConnect"
	case "":
		return "VPN"
	}
	return plugin
}
