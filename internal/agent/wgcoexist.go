package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// limdm0 next to other network software.
//
// NetworkManager: a drop in marks limdm0 unmanaged, so NetworkManager never
// touches it and desktops (GNOME) do not list it.
//
// Another VPN with a full tunnel (FortiClient, OpenVPN redirect-gateway, a
// NetworkManager VPN, wg-quick, a Tailscale or NetBird exit node) would
// carry the encrypted UDP of limdm0 to the hub endpoint inside itself, or
// capture the hub address. As wg-quick and Tailscale do it, limdm0 marks
// its UDP (WireGuard's FirewallMark wgMark) and a policy rule sends marked
// packets to table wgTable. That table holds one route: the endpoint
// through the physical uplink (wgUplink). A second rule looks up the hub
// address in main first, where the /32 through limdm0 lives, before
// another VPN's table. Both rules come before the rules of other VPNs.
// A VPN that drops traffic outside its tunnel (a kill switch in nftables
// or iptables) still drops the UDP: that needs an exception there.

const (
	// wgMark is 4242: outside the bits of Kubernetes (0xc000), Cilium
	// (0x0f00) and Tailscale (0xff0000), not wg-quick's 51820 nor NetBird's
	// 0x1bd00.
	wgMark     = 0x1092
	wgMarkHex  = "0x1092"
	wgTable    = "4242"
	wgPrefMark = "42" // before NetBird (105), Tailscale (5210), wg-quick and NetworkManager (about 32000)
	wgPrefHub  = "43"
)

// wgIPRun runs ip(8) and returns its output, for the rules and the uplink
// table; tests replace it.
var wgIPRun = func(args ...string) (string, error) {
	return run(10*time.Second, "ip", args...)
}

// wgIfType is the ARPHRD type of an interface (/sys/class/net/<dev>/type),
// -1 when unknown; tests replace it.
var wgIfType = func(dev string) int {
	return atoiOr(readTrim(filepath.Join("/sys/class/net", filepath.Base(dev), "type")), -1)
}

// wgTunnelDev: dev is a tunnel, not an uplink: ARPHRD_NONE (tun, WireGuard,
// Tailscale, NetBird), PPP (openfortivpn, L2TP, PPTP; also PPPoE, see
// wgUplink), IPIP, IPv6 tunnels, SIT, GRE.
func wgTunnelDev(dev string) bool {
	switch wgIfType(dev) {
	case 65534, 512, 768, 769, 776, 778, 823:
		return true
	}
	return dev == wgIface
}

// cgnat is 100.64.0.0/10 (carrier grade NAT, Tailscale's addresses).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func wgPublic(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

func ipFam(a netip.Addr) string {
	if a.Is4() {
		return "-4"
	}
	return "-6"
}

// fieldAfter is the word after key in f ("dev", "via", "metric"), "" if none.
func fieldAfter(f []string, key string) string {
	if i := slices.Index(f, key); i >= 0 && i+1 < len(f) {
		return f[i+1]
	}
	return ""
}

// wgUplink is the route of the endpoint ep through the physical uplink, as
// the arguments of "ip route replace": the kernel's own route when it
// leaves through an uplink; else the default route of main through an
// uplink with the lowest metric, else a host route through one (the
// route a VPN keeps to its own server). nil: no route in wgTable, normal
// routing (the endpoint is local, or private: the other VPN or the LAN
// reaches it). known false: nothing found (a PPPoE uplink under a full
// tunnel, no network now), the table keeps the route it has.
func wgUplink(fam string, ep netip.Addr) (route []string, known bool) {
	out, err := wgIPRun(fam, "route", "get", ep.String())
	if err != nil {
		return nil, false
	}
	f := strings.Fields(out)
	dev := fieldAfter(f, "dev")
	switch {
	case dev == "lo" || slices.Contains(f, "local"):
		return nil, true
	case dev != "" && !wgTunnelDev(dev):
		if via := fieldAfter(f, "via"); via != "" {
			return []string{ep.String(), "via", via, "dev", dev}, true
		}
		return []string{ep.String(), "dev", dev}, true
	case !wgPublic(ep):
		return nil, true
	}
	out, err = wgIPRun(fam, "route", "show", "table", "main")
	if err != nil {
		return nil, false
	}
	var best []string
	bestDef, bestMetric := false, 0
	for l := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		dev, via := fieldAfter(f, "dev"), fieldAfter(f, "via")
		def := f[0] == "default"
		host := !strings.Contains(f[0], "/") || strings.HasSuffix(f[0], "/32") || strings.HasSuffix(f[0], "/128")
		if dev == "" || via == "" || (!def && !host) || wgTunnelDev(dev) {
			continue
		}
		metric := atoiOr(fieldAfter(f, "metric"), 0)
		if best == nil || (def && !bestDef) || (def == bestDef && metric < bestMetric) {
			best, bestDef, bestMetric = []string{ep.String(), "via", via, "dev", dev}, def, metric
		}
	}
	return best, best != nil
}

// wgRule is a policy rule of the agent: "ip <fam> rule add <sel> table
// <table> pref <pref>".
type wgRule struct {
	fam, pref, table string
	sel              []string
}

func (r wgRule) args(op string) []string {
	return append(append([]string{r.fam, "rule", op}, r.sel...), "table", r.table, "pref", r.pref)
}

// in reports whether ip rule show output lists the rule:
// "42:	from all fwmark 0x1092 lookup 4242".
func (r wgRule) in(out string) bool {
	for l := range strings.SplitSeq(out, "\n") {
		l = strings.Join(strings.Fields(l), " ")
		if strings.HasPrefix(l, r.pref+": ") && strings.Contains(l, " "+strings.Join(r.sel, " ")+" ") && strings.HasSuffix(l, "lookup "+r.table) {
			return true
		}
	}
	return false
}

func (r wgRule) ensure() error {
	out, err := wgIPRun(r.fam, "rule", "show")
	if err != nil {
		return err
	}
	if r.in(out) {
		return nil
	}
	_, err = wgIPRun(r.args("add")...)
	return err
}

// wgBypass brings the rules and the uplink route of ep (the endpoint limdm0
// sends to) in line; server is the hub address.
func wgBypass(server string, ep netip.Addr) error {
	ep = ep.Unmap()
	fam := ipFam(ep)
	errs := []error{wgRule{fam, wgPrefMark, wgTable, []string{"fwmark", wgMarkHex}}.ensure()}
	if s, err := netip.ParseAddr(server); err == nil {
		errs = append(errs, wgRule{ipFam(s), wgPrefHub, "main", []string{"to", s.String()}}.ensure())
	}
	if ep.Is4() {
		errs = append(errs, wgSrcValidMark())
	}
	return errors.Join(append(errs, wgUplinkRoute(fam, ep))...)
}

// wgSrcValidMark lets the reverse path filter use the mark that the filter
// table restores on the hub's answers (wgFilterRules): with rp_filter=1
// and another VPN's default route the answer arriving on the uplink would
// otherwise be dropped. wg-quick sets it too; unmarked packets see no
// difference.
func wgSrcValidMark() error {
	p := sysctlPath("net.ipv4.conf.all.src_valid_mark")
	if v := readTrim(p); v == "" || v == "1" {
		return nil
	}
	return os.WriteFile(p, []byte("1\n"), 0o644) //nolint:gosec // a sysctl
}

// wgUplinkRoute keeps wgTable at the one route wgUplink found.
func wgUplinkRoute(fam string, ep netip.Addr) error {
	want, known := wgUplink(fam, ep)
	if !known {
		return nil
	}
	out, err := wgIPRun(fam, "route", "show", "table", wgTable)
	if err != nil {
		return err
	}
	cur := strings.TrimSpace(out)
	if want != nil && !strings.Contains(cur, "\n") {
		f := strings.Fields(cur)
		if len(f) > 0 && strings.TrimSuffix(strings.TrimSuffix(f[0], "/32"), "/128") == want[0] &&
			fieldAfter(f, "via") == fieldAfter(want, "via") && fieldAfter(f, "dev") == fieldAfter(want, "dev") {
			return nil
		}
	}
	if cur != "" {
		if _, err := wgIPRun(fam, "route", "flush", "table", wgTable); err != nil {
			return err
		}
	}
	if want == nil {
		return nil
	}
	_, err = wgIPRun(append(append([]string{fam, "route", "replace"}, want...), "table", wgTable)...)
	return err
}

// wgBypassDown removes the rules and the table of both families.
func wgBypassDown() {
	for _, fam := range []string{"-4", "-6"} {
		_, _ = wgIPRun(wgRule{fam, wgPrefMark, wgTable, []string{"fwmark", wgMarkHex}}.args("del")...)
		_, _ = wgIPRun(wgRule{fam, wgPrefHub, "main", nil}.args("del")...)
		_, _ = wgIPRun(fam, "route", "flush", "table", wgTable)
	}
}

// wgNMConf keeps limdm0 away from NetworkManager ("+=" adds to the
// unmanaged devices of other files instead of replacing them); written
// only where NetworkManager is installed. A variable for tests.
var wgNMConf = "/etc/NetworkManager/conf.d/90-limdm-tunnel.conf"

const wgNMText = managedHeader + "# " + wgIface + " is the LiMDM management tunnel: NetworkManager leaves it alone and does not show it.\n" +
	"[keyfile]\nunmanaged-devices+=interface-name:" + wgIface + "\n"

// wgNMReload makes a running NetworkManager read its configuration again
// (nmcli general reload conf, NetworkManager 1.22 and later; else a
// reload, which rereads it too, without touching connections). Tests
// replace it.
var wgNMReload = func() {
	if !hasCmd("nmcli") {
		return
	}
	if _, err := sh("nmcli", "general", "reload", "conf"); err != nil && hasCmd("systemctl") {
		_, _ = sh("systemctl", "reload", "NetworkManager")
	}
}

// wgNM writes (on) or removes the drop in, reloading on a change.
func wgNM(on bool) error {
	content := ""
	if on {
		if !exists(filepath.Dir(filepath.Dir(wgNMConf))) { // no NetworkManager
			return nil
		}
		content = wgNMText
	}
	changed, err := writeOrRemove(wgNMConf, content, 0o644)
	if changed {
		wgNMReload()
	}
	return err
}

// wgCoexistDown undoes wgNM and wgBypass (the tunnel goes).
func wgCoexistDown() {
	_ = wgNM(false)
	wgBypassDown()
}

// ensureCoexist keeps the drop in, the mark and the bypass of a running
// limdm0 (built by tunnelUp, or by 0.44 without the mark: set in place).
// Failures are events, the tunnel stays.
func (a *Agent) ensureCoexist(t api.WGTunnel) {
	if err := wgNM(true); err != nil {
		a.event("%s", fmt.Sprintf("management tunnel %s: NetworkManager drop in: %v", wgIface, err))
	}
	dev, err := wgDevice(wgIface)
	if err != nil || len(dev.Peers) != 1 || dev.Peers[0].Endpoint == nil {
		return
	}
	if dev.FirewallMark != wgMark {
		m := wgMark
		if err := wgConfigure(wgIface, wgtypes.Config{FirewallMark: &m}); err != nil {
			a.event("%s", fmt.Sprintf("management tunnel %s: firewall mark not set: %v", wgIface, err))
		}
	}
	ep, _ := netip.AddrFromSlice(dev.Peers[0].Endpoint.IP)
	if err := wgBypass(t.ServerAddress, ep); err != nil {
		a.event("%s", fmt.Sprintf("management tunnel %s: routing past other VPNs not set up, another VPN may carry or block its UDP to %s: %v",
			wgIface, ep.Unmap(), err))
	}
}
