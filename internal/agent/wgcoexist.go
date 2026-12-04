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
// capture the hub address. As Tailscale does it, limdm0 marks its UDP
// (WireGuard's FirewallMark wgMark) and, while the endpoint falls under a
// catch all route of a tunnel (wgCatchAll), a policy rule sends marked
// packets to table wgTable. That table holds one route: the endpoint
// through the physical uplink (wgUplink). A route of the VPN for the
// endpoint itself is respected, and a bypass that gets no handshake is
// given up for the VPN's route (wgBypassFallback). A second rule looks up
// the hub address in main first, where the /32 through limdm0 lives,
// before another VPN's table. Both rules come before the rules of other
// VPNs. A VPN that drops traffic outside its tunnel (a kill switch in
// nftables or iptables) still drops the UDP: that needs an exception there.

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

// wgBypassRetry: the bypass that got no handshake for an endpoint and
// uplink (wgBypassFallback) is tried again after this long.
const wgBypassRetry = 24 * time.Hour

// wgBy is the state of the coexistence between checks, under wgMu (or
// wg.lock in "enroll --bundle"). on: the last wgBypass sent the
// endpoint's UDP past a tunnel, along the route key (endpoint and uplink);
// off, offAt: the fallback, no bypass for that key; have: the rules
// (wgRule.key), mark and NetworkManager drop in the agent saw in place,
// restored: those it had to add again since ensureCoexist told the last
// ones; err, skip: the last failure and skipped bypass told; nmAt, nmTold:
// the check of NetworkManager's view of limdm0.
var wgBy wgCoexistState

type wgCoexistState struct {
	on                bool
	key, off          string
	offAt, nmAt       time.Time
	have              map[string]bool
	restored          []string
	mark, nm          bool
	err, skip, nmTold string
}

// wgIPRun runs ip(8) and returns its output, for the rules and the uplink
// table; tests replace it.
var wgIPRun = func(args ...string) (string, error) {
	return run(10*time.Second, "ip", args...)
}

// wgSysNet is /sys/class/net; tests point it elsewhere.
var wgSysNet = "/sys/class/net"

// wgTunnelDev: dev is a tunnel, not an uplink. A device behind it (the
// device link of a NIC, USB adapter or modem: qmi_wwan in raw-ip mode is
// ARPHRD_NONE) makes an uplink; else tun and tap (tun_flags), and the
// types ARPHRD_NONE (WireGuard, Tailscale, NetBird), PPP (openfortivpn,
// L2TP, PPTP; also PPPoE, see wgUplink), IPIP, IPv6 tunnels, SIT, GRE.
func wgTunnelDev(dev string) bool {
	if dev == wgIface {
		return true
	}
	d := filepath.Join(wgSysNet, filepath.Base(dev))
	if exists(filepath.Join(d, "device")) {
		return false
	}
	if exists(filepath.Join(d, "tun_flags")) {
		return true
	}
	switch atoiOr(readTrim(filepath.Join(d, "type")), -1) {
	case 65534, 512, 768, 769, 776, 778, 823:
		return true
	}
	return false
}

// wgUplinkDev: dev can carry the endpoint's UDP: no tunnel, no dummy (a
// kill switch's default route, ProtonVPN).
func wgUplinkDev(dev string) bool {
	if wgTunnelDev(dev) {
		return false
	}
	out, _ := wgIPRun("-d", "-o", "link", "show", "dev", dev)
	return !slices.Contains(strings.Fields(out), "dummy")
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

// wgCatchAll: the route the kernel matches for ep (ip route get fibmatch,
// Linux 4.13 and later) is a catch all of a full tunnel: default,
// OpenVPN's def1 halves 0.0.0.0/1 and 128.0.0.0/1, IPv6 up to /4 (::/3,
// 2000::/4). A more specific route is the VPN's choice for the endpoint
// (a hub that accepts only the VPN's addresses): no bypass, nor on an
// older kernel.
func wgCatchAll(fam string, ep netip.Addr) bool {
	out, err := wgIPRun(fam, "route", "get", "fibmatch", ep.String())
	f := strings.Fields(out)
	if err != nil || len(f) == 0 {
		return false
	}
	if f[0] == "default" {
		return true
	}
	p, err := netip.ParsePrefix(f[0])
	bits := 4
	if ep.Is4() {
		bits = 1
	}
	return err == nil && p.Bits() <= bits
}

// wgUplink is the route of the endpoint ep through the physical uplink
// while a catch all route of a tunnel captures it, as the arguments of
// "ip route replace": the default route of main through an uplink with
// the lowest metric, else a host route through one via a gateway (the
// route a VPN keeps to its own server). nil: no bypass, normal routing
// (no tunnel in the way, the endpoint is local or private, the VPN routes
// the endpoint itself). known false: nothing found (a PPPoE uplink under a
// full tunnel, no network now), see wgKeep.
func wgUplink(fam string, ep netip.Addr) (route []string, known bool) {
	out, err := wgIPRun(fam, "route", "get", ep.String())
	if err != nil {
		return nil, false
	}
	f := strings.Fields(out)
	dev := fieldAfter(f, "dev")
	if dev == "lo" || slices.Contains(f, "local") || (dev != "" && !wgTunnelDev(dev)) || !wgPublic(ep) || !wgCatchAll(fam, ep) {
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
		if len(f) == 0 || f[0] == "nexthop" { // the hops of a multipath route
			continue
		}
		dev, via := fieldAfter(f, "dev"), fieldAfter(f, "via")
		def := f[0] == "default"
		host := false
		if p, err := netip.ParsePrefix(f[0]); err == nil {
			host = p.IsSingleIP()
		} else if _, err := netip.ParseAddr(f[0]); err == nil {
			host = true
		}
		// "via inet6 fe80::1" (an IPv4 route through an IPv6 gateway) is no candidate
		if _, err := netip.ParseAddr(via); dev == "" || err != nil || (!def && !host) || !wgUplinkDev(dev) {
			continue
		}
		metric := atoiOr(fieldAfter(f, "metric"), 0)
		if best == nil || (def && !bestDef) || (def == bestDef && metric < bestMetric) {
			best, bestDef, bestMetric = []string{ep.String(), "via", via, "dev", dev}, def, metric
			if slices.Contains(f, "onlink") { // a gateway outside the uplink's prefix (a /32 server address)
				best = append(best, "onlink")
			}
		}
	}
	return best, best != nil
}

// wgKeep: with the uplink unknown now, wgTable keeps its route of ep while
// its dev exists and is up (a moment without a network); else it goes and
// marked packets take normal routing (an IPv6 route through the gateway of
// a network the laptop left stays in the table otherwise).
func wgKeep(ep netip.Addr, cur string) []string {
	f := strings.Fields(cur)
	if len(f) == 0 || strings.Contains(cur, "\n") || slices.Contains(f, "linkdown") ||
		strings.TrimSuffix(strings.TrimSuffix(f[0], "/32"), "/128") != ep.String() {
		return nil
	}
	dev := fieldAfter(f, "dev")
	d := filepath.Join(wgSysNet, filepath.Base(dev))
	if dev == "" || (readTrim(filepath.Join(d, "operstate")) != "up" && readTrim(filepath.Join(d, "carrier")) != "1") {
		return nil
	}
	r := []string{ep.String()}
	if via := fieldAfter(f, "via"); via != "" {
		r = append(r, "via", via)
	}
	r = append(r, "dev", dev)
	if slices.Contains(f, "onlink") {
		r = append(r, "onlink")
	}
	return r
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

func (r wgRule) key() string {
	return r.fam + " " + r.pref + " " + strings.Join(r.sel, " ") + " " + r.table
}

// String names the rule in events.
func (r wgRule) String() string {
	return "policy rule " + r.pref + " (" + strings.Join(r.sel, " ") + " lookup " + r.table + ")"
}

// wgOwnRules are the agent's rules in ip rule show output, matched
// exactly: "42:	from all fwmark 0x1092 lookup 4242" and "43:	from all
// to <address> lookup main". Another rule at those preferences is not
// the agent's.
func wgOwnRules(fam, out string) []wgRule {
	var rs []wgRule
	for l := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(l)
		if len(f) != 7 || f[1] != "from" || f[2] != "all" || f[5] != "lookup" {
			continue
		}
		switch pref := strings.TrimSuffix(f[0], ":"); {
		case pref == wgPrefMark && f[3] == "fwmark" && f[4] == wgMarkHex && f[6] == wgTable:
			rs = append(rs, wgRule{fam, pref, wgTable, []string{"fwmark", wgMarkHex}})
		case pref == wgPrefHub && f[3] == "to" && f[6] == "main":
			if _, err := netip.ParseAddr(f[4]); err == nil {
				rs = append(rs, wgRule{fam, pref, "main", []string{"to", f[4]}})
			}
		}
	}
	return rs
}

// wgRules brings the agent's rules of fam to want: every other own rule
// goes (the bypass off, an old hub address, a duplicate), each missing one
// is added; one the agent had in place before (wgBy.have) is noted as
// restored. changed: the mark rule (pref 42) was added or deleted.
func wgRules(fam string, want []wgRule) (changed bool, err error) {
	out, err := wgIPRun(fam, "rule", "show")
	if err != nil {
		return false, err
	}
	if wgBy.have == nil {
		wgBy.have = map[string]bool{}
	}
	wanted := func(k string) bool { return slices.ContainsFunc(want, func(w wgRule) bool { return w.key() == k }) }
	for k := range wgBy.have {
		if strings.HasPrefix(k, fam+" ") && !wanted(k) {
			delete(wgBy.have, k)
		}
	}
	in := map[string]bool{}
	var errs []error
	for _, r := range wgOwnRules(fam, out) {
		if k := r.key(); !in[k] && wanted(k) {
			in[k] = true
			continue
		}
		_, err := wgIPRun(r.args("del")...)
		errs = append(errs, err)
		changed = changed || r.pref == wgPrefMark
	}
	for _, w := range want {
		k := w.key()
		if !in[k] {
			_, err := wgIPRun(w.args("add")...)
			errs = append(errs, err)
			changed, in[k] = changed || w.pref == wgPrefMark, err == nil
			if err == nil && wgBy.have[k] {
				wgBy.restored = append(wgBy.restored, w.String())
			}
		}
		wgBy.have[k] = in[k]
	}
	return changed, errors.Join(errs...)
}

// wgBypassed is what wgBypass did: changed rule 42 or wgTable (WireGuard
// must learn its source address again, wgRelearn); skip: why the bypass
// stays off.
type wgBypassed struct {
	changed bool
	skip    string
}

// wgBypass brings the rules and the uplink route of ep (the endpoint limdm0
// sends to) in line; server is the hub address.
func wgBypass(server string, ep netip.Addr) (wgBypassed, error) {
	var st wgBypassed
	ep = ep.Unmap()
	fam := ipFam(ep)
	want, known := wgUplink(fam, ep)
	out, err := wgIPRun(fam, "route", "show", "table", wgTable)
	if err != nil {
		return st, err
	}
	cur := strings.TrimSpace(out)
	if !known {
		want = wgKeep(ep, cur)
	}
	if want != nil {
		key := strings.Join(want, " ") // starts with ep
		if wgBy.off != "" && (wgBy.off != key || time.Since(wgBy.offAt) >= wgBypassRetry) {
			wgBy.off = "" // another endpoint or uplink, or time to try again
		}
		dev := fieldAfter(want, "dev")
		switch {
		case wgBy.off == key:
			want = nil
		case ep.Is4() && wgRPStrict(dev) && !wgNftHas():
			st.skip = fmt.Sprintf("management tunnel %s: its UDP to %s goes through the other VPN, not past it on %s: the reverse path filter "+
				"of %s is strict (rp_filter=1) and the table %s, which marks the hub's answers, is not loaded (nftables missing?)",
				wgIface, ep, dev, dev, wgFilterTable)
			want = nil
		}
		wgBy.key = key
	}
	wgBy.on = want != nil
	var errs []error
	hub, herr := netip.ParseAddr(server)
	for _, f := range []string{"-4", "-6"} {
		var rs []wgRule
		if want != nil && f == fam {
			rs = append(rs, wgRule{f, wgPrefMark, wgTable, []string{"fwmark", wgMarkHex}})
		}
		if herr == nil && ipFam(hub.Unmap()) == f {
			rs = append(rs, wgRule{f, wgPrefHub, "main", []string{"to", hub.Unmap().String()}})
		}
		changed, err := wgRules(f, rs)
		errs = append(errs, err)
		st.changed = st.changed || changed
	}
	if want != nil && ep.Is4() {
		errs = append(errs, wgSrcValidMark())
	}
	changed, err := wgUplinkRoute(fam, want, cur)
	st.changed = st.changed || changed
	return st, errors.Join(append(errs, err)...)
}

// wgRPStrict: the IPv4 reverse path filter of dev is strict, the higher of
// all and dev is 1; the hub's answers past another VPN then need the mark
// the filter table restores.
func wgRPStrict(dev string) bool {
	all := atoiOr(readTrim(sysctlPath("net.ipv4.conf.all.rp_filter")), 0)
	return max(all, atoiOr(readTrim(filepath.Join(procSys, "net/ipv4/conf", filepath.Base(dev), "rp_filter")), 0)) == 1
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

// wgUplinkRoute keeps wgTable (cur: its routes) at want, empty for nil.
func wgUplinkRoute(fam string, want []string, cur string) (bool, error) {
	if want != nil && !strings.Contains(cur, "\n") {
		f := strings.Fields(cur)
		if len(f) > 0 && strings.TrimSuffix(strings.TrimSuffix(f[0], "/32"), "/128") == want[0] &&
			fieldAfter(f, "via") == fieldAfter(want, "via") && fieldAfter(f, "dev") == fieldAfter(want, "dev") {
			return false, nil
		}
	}
	if cur != "" {
		if _, err := wgIPRun(fam, "route", "flush", "table", wgTable); err != nil {
			return false, err
		}
	}
	if want == nil {
		return cur != "", nil
	}
	_, err := wgIPRun(append(append([]string{fam, "route", "replace"}, want...), "table", wgTable)...)
	return true, err
}

// wgBypassFallback is due when limdm0 got no handshake within wgStale:
// built with the bypass, the next build sends the UDP along the VPN's
// route instead (a hub that accepts only the VPN's addresses) and keeps
// that while it works, until the endpoint or uplink changes or for
// wgBypassRetry; ok and the bypass's route then. A fallback
// without a handshake either ends: the next endpoint address or tunnel
// comes, with the bypass again.
func wgBypassFallback() (key string, ok bool) {
	if wgBy.on {
		wgBy.off, wgBy.offAt = wgBy.key, time.Now()
		return wgBy.key, true
	}
	wgBy.off = ""
	return "", false
}

// wgBypassDown removes the agent's rules (exactly those, every copy) and
// the table of both families.
func wgBypassDown() {
	for _, fam := range []string{"-4", "-6"} {
		_, _ = wgRules(fam, nil)
		_, _ = wgIPRun(fam, "route", "flush", "table", wgTable)
	}
}

// wgRelearn sets the endpoint of the peer p of limdm0 again: WireGuard
// forgets the source address it cached for the old path (an IPv6 address
// of the VPN would leave the uplink and be dropped).
func wgRelearn(p wgtypes.Peer) error {
	if p.Endpoint == nil {
		return nil
	}
	return wgConfigure(wgIface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: p.PublicKey, UpdateOnly: true, Endpoint: p.Endpoint}}})
}

// wgNMConf keeps limdm0 away from NetworkManager ("+=" adds to the
// unmanaged devices of other files instead of replacing them); written
// only where NetworkManager is installed. A variable for tests.
var wgNMConf = "/etc/NetworkManager/conf.d/90-limdm-tunnel.conf"

// wgNMConfDirs are NetworkManager's other configuration directories,
// merged with the one of wgNMConf by file name; a variable for tests.
var wgNMConfDirs = []string{"/usr/lib/NetworkManager/conf.d", "/run/NetworkManager/conf.d"}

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

// wgNMDevices is NetworkManager's device list, "DEVICE:STATE" lines; an
// error without nmcli or a running NetworkManager. Tests replace it.
var wgNMDevices = func() (string, error) {
	if !hasCmd("nmcli") {
		return "", errors.New("nmcli is missing")
	}
	return run(10*time.Second, "nmcli", "-t", "-f", "DEVICE,STATE", "device")
}

// wgNM writes (on) or removes the drop in, reloading on a change.
func wgNM(on bool) (bool, error) {
	content := ""
	if on {
		if !exists(filepath.Dir(filepath.Dir(wgNMConf))) { // no NetworkManager
			return false, nil
		}
		content = wgNMText
	}
	changed, err := writeOrRemove(wgNMConf, content, 0o644)
	if changed {
		wgNMReload()
	}
	return changed, err
}

// wgNMManaged is the event when NetworkManager still manages limdm0 with
// the drop in in place: a configuration file after it sets
// "unmanaged-devices=" (not "+=") and replaces the list; "" otherwise.
func wgNMManaged() string {
	out, err := wgNMDevices()
	if err != nil {
		return ""
	}
	for l := range strings.SplitSeq(out, "\n") {
		dev, state, _ := strings.Cut(strings.TrimSpace(l), ":")
		if dev != wgIface || state == "unmanaged" {
			continue
		}
		var by []string
		for _, d := range append(slices.Clone(wgNMConfDirs), filepath.Dir(wgNMConf)) {
			fs, _ := filepath.Glob(filepath.Join(d, "*.conf"))
			for _, p := range fs {
				if filepath.Base(p) <= filepath.Base(wgNMConf) {
					continue
				}
				for cl := range strings.SplitSeq(readFile(p), "\n") {
					if k, _, ok := strings.Cut(cl, "="); ok && strings.TrimSpace(k) == "unmanaged-devices" {
						by = append(by, p)
						break
					}
				}
			}
		}
		what := "another NetworkManager configuration (NetworkManager --print-config shows it)"
		if by != nil {
			what = strings.Join(by, ", ") + ` (unmanaged-devices= replaces the list, unmanaged-devices+= adds to it)`
		}
		return fmt.Sprintf("management tunnel %s: NetworkManager still manages it (state %s) although %s marks it unmanaged: "+
			"overridden by %s", wgIface, state, wgNMConf, what)
	}
	return ""
}

// wgCoexistDown undoes wgNM and wgBypass (the tunnel goes).
func wgCoexistDown() {
	_, _ = wgNM(false)
	wgBypassDown()
	wgBy.on, wgBy.key, wgBy.off, wgBy.have, wgBy.restored, wgBy.mark, wgBy.nm = false, "", "", nil, nil, false, false
}

// ensureCoexist keeps the drop in, the mark and the bypass of a running
// limdm0 (built by tunnelUp, or by 0.44 without the mark: set in place).
// Failures are events (each once until it changes), the tunnel stays;
// so is a rule, the mark or the drop in that was in place at the last
// check and is restored now (removed by another program or a network
// manager). The route of wgTable is not counted: the kernel drops it with
// the uplink's address (sleep, roaming).
func (a *Agent) ensureCoexist(t api.WGTunnel) {
	var restored []string
	changed, err := wgNM(true)
	if err != nil {
		a.event("%s", fmt.Sprintf("management tunnel %s: NetworkManager drop in: %v", wgIface, err))
	} else if changed && wgBy.nm {
		restored = append(restored, "the NetworkManager drop in "+wgNMConf)
	}
	// NetworkManager's view, hourly, from the second check with the drop
	// in in place (a reload may still be under way at the first)
	had := wgBy.nm
	wgBy.nm = err == nil && exists(wgNMConf)
	if had && wgBy.nm && !changed && time.Since(wgBy.nmAt) >= time.Hour {
		wgBy.nmAt = time.Now()
		if msg := wgNMManaged(); msg != wgBy.nmTold {
			if wgBy.nmTold = msg; msg != "" {
				a.event("%s", msg)
			}
		}
	}
	dev, err := wgDevice(wgIface)
	if err != nil || len(dev.Peers) != 1 || dev.Peers[0].Endpoint == nil {
		return
	}
	relearn := false
	if dev.FirewallMark != wgMark {
		m := wgMark
		if err := wgConfigure(wgIface, wgtypes.Config{FirewallMark: &m}); err != nil {
			a.event("%s", fmt.Sprintf("management tunnel %s: firewall mark not set: %v", wgIface, err))
		} else {
			if wgBy.mark {
				restored = append(restored, "the firewall mark "+wgMarkHex)
			}
			wgBy.mark, relearn = true, true
		}
	} else {
		wgBy.mark = true
	}
	ep, _ := netip.AddrFromSlice(dev.Peers[0].Endpoint.IP)
	st, err := wgBypass(t.ServerAddress, ep)
	msg := ""
	if err != nil {
		msg = fmt.Sprintf("management tunnel %s: routing past other VPNs not set up, another VPN may carry or block its UDP to %s: %v",
			wgIface, ep.Unmap(), err)
	}
	if msg != wgBy.err {
		if wgBy.err = msg; msg != "" {
			a.event("%s", msg)
		}
	}
	if st.skip != wgBy.skip {
		if wgBy.skip = st.skip; st.skip != "" {
			a.event("%s", st.skip)
		}
	}
	if restored, wgBy.restored = append(restored, wgBy.restored...), nil; restored != nil {
		a.event("%s", fmt.Sprintf("management tunnel %s: %s removed since the last check (another program or the network configuration), restored",
			wgIface, strings.Join(restored, ", ")))
	}
	if relearn || st.changed {
		if err := wgRelearn(dev.Peers[0]); err != nil {
			a.log.Warn("management tunnel: endpoint not set again", "err", err)
		}
	}
}
