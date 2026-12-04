package agent

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// coexistFake is ip(8) for wgIPRun: out answers by the joined arguments
// (without -N), err fails them; rules and table hold what "rule add/del"
// and "route replace" left. Table 4242 of a family does not exist, as
// after a boot, until a route is added to it, an IPv6 rule names it, or
// the test fills it (made).
type coexistFake struct {
	calls   []string
	out     map[string]string
	err     map[string]error
	rules   map[string]string // family: ip rule show output
	table   map[string]string // family: ip route show table 4242 output
	made    map[string]bool
	nm      string // nmcli -t -f DEVICE,STATE device
	reloads int
}

// iface puts dev into the fake /sys/class/net: its ARPHRD type and files
// ("device", "tun_flags", "operstate=up").
func (f *coexistFake) iface(t *testing.T, dev string, typ int, files ...string) {
	t.Helper()
	d := filepath.Join(wgSysNet, dev)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, fl := range append(files, "type="+strconv.Itoa(typ)) {
		name, val, _ := strings.Cut(fl, "=")
		if err := os.WriteFile(filepath.Join(d, name), []byte(val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// ruleLine is the ip rule show line of "ip <fam> rule add|del <sel>
// [protocol kernel] table <t> pref <p>" (iproute2 prints no protocol kernel).
func ruleLine(args []string) string {
	sel := args[3 : len(args)-4]
	if i := slices.Index(sel, "protocol"); i >= 0 {
		sel = slices.Delete(slices.Clone(sel), i, i+2)
	}
	return args[len(args)-1] + ":\tfrom all " + strings.Join(sel, " ") + " lookup " + args[len(args)-3] + "\n"
}

// fakeCoexist replaces ip(8), /sys/class/net, the NetworkManager drop in
// (under dir, NetworkManager absent), nmcli and /proc/sys for the
// tunnel's coexistence; fakeWG calls it too.
func fakeCoexist(t *testing.T, dir string) *coexistFake {
	t.Helper()
	f := &coexistFake{out: map[string]string{}, err: map[string]error{}, rules: map[string]string{}, table: map[string]string{}, made: map[string]bool{}}
	oldRun, oldSys, oldConf, oldDirs, oldReload, oldNMDev, oldProc, oldBy := wgIPRun, wgSysNet, wgNMConf, wgNMConfDirs, wgNMReload, wgNMDevices, procSys, wgBy
	oldNo, oldNum, oldRT := wgNoBypass, wgNumericOff, wgRTTables
	t.Cleanup(func() {
		wgIPRun, wgSysNet, wgNMConf, wgNMConfDirs, wgNMReload, wgNMDevices, procSys, wgBy = oldRun, oldSys, oldConf, oldDirs, oldReload, oldNMDev, oldProc, oldBy
		wgNoBypass, wgNumericOff, wgRTTables = oldNo, oldNum, oldRT
	})
	wgBy, wgNoBypass, wgNumericOff, wgRTTables = wgCoexistState{}, false, false, []string{filepath.Join(dir, "rt_tables")}
	wgNMConf = filepath.Join(dir, "NetworkManager", "conf.d", "90-limdm-tunnel.conf")
	wgNMConfDirs = nil
	wgNMReload = func() { f.reloads++ }
	wgNMDevices = func() (string, error) {
		if f.nm == "" {
			return "", errors.New("no NetworkManager")
		}
		return f.nm, nil
	}
	procSys = filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(procSys, "net/ipv6"), 0o755); err != nil {
		t.Fatal(err)
	}
	wgSysNet = filepath.Join(dir, "sys")
	wgIPRun = func(args ...string) (string, error) {
		if args[0] == "-N" { // numeric tables: the fake prints numbers where the test wrote them
			args = args[1:]
		}
		c := strings.Join(args, " ")
		f.calls = append(f.calls, c)
		if err := f.err[c]; err != nil {
			return "", err
		}
		fam := args[0]
		switch {
		case strings.HasSuffix(c, "rule show"):
			return f.rules[fam], nil
		case strings.Contains(c, " rule add "):
			f.rules[fam] += ruleLine(args)
			f.made[fam] = f.made[fam] || (fam == "-6" && slices.Contains(args, wgTable)) // fib6_new_table
		case strings.Contains(c, " rule del "):
			f.rules[fam] = strings.Replace(f.rules[fam], ruleLine(args), "", 1)
		case strings.HasSuffix(c, "route show table "+wgTable), strings.HasSuffix(c, "route flush table "+wgTable):
			if !f.made[fam] && f.table[fam] == "" {
				return "Error: ipv" + fam[1:] + ": FIB table does not exist.\nDump terminated\n", errors.New("exit status 2")
			}
			f.made[fam] = true
			if strings.Contains(c, "flush") {
				f.table[fam] = ""
			}
			return f.table[fam], nil
		case strings.Contains(c, " route replace ") && strings.HasSuffix(c, "table "+wgTable):
			f.table[fam] += strings.Join(args[3:len(args)-2], " ") + "\n"
			f.made[fam] = true
		}
		return f.out[c], nil
	}
	return f
}

// vpn: an OpenVPN def1 full tunnel on tun0 captures ep, the uplink default
// of main goes through eth0.
func (f *coexistFake) vpn(t *testing.T, ep string) {
	f.iface(t, "tun0", 65534)
	f.out["-4 route get "+ep] = ep + " via 10.8.0.1 dev tun0 src 10.8.0.2 uid 0"
	f.out["-4 route get fibmatch "+ep] = "0.0.0.0/1 via 10.8.0.1 dev tun0"
	f.out["-4 route show table main"] = "0.0.0.0/1 via 10.8.0.1 dev tun0\ndefault via 192.168.2.1 dev eth0 metric 100\n"
}

func TestWGTunnelDev(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	f.iface(t, "tun0", 65534)
	f.iface(t, "ppp0", 512)
	f.iface(t, "wwan0", 65534, "device=") // qmi_wwan raw-ip: ARPHRD_NONE, but a modem
	f.iface(t, "tap0", 1, "tun_flags=0x1002")
	f.iface(t, "eth0", 1, "device=")
	for dev, want := range map[string]bool{"tun0": true, "ppp0": true, "wwan0": false, "tap0": true, "eth0": false, "br0": false, "limdm0": true} {
		if wgTunnelDev(dev) != want {
			t.Errorf("%s: tunnel %v", dev, !want)
		}
	}
	f.out["-d -o link show dev pvpn-killswitch"] = `9: pvpn-killswitch: <BROADCAST,NOARP,UP> mtu 1500 state UNKNOWN\    link/ether 6e:0a brd ff:ff\    dummy addrgenmode none`
	if wgUplinkDev("pvpn-killswitch") || !wgUplinkDev("eth0") || wgUplinkDev("tap0") {
		t.Fatal("dummy or tap taken as uplink, or eth0 not")
	}
}

func TestWGUplink(t *testing.T) {
	ep := netip.MustParseAddr("192.0.2.1")
	main := "default via 10.8.0.1 dev tun0\n0.0.0.0/1 via 10.8.0.1 dev tun0\n10.0.0.0/8 via 192.168.1.254 dev wlan0\n" +
		"default via 192.168.1.1 dev wlan0 proto dhcp metric 600\ndefault via 192.168.2.1 dev eth0 metric 100\n"
	for _, c := range []struct {
		name, get, fib, main, ep string
		want                     string
		known                    bool
	}{
		// no tunnel in the way: no bypass
		{"no VPN", "192.0.2.1 via 192.168.1.1 dev wlan0 src 192.168.1.5 uid 0", "", "", "", "", true},
		{"endpoint in the LAN", "192.168.1.9 dev wlan0 src 192.168.1.5", "", "", "192.168.1.9", "", true},
		// OpenVPN redirect-gateway def1: its /1 routes win, the uplink default stays in main
		{"full tunnel", "192.0.2.1 via 10.8.0.1 dev tun0", "0.0.0.0/1 via 10.8.0.1 dev tun0", main, "", "192.0.2.1 via 192.168.2.1 dev eth0", true},
		// a route the VPN pushed for the endpoint: the hub accepts only the VPN's addresses
		{"VPN route for the endpoint", "192.0.2.1 via 10.8.0.1 dev tun0", "192.0.2.1 via 10.8.0.1 dev tun0", main, "", "", true},
		{"VPN route for its network", "192.0.2.1 via 10.8.0.1 dev tun0", "192.0.2.0/24 via 10.8.0.1 dev tun0", main, "", "", true},
		{"kernel without fibmatch", "192.0.2.1 via 10.8.0.1 dev tun0", "", main, "", "", true},
		// openfortivpn replaced the default: the host route to its own gateway leads to the uplink
		{"default replaced", "192.0.2.1 dev ppp0", "default dev ppp0", "default dev ppp0\n198.51.100.7 via 192.168.1.1 dev wlan0\n", "", "192.0.2.1 via 192.168.1.1 dev wlan0", true},
		{"nothing known", "192.0.2.1 dev ppp0", "default dev ppp0", "default dev ppp0\n", "", "", false},
		// the hops of a multipath route, a network route, an IPv6 gateway: no candidates
		{"no host route", "192.0.2.1 dev ppp0", "default dev ppp0", "default dev ppp0\n10.0.0.0/8 proto static\n\tnexthop via 192.168.1.1 dev wlan0 weight 1\n" +
			"198.51.100.0/24 via 192.168.1.1 dev wlan0\n198.51.100.8 via inet6 fe80::1 dev wlan0\n", "", "", false},
		{"onlink gateway", "192.0.2.1 dev ppp0", "default dev ppp0", "default dev ppp0\n198.51.100.7 via 203.0.113.1 dev eth0 onlink\n", "",
			"192.0.2.1 via 203.0.113.1 dev eth0 onlink", true},
		// a kill switch's dummy default with a lower metric is no uplink
		{"dummy kill switch", "192.0.2.1 dev tun0", "default dev tun0", "default dev tun0 metric 50\ndefault via 100.85.0.1 dev pvpn-killswitch metric 98\n" +
			"default via 192.168.1.1 dev wlan0 metric 600\n", "", "192.0.2.1 via 192.168.1.1 dev wlan0", true},
		// a private endpoint behind the corporate VPN stays there
		{"private endpoint", "10.1.2.3 via 10.8.0.1 dev tun0", "default via 10.8.0.1 dev tun0", main, "10.1.2.3", "", true},
		{"hub host", "local 192.0.2.1 dev lo table local src 192.0.2.1", "", "", "", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := fakeCoexist(t, t.TempDir())
			f.iface(t, "tun0", 65534)
			f.iface(t, "ppp0", 512)
			f.out["-d -o link show dev pvpn-killswitch"] = "9: pvpn-killswitch: <NOARP,UP> mtu 1500\\    dummy addrgenmode none"
			a := ep
			if c.ep != "" {
				a = netip.MustParseAddr(c.ep)
			}
			f.out["-4 route get "+a.String()] = c.get
			f.out["-4 route get fibmatch "+a.String()] = c.fib
			f.out["-4 route show table main"] = c.main
			got, known := wgUplink("-4", a)
			if strings.Join(got, " ") != c.want || known != c.known {
				t.Fatalf("got %q %v, want %q %v", got, known, c.want, c.known)
			}
		})
	}
}

func TestWGBypass(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	ep := netip.MustParseAddr("192.0.2.1")
	f.vpn(t, "192.0.2.1")
	if err := os.MkdirAll(filepath.Join(procSys, "net/ipv4/conf/all"), 0o755); err != nil {
		t.Fatal(err)
	}
	svm := filepath.Join(procSys, "net/ipv4/conf/all/src_valid_mark")
	if err := os.WriteFile(svm, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.table["-4"] = "198.51.100.9 via 192.168.7.1 dev eth9\n" // an old endpoint
	// an old hub address of an earlier enrollment (agent.json's wg_prev), twice,
	// and foreign rules at 43: another selector, another address
	wgKnowHub("10.77.0.1")
	f.rules["-4"] = "0:\tfrom all lookup local\n43:\tfrom all to 10.77.0.1 lookup main\n43:\tfrom all to 10.77.0.1 lookup main\n" +
		"43:\tfrom all iif eth0 lookup main\n43:\tfrom all to 192.0.2.77 lookup main\n"
	st, err := wgBypass("10.88.0.1", ep)
	if err != nil || !st.changed || !wgBy.on {
		t.Fatal(err, st)
	}
	want := []string{"-4 rule add fwmark 0x1092 protocol kernel table 4242 pref 42", "-4 rule add to 10.88.0.1 protocol kernel table main pref 43",
		"-4 rule del to 10.77.0.1 table main pref 43", "-4 route flush table 4242", "-4 route replace 192.0.2.1 via 192.168.2.1 dev eth0 proto kernel table 4242"}
	for _, w := range want {
		if !slices.Contains(f.calls, w) {
			t.Fatalf("missing %q in %q", w, f.calls)
		}
	}
	if strings.Contains(f.rules["-4"], "10.77.0.1") || !strings.Contains(f.rules["-4"], "43:\tfrom all iif eth0 lookup main\n43:\tfrom all to 192.0.2.77 lookup main\n") {
		t.Fatalf("rules %q", f.rules["-4"])
	}
	if b, _ := os.ReadFile(svm); string(b) != "1\n" {
		t.Fatalf("src_valid_mark %q", b)
	}
	// in place: nothing changes (the table as iproute2 prints a /32)
	f.table["-4"] = "192.0.2.1 via 192.168.2.1 dev eth0\n"
	f.calls = nil
	if st, err := wgBypass("10.88.0.1", ep); err != nil || st.changed || wgBy.restored != nil {
		t.Fatal(err, st)
	}
	for _, c := range f.calls {
		if strings.Contains(c, " add ") || strings.Contains(c, " del ") || strings.Contains(c, "replace") || strings.Contains(c, "flush") {
			t.Fatalf("changed what was in place: %q", f.calls)
		}
	}
	// a removed rule comes back and is noted
	f.rules["-4"] = strings.Replace(f.rules["-4"], "42:\tfrom all fwmark 0x1092 lookup 4242\n", "", 1)
	if _, err := wgBypass("10.88.0.1", ep); err != nil || len(wgBy.restored) != 1 || !strings.Contains(wgBy.restored[0], "policy rule 42") {
		t.Fatal(err, wgBy.restored)
	}
	// the VPN gone: rule 42 and the route go, without counting as restored or removed by others
	wgBy.restored = nil
	f.out["-4 route get 192.0.2.1"] = "192.0.2.1 via 192.168.2.1 dev eth0"
	if st, err := wgBypass("10.88.0.1", ep); err != nil || !st.changed || wgBy.on || f.table["-4"] != "" || strings.Contains(f.rules["-4"], "fwmark") {
		t.Fatal(err, st, f.table, f.rules)
	}
	// gone with the tunnel, both families, every copy, nothing foreign
	f.rules["-4"] += "42:\tfrom all fwmark 0x1092 lookup 4242\n42:\tfrom all fwmark 0x1092 lookup 4242\n42:\tfrom all fwmark 0x1092/0xffff lookup 4242\n"
	wgKnowHub("fd00::1")
	f.rules["-6"] = "43:\tfrom all to fd00::1 lookup main\n"
	f.calls = nil
	wgBypassDown(true)
	if f.rules["-4"] != "0:\tfrom all lookup local\n43:\tfrom all iif eth0 lookup main\n43:\tfrom all to 192.0.2.77 lookup main\n"+
		"42:\tfrom all fwmark 0x1092/0xffff lookup 4242\n" || f.rules["-6"] != "" || !slices.Contains(f.calls, "-6 route flush table 4242") {
		t.Fatalf("rules %q, calls %q", f.rules, f.calls)
	}
}

func TestWGOwnRules(t *testing.T) {
	fakeCoexist(t, t.TempDir())
	wgKnowHub("10.88.0.1")
	rs := wgOwnRules("-4", "0:\tfrom all lookup local\n42:\tfrom all fwmark 0x1092 lookup 4242\n43:\tfrom all to 10.88.0.1 lookup main\n32766:\tfrom all lookup main\n")
	if len(rs) != 2 || rs[0].key() != "-4 42 fwmark 0x1092 4242" || rs[1].key() != "-4 43 to 10.88.0.1 main" {
		t.Fatalf("rules %v", rs)
	}
	if rs := wgOwnRules("-4", "42:\tfrom all fwmark 0x10920 lookup 4242\n142:\tfrom all fwmark 0x1092 lookup 4242\n42:\tfrom all fwmark 0x1092 lookup 42420\n"+
		"43:\tfrom all to 10.88.0.0/16 lookup main\n43:\tfrom 10.0.0.1 to 10.88.0.1 lookup main\n43:\tfrom all to 10.88.0.1 lookup 52\n"); rs != nil {
		t.Fatalf("other rules taken for ours: %v", rs)
	}
}

// A5: with the uplink unknown the table keeps its route only while its dev is up
func TestWGKeep(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	ep := netip.MustParseAddr("192.0.2.1")
	f.vpn(t, "192.0.2.1")
	f.out["-4 route show table main"] = "default dev tun0\n" // nothing known
	f.iface(t, "wlan0", 1, "device=", "operstate=up")
	f.table["-4"] = "192.0.2.1 via 192.168.1.1 dev wlan0\n"
	f.rules["-4"] = "42:\tfrom all fwmark 0x1092 lookup 4242\n"
	if st, err := wgBypass("", ep); err != nil || st.changed || !wgBy.on || f.table["-4"] == "" {
		t.Fatal(err, st, f.table)
	}
	f.iface(t, "wlan0", 1, "device=", "operstate=down", "carrier=0")
	if st, err := wgBypass("", ep); err != nil || !st.changed || wgBy.on || f.table["-4"] != "" || f.rules["-4"] != "" {
		t.Fatal(err, st, f.table, f.rules)
	}
}

// A1b: a bypass without handshake falls back to the VPN's route, kept for
// that endpoint and uplink
func TestWGBypassFallback(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	ep := netip.MustParseAddr("192.0.2.1")
	f.vpn(t, "192.0.2.1")
	if _, err := wgBypass("", ep); err != nil || !wgBy.on {
		t.Fatal(err)
	}
	key, ok := wgBypassFallback()
	if !ok || key != "192.0.2.1 via 192.168.2.1 dev eth0" {
		t.Fatalf("fallback %v %q", ok, key)
	}
	for range 2 { // and stays
		if st, err := wgBypass("", ep); err != nil || wgBy.on || f.table["-4"] != "" || f.rules["-4"] != "" || st.skip != "" {
			t.Fatal(err, f.table, f.rules)
		}
	}
	// no handshake through the VPN either: the bypass again, with the next address or tunnel
	if _, ok := wgBypassFallback(); ok || wgBy.off != "" {
		t.Fatal("fallback kept")
	}
	if _, err := wgBypass("", ep); err != nil || !wgBy.on {
		t.Fatal(err)
	}
	// another uplink ends it
	wgBypassFallback()
	f.out["-4 route show table main"] = "0.0.0.0/1 via 10.8.0.1 dev tun0\ndefault via 192.168.1.1 dev wlan0 metric 600\n"
	if _, err := wgBypass("", ep); err != nil || !wgBy.on || wgBy.off != "" {
		t.Fatal(err, wgBy.off)
	}
	// and so does time
	wgBypassFallback()
	wgBy.offAt = time.Now().Add(-wgBypassRetry)
	if _, err := wgBypass("", ep); err != nil || !wgBy.on {
		t.Fatal(err)
	}
}

// A1b in the service: the stale tunnel is built again without the bypass,
// same endpoint address, with an event
func TestTunnelBypassFallback(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	host, _, _ := strings.Cut(tn.Endpoint, ":")
	f.vpn(t, host)
	a.ensureTunnel()
	if !wgBy.on || f.table["-4"] == "" {
		t.Fatalf("no bypass: %q", f.calls)
	}
	wgUpAt = time.Now().Add(-wgStale - time.Second)
	wgSeen, wgBy.onAt = wgUpAt.Add(-time.Minute), wgUpAt
	a.ensureTunnel()
	ev := strings.Join(a.pendingEvents(), "\n")
	if wgBy.on || f.table["-4"] != "" || wgEPTry != 0 || !strings.Contains(ev, "trying again through the other VPN") {
		t.Fatalf("no fallback: try %d, table %q, events %q", wgEPTry, f.table, ev)
	}
}

// A2: no mark restore and a strict reverse path filter: the UDP stays with the VPN
func TestWGBypassStrictRPFilter(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	old := wgNftHas
	t.Cleanup(func() { wgNftHas = old })
	wgNftHas = func() bool { return false }
	f.vpn(t, "192.0.2.1")
	for p, v := range map[string]string{"all/rp_filter": "0", "eth0/rp_filter": "1"} {
		_ = os.MkdirAll(filepath.Join(procSys, "net/ipv4/conf", filepath.Dir(p)), 0o755)
		_ = os.WriteFile(filepath.Join(procSys, "net/ipv4/conf", p), []byte(v+"\n"), 0o644)
	}
	st, err := wgBypass("", netip.MustParseAddr("192.0.2.1"))
	if err != nil || wgBy.on || f.rules["-4"] != "" || st.skip != "eth0" {
		t.Fatal(err, st, f.rules)
	}
	// loose (2) on all wins
	_ = os.WriteFile(filepath.Join(procSys, "net/ipv4/conf/all/rp_filter"), []byte("2\n"), 0o644)
	if st, err := wgBypass("", netip.MustParseAddr("192.0.2.1")); err != nil || !wgBy.on || st.skip != "" {
		t.Fatal(err, st)
	}
}

// A2: enroll --bundle loads the filter table first and drops it again on failure
func TestEnrollBundleLoadsFilter(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	tn, boot := testTunnel(t)
	var scripts []string
	loaded := false
	wgNftHas = func() bool { return loaded }
	wgNft = func(s string) error {
		scripts = append(scripts, s)
		loaded = strings.Contains(s, "chain prerouting")
		return nil
	}
	b := `{"server":"https://10.88.0.1:1","fingerprint":"ab","token":"t","slots":[{"address":"10.88.255.2/32","private_key":"` + boot.String() + `"}],"bootstrap":{"server_public_key":"` +
		tn.ServerPublicKey + `","endpoint":"192.0.2.1:51820","server_address":"10.88.0.1","allowed_ips":["10.88.0.1/32"],"keepalive":25}}`
	loopbackTunnel(t)
	if err := EnrollBundle("-", strings.NewReader(b), false, false, false, false); err == nil {
		t.Fatal("enrolled against nothing")
	}
	if len(scripts) != 2 || !strings.Contains(scripts[0], "ct mark set") || loaded {
		t.Fatalf("filter scripts %q, loaded %v", scripts, loaded)
	}
}

func TestWGNetworkManager(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	tn, key := testTunnel(t)
	// without NetworkManager no file
	if err := tunnelUp(tn, key); err != nil {
		t.Fatal(err)
	}
	if exists(wgNMConf) || f.reloads != 0 {
		t.Fatalf("drop in without NetworkManager")
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(wgNMConf)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := tunnelUp(tn, key); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(wgNMConf); !strings.Contains(string(b), "[keyfile]\nunmanaged-devices+=interface-name:limdm0\n") || f.reloads != 1 {
		t.Fatalf("drop in %q, reloads %d", b, f.reloads)
	}
	_ = tunnelUp(tn, key) // unchanged: no reload
	if f.reloads != 1 {
		t.Fatalf("reloads %d", f.reloads)
	}
	if c := (*dev).FirewallMark; c != wgMark {
		t.Fatalf("firewall mark %#x", c)
	}
	tunnelDown(tn, true)
	if exists(wgNMConf) || f.reloads != 2 {
		t.Fatalf("drop in left, reloads %d", f.reloads)
	}
}

// A10: a later file with unmanaged-devices= hands limdm0 back to NetworkManager
func TestWGNetworkManagerOverride(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	tn, key := testTunnel(t)
	d := filepath.Dir(wgNMConf)
	_ = os.MkdirAll(d, 0o755)
	_ = os.WriteFile(filepath.Join(d, "95-admin.conf"), []byte("[keyfile]\nunmanaged-devices=interface-name:eth9\n"), 0o644)
	_ = os.WriteFile(filepath.Join(d, "10-early.conf"), []byte("[keyfile]\nunmanaged-devices=interface-name:eth8\n"), 0o644)
	if err := tunnelUp(tn, key); err != nil {
		t.Fatal(err)
	}
	f.nm = "eth0:connected\nlimdm0:connected (externally)\n"
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.ensureCoexist(tn)
	a.ensureCoexist(tn)
	ev := a.pendingEvents()
	if len(ev) != 1 || !strings.Contains(ev[0], "NetworkManager still manages it") || !strings.Contains(ev[0], "95-admin.conf") ||
		strings.Contains(ev[0], "10-early.conf") {
		t.Fatalf("events %q", ev)
	}
	wgBy.nmAt = time.Time{}
	f.nm = "limdm0:unmanaged\n"
	a.ensureCoexist(tn)
	if ev := a.pendingEvents(); len(ev) != 1 {
		t.Fatalf("events %q", ev)
	}
}

// a link of 0.44 without the mark gets it in place, without a rebuild, and
// WireGuard learns its source address again (A8)
func TestEnsureCoexistMark(t *testing.T) {
	var dev *wgtypes.Device
	calls, cfgs := fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	if err := tunnelUp(tn, key); err != nil {
		t.Fatal(err)
	}
	dev.FirewallMark = 0
	n, nc := len(*calls), len(*cfgs)
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.ensureCoexist(tn)
	if dev.FirewallMark != wgMark || len(*calls) != n || len(*cfgs) != nc+2 || (*cfgs)[nc].PrivateKey != nil {
		t.Fatalf("mark %#x, ip %q, configs %d", dev.FirewallMark, (*calls)[n:], len(*cfgs)-nc)
	}
	if p := (*cfgs)[nc+1].Peers; len(p) != 1 || !p[0].UpdateOnly || p[0].Endpoint.String() != tn.Endpoint || (*cfgs)[nc+1].ReplacePeers {
		t.Fatalf("endpoint not set again: %+v", (*cfgs)[nc+1])
	}
	if ev := a.pendingEvents(); len(ev) != 0 {
		t.Fatalf("events %q", ev)
	}
}

// A9: what was in place and is gone at the next check is restored with an
// event; A7: a failure is told once until it changes
func TestEnsureCoexistRestored(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	tn, key := testTunnel(t)
	_ = os.MkdirAll(filepath.Dir(wgNMConf), 0o755)
	if err := tunnelUp(tn, key); err != nil {
		t.Fatal(err)
	}
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.ensureCoexist(tn)
	if ev := a.pendingEvents(); len(ev) != 0 {
		t.Fatalf("first check: events %q", ev)
	}
	f.rules["-4"] = ""
	dev.FirewallMark = 0
	_ = os.Remove(wgNMConf)
	a.ensureCoexist(tn)
	ev := strings.Join(a.pendingEvents(), "\n")
	for _, w := range []string{"removed since the last check", "NetworkManager drop in", "firewall mark 0x1092", "policy rule 43 (to 10.88.0.1 lookup main)"} {
		if !strings.Contains(ev, w) {
			t.Fatalf("missing %q in %q", w, ev)
		}
	}
	f.err["-4 rule show"] = errors.New("ip failed")
	a.ensureCoexist(tn)
	a.state.Events, a.lastSeen = nil, nil // without wgBy.err the next check would tell it again
	a.ensureCoexist(tn)
	if ev := a.pendingEvents(); len(ev) != 0 {
		t.Fatalf("events %q", ev)
	}
}

func TestWGFilterMark(t *testing.T) {
	for _, w := range []string{"meta l4proto udp ct mark 0x1092 meta mark set 0x1092", "type filter hook postrouting priority -150;",
		"meta l4proto udp meta mark 0x1092 ct mark set 0x1092"} {
		if !strings.Contains(wgFilterRules, w) {
			t.Fatalf("filter lacks %q", w)
		}
	}
}
