package agent

import (
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// coexistFake is ip(8) for wgIPRun: out answers by the joined arguments,
// rules and table hold what "rule add" and "route replace" left.
type coexistFake struct {
	calls   []string
	out     map[string]string
	rules   map[string]string // family: ip rule show output
	table   map[string]string // family: ip route show table 4242 output
	types   map[string]int
	reloads int
}

// fakeCoexist replaces ip(8), the interface types, the NetworkManager drop
// in (under dir, NetworkManager absent) and /proc/sys for the tunnel's
// coexistence; fakeWG calls it too.
func fakeCoexist(t *testing.T, dir string) *coexistFake {
	t.Helper()
	f := &coexistFake{out: map[string]string{}, rules: map[string]string{}, table: map[string]string{}, types: map[string]int{}}
	oldRun, oldType, oldConf, oldReload, oldSys := wgIPRun, wgIfType, wgNMConf, wgNMReload, procSys
	t.Cleanup(func() { wgIPRun, wgIfType, wgNMConf, wgNMReload, procSys = oldRun, oldType, oldConf, oldReload, oldSys })
	wgNMConf = filepath.Join(dir, "NetworkManager", "conf.d", "90-limdm-tunnel.conf")
	wgNMReload = func() { f.reloads++ }
	procSys = filepath.Join(dir, "proc")
	wgIfType = func(dev string) int {
		if n, ok := f.types[dev]; ok {
			return n
		}
		return 1 // ARPHRD_ETHER
	}
	wgIPRun = func(args ...string) (string, error) {
		c := strings.Join(args, " ")
		f.calls = append(f.calls, c)
		fam := args[0]
		switch {
		case strings.HasSuffix(c, "rule show"):
			return f.rules[fam], nil
		case strings.Contains(c, " rule add "):
			r := args[len(args)-1] + ":\tfrom all " + strings.Join(args[3:len(args)-4], " ") + " lookup " + args[len(args)-3] + "\n"
			f.rules[fam] += r
		case strings.HasSuffix(c, "route show table "+wgTable):
			return f.table[fam], nil
		case strings.HasSuffix(c, "route flush table "+wgTable):
			f.table[fam] = ""
		case strings.Contains(c, " route replace ") && strings.HasSuffix(c, "table "+wgTable):
			f.table[fam] += strings.Join(args[3:len(args)-2], " ") + "\n"
		}
		return f.out[c], nil
	}
	return f
}

func TestWGUplink(t *testing.T) {
	ep := netip.MustParseAddr("192.0.2.1")
	main := "default via 10.8.0.1 dev tun0\n0.0.0.0/1 via 10.8.0.1 dev tun0\n10.0.0.0/8 via 192.168.1.254 dev wlan0\n" +
		"default via 192.168.1.1 dev wlan0 proto dhcp metric 600\ndefault via 192.168.2.1 dev eth0 metric 100\n"
	for _, c := range []struct {
		name, get, main, ep string
		want                string
		known               bool
	}{
		{"no VPN", "192.0.2.1 via 192.168.1.1 dev wlan0 src 192.168.1.5 uid 0", "", "", "192.0.2.1 via 192.168.1.1 dev wlan0", true},
		{"endpoint in the LAN", "192.168.1.9 dev wlan0 src 192.168.1.5", "", "192.168.1.9", "192.168.1.9 dev wlan0", true},
		// OpenVPN redirect-gateway def1: its /1 routes win, the uplink default stays in main
		{"full tunnel", "192.0.2.1 via 10.8.0.1 dev tun0", main, "", "192.0.2.1 via 192.168.2.1 dev eth0", true},
		// openfortivpn replaced the default: the host route to its own gateway leads to the uplink
		{"default replaced", "192.0.2.1 dev ppp0", "default dev ppp0\n198.51.100.7 via 192.168.1.1 dev wlan0\n", "", "192.0.2.1 via 192.168.1.1 dev wlan0", true},
		{"nothing known", "192.0.2.1 dev ppp0", "default dev ppp0\n", "", "", false},
		// a private endpoint behind the corporate VPN stays there
		{"private endpoint", "10.1.2.3 via 10.8.0.1 dev tun0", main, "10.1.2.3", "", true},
		{"hub host", "local 192.0.2.1 dev lo table local src 192.0.2.1", "", "", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := fakeCoexist(t, t.TempDir())
			f.types["tun0"], f.types["ppp0"] = 65534, 512
			a := ep
			if c.ep != "" {
				a = netip.MustParseAddr(c.ep)
			}
			f.out["-4 route get "+a.String()] = c.get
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
	f.out["-4 route get 192.0.2.1"] = "192.0.2.1 via 192.168.1.1 dev wlan0"
	if err := os.MkdirAll(filepath.Join(procSys, "net/ipv4/conf/all"), 0o755); err != nil {
		t.Fatal(err)
	}
	svm := filepath.Join(procSys, "net/ipv4/conf/all/src_valid_mark")
	if err := os.WriteFile(svm, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.table["-4"] = "198.51.100.9 via 192.168.7.1 dev eth9\n" // an old endpoint
	if err := wgBypass("10.88.0.1", ep); err != nil {
		t.Fatal(err)
	}
	want := []string{"-4 rule add fwmark 0x1092 table 4242 pref 42", "-4 rule add to 10.88.0.1 table main pref 43",
		"-4 route flush table 4242", "-4 route replace 192.0.2.1 via 192.168.1.1 dev wlan0 table 4242"}
	for _, w := range want {
		if !slices.Contains(f.calls, w) {
			t.Fatalf("missing %q in %q", w, f.calls)
		}
	}
	if b, _ := os.ReadFile(svm); string(b) != "1\n" {
		t.Fatalf("src_valid_mark %q", b)
	}
	// in place: nothing changes (the table as iproute2 prints a /32)
	f.table["-4"] = "192.0.2.1 via 192.168.1.1 dev wlan0\n"
	f.calls = nil
	if err := wgBypass("10.88.0.1", ep); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, " add ") || strings.Contains(c, "replace") || strings.Contains(c, "flush") {
			t.Fatalf("changed what was in place: %q", f.calls)
		}
	}
	// gone with the tunnel, both families
	f.calls = nil
	wgBypassDown()
	for _, w := range []string{"-4 rule del fwmark 0x1092 table 4242 pref 42", "-6 rule del table main pref 43", "-6 route flush table 4242"} {
		if !slices.Contains(f.calls, w) {
			t.Fatalf("missing %q in %q", w, f.calls)
		}
	}
}

func TestWGRuleIn(t *testing.T) {
	r := wgRule{"-4", wgPrefMark, wgTable, []string{"fwmark", wgMarkHex}}
	if !r.in("0:\tfrom all lookup local\n42:\tfrom all fwmark 0x1092 lookup 4242\n32766:\tfrom all lookup main\n") {
		t.Fatal("iproute2 output not recognized")
	}
	if r.in("42:\tfrom all fwmark 0x10920 lookup 4242\n") || r.in("142:\tfrom all fwmark 0x1092 lookup 4242\n") ||
		r.in("42:\tfrom all fwmark 0x1092 lookup 42420\n") {
		t.Fatal("another rule taken for ours")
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
	tunnelDown(tn)
	if exists(wgNMConf) || f.reloads != 2 {
		t.Fatalf("drop in left, reloads %d", f.reloads)
	}
}

// a link of 0.44 without the mark gets it in place, without a rebuild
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
	if dev.FirewallMark != wgMark || len(*calls) != n || len(*cfgs) != nc+1 || (*cfgs)[nc].PrivateKey != nil {
		t.Fatalf("mark %#x, ip %q, configs %d", dev.FirewallMark, (*calls)[n:], len(*cfgs)-nc)
	}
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
