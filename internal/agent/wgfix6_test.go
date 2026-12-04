package agent

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// Review fixes of 0.45 round 2 (AG1 to AG17).

const rule42 = "42:\tfrom all fwmark 0x1092 lookup 4242\n"

// vpn6: a full tunnel on tun0 captures the IPv6 endpoint ep, the uplink
// default of main goes through eth0.
func (f *coexistFake) vpn6(t *testing.T, ep string) {
	f.iface(t, "tun0", 65534)
	f.out["-6 route get "+ep] = ep + " from :: via fd00:8::1 dev tun0 src fd00:8::2 metric 1024"
	f.out["-6 route get fibmatch "+ep] = "default via fd00:8::1 dev tun0 metric 50"
	f.out["-6 route show table main"] = "default via fd00:8::1 dev tun0 metric 50\ndefault via fe80::1 dev eth0 metric 100\n"
}

func testAgent(tn *api.WGTunnel, key wgtypes.Key) *Agent {
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	return &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// AG1: after a boot table 4242 does not exist ("FIB table does not exist"):
// the service still sets rule 42, rule 43 and the uplink route, both
// families, without an error event.
func TestTunnelFreshBoot(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "IPv4", true: "IPv6"}[v6], func(t *testing.T) {
			var dev *wgtypes.Device
			fakeWG(t, &dev, true, nil)
			f := fakeCoexist(t, t.TempDir())
			tn, key := testTunnel(t)
			fam, route := "-4", "192.0.2.1 via 192.168.2.1 dev eth0"
			if v6 {
				tn.Endpoint, fam, route = "[2001:db8::1]:51820", "-6", "2001:db8::1 via fe80::1 dev eth0"
				f.vpn6(t, "2001:db8::1")
			} else {
				f.vpn(t, "192.0.2.1")
			}
			a := testAgent(&tn, key)
			a.ensureTunnel()
			if !strings.Contains(f.rules[fam], rule42) || !strings.Contains(f.rules["-4"], "43:\tfrom all to 10.88.0.1 lookup main\n") ||
				!strings.HasPrefix(f.table[fam], route) {
				t.Fatalf("rules %q, table %q", f.rules, f.table)
			}
			if ev := a.pendingEvents(); len(ev) != 0 {
				t.Fatalf("events %q", ev)
			}
		})
	}
}

// enrollOK is a server that enrolls every request into the tunnel of hub.
func enrollOK(t *testing.T, hub wgtypes.Key) api.EnrollBundle {
	t.Helper()
	ca := newTestCA(t)
	url := ca.tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ca" {
			_, _ = w.Write(ca.pem)
			return
		}
		var er api.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&er)
		_ = json.NewEncoder(w).Encode(api.EnrollResponse{DeviceID: "dev1", Cert: ca.sign(t, er.CSR, "dev1"), WG: &api.WGTunnel{
			Address: "10.88.0.7/32", ServerPublicKey: hub.PublicKey().String(), Endpoint: "192.0.2.1:51820", ServerAddress: "10.88.0.1",
			AllowedIPs: []string{"10.88.0.1/32"}, Keepalive: 25}})
	})
	b := testBundle(t, url, ca.fp, 2)
	b.Bootstrap.ServerPublicKey = hub.PublicKey().String()
	return b
}

// AG1, AG2, AG3 on enroll --bundle after a boot (no table 4242): the
// bypass is set up; a hub that answers only through the VPN gets the same
// slot again without it, which stays for the device's tunnel; wg_bypass
// false in agent.json never bypasses and survives the enrollment.
func TestEnrollBundleBypass(t *testing.T) {
	for _, c := range []struct {
		name    string
		viaVPN  bool
		cfg     string
		hs      []bool
		rule42  bool
		tableOK bool
	}{
		{"bypass", false, "", []bool{true}, true, true},
		{"hub only through the VPN", true, "", []bool{true, false}, false, false},
		{"wg_bypass false", false, `{"wg_bypass": false}`, []bool{false}, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var dev *wgtypes.Device
			fakeWG(t, &dev, false, nil)
			dir := enrollTemp(t)
			f := fakeCoexist(t, dir)
			f.vpn(t, "192.0.2.1")
			if c.cfg != "" {
				_ = os.WriteFile(configFile, []byte(c.cfg), 0o600)
			}
			var hs []bool
			wgHandshake = func(api.WGTunnel) bool {
				hs = append(hs, wgBy.on)
				return !c.viaVPN || !wgBy.on
			}
			hub, _ := wgtypes.GeneratePrivateKey()
			raw, _ := json.Marshal(enrollOK(t, hub))
			if err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, true); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(hs, c.hs) || strings.Contains(f.rules["-4"], rule42) != c.rule42 ||
				strings.HasPrefix(f.table["-4"], "192.0.2.1 via 192.168.2.1 dev eth0") != c.tableOK ||
				!strings.Contains(f.rules["-4"], "43:\tfrom all to 10.88.0.1 lookup main\n") {
				t.Fatalf("handshakes %v, rules %q, table %q", hs, f.rules, f.table)
			}
			var cfg Config
			if err := json.Unmarshal(must(os.ReadFile(configFile)), &cfg); err != nil || cfg.WG == nil ||
				(c.cfg != "") != (cfg.WGBypass != nil && !*cfg.WGBypass) {
				t.Fatalf("agent.json %s", must(os.ReadFile(configFile)))
			}
		})
	}
}

// AG3: wg_bypass false takes rule 42 and the uplink route away, rule 43
// stays.
func TestWGBypassOff(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	f.vpn(t, "192.0.2.1")
	ep := netip.MustParseAddr("192.0.2.1")
	if _, err := wgBypass("10.88.0.1", ep); err != nil || !wgBy.on {
		t.Fatal(err)
	}
	off := false
	wgFromConfig(&Config{WGBypass: &off})
	if st, err := wgBypass("10.88.0.1", ep); err != nil || !st.changed || wgBy.on || f.table["-4"] != "" ||
		f.rules["-4"] != "43:\tfrom all to 10.88.0.1 lookup main\n" {
		t.Fatal(err, st, f.rules, f.table)
	}
	on := true
	if wgFromConfig(&Config{WGBypass: &on}); wgNoBypass {
		t.Fatal("wg_bypass true read as off")
	}
}

// AG4: without a tunnel in agent.json and without limdm0 (a plain
// enrollment) a foreign route in table 4242 stays; the rules are added
// with protocol kernel, without it where iproute2 knows none.
func TestWGOwnership(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	_ = os.WriteFile(configFile, []byte(`{}`), 0o600)
	f.table["-4"] = "203.0.113.0/24 via 192.168.1.1 dev eth0\n"
	f.rules["-4"] = rule42 + "43:\tfrom all to 10.88.0.1 lookup main\n"
	if err := removeTunnel(); err != nil {
		t.Fatal(err)
	}
	if f.table["-4"] == "" || slices.Contains(f.calls, "-4 route flush table 4242") || f.rules["-4"] != "43:\tfrom all to 10.88.0.1 lookup main\n" {
		t.Fatalf("table %q, rules %q, calls %q", f.table, f.rules, f.calls)
	}
	f.err["-4 rule add to 10.88.0.1 protocol kernel table main pref 43"] = errors.New("Error: argument \"protocol\" is wrong")
	f.rules["-4"] = ""
	if _, err := wgBypass("10.88.0.1", netip.MustParseAddr("192.0.2.1")); err != nil || f.rules["-4"] != "43:\tfrom all to 10.88.0.1 lookup main\n" ||
		!slices.Contains(f.calls, "-4 rule add to 10.88.0.1 table main pref 43") {
		t.Fatalf("%v, rules %q", err, f.rules)
	}
}

// AG5: the bypass that came under a working tunnel (a VPN started) starts
// the wait for a handshake; the poll loop checks every minute meanwhile.
func TestBypassStaleFromRule(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	tn, key := testTunnel(t)
	f.vpn(t, "192.0.2.1")
	a := testAgent(&tn, key)
	a.ensureTunnel()
	if !wgBy.on || tunnelPollWait(5*time.Minute) != wgWaitCheck {
		t.Fatal("no bypass, or the poll waits for its backoff")
	}
	hs := time.Now().Add(-4 * time.Minute) // worked until the VPN came
	dev.Peers[0].LastHandshakeTime = hs
	wgUpAt, wgBy.onAt = time.Now().Add(-10*time.Minute), time.Now().Add(-wgStale-time.Second)
	a.ensureTunnel()
	if ev := strings.Join(a.pendingEvents(), "\n"); wgBy.on || !strings.Contains(ev, "trying again through the other VPN") {
		t.Fatalf("no fallback: %q", ev)
	}
	wgBy.on, wgSeen = true, time.Now()
	if tunnelPollWait(5*time.Minute) != 5*time.Minute {
		t.Fatal("capped with a handshake")
	}
}

// AG6: a failed enroll --bundle leaves the service's rules and drop in;
// the service rebuilding a missing limdm0 tells nothing as restored.
func TestEnrollBundleKeepsServiceState(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	f := fakeCoexist(t, t.TempDir())
	tn, boot := testTunnel(t)
	_ = os.MkdirAll(filepath.Dir(wgNMConf), 0o755)
	_ = os.WriteFile(wgNMConf, []byte(wgNMText), 0o644)
	_ = os.WriteFile(configFile, []byte(`{"wg":{"server_address":"10.88.0.1"}}`), 0o600)
	f.rules["-4"] = "43:\tfrom all to 10.88.0.1 lookup main\n"
	b := `{"server":"https://10.88.0.1:1","fingerprint":"ab","token":"t","slots":[{"address":"10.88.255.2/32","private_key":"` + boot.String() + `"}],"bootstrap":{"server_public_key":"` +
		tn.ServerPublicKey + `","endpoint":"192.0.2.1:51820","server_address":"10.88.0.1","allowed_ips":["10.88.0.1/32"],"keepalive":25}}`
	loopbackTunnel(t)
	if err := EnrollBundle("-", strings.NewReader(b), false, false, false, true); err == nil {
		t.Fatal("enrolled against nothing")
	}
	if !exists(wgNMConf) || f.rules["-4"] != "43:\tfrom all to 10.88.0.1 lookup main\n" {
		t.Fatalf("service state removed: rules %q", f.rules)
	}

	var dev2 *wgtypes.Device
	fakeWG(t, &dev2, true, nil)
	f = fakeCoexist(t, t.TempDir())
	f.vpn(t, "192.0.2.1")
	a := testAgent(&tn, boot)
	a.ensureTunnel()
	dev2, f.rules["-4"] = nil, "" // limdm0 and the rules gone
	a.ensureTunnel()
	if ev := a.pendingEvents(); len(ev) != 0 || !strings.Contains(f.rules["-4"], rule42) {
		t.Fatalf("events %q, rules %q", ev, f.rules)
	}
}

// AG7: a filter table there before (an older one) is replaced, not deleted
// by a failed enrollment; the service loads it before building limdm0.
func TestFilterOwnership(t *testing.T) {
	var dev *wgtypes.Device
	calls, _ := fakeWG(t, &dev, false, nil)
	tn, boot := testTunnel(t)
	var scripts []string
	wgNftTable = func() bool { return true }
	wgNftHas = func() bool { return false }
	wgNft = func(s string) error { scripts = append(scripts, s); *calls = append(*calls, "nft"); return nil }
	b := `{"server":"https://10.88.0.1:1","fingerprint":"ab","token":"t","slots":[{"address":"10.88.255.2/32","private_key":"` + boot.String() + `"}],"bootstrap":{"server_public_key":"` +
		tn.ServerPublicKey + `","endpoint":"192.0.2.1:51820","server_address":"10.88.0.1","allowed_ips":["10.88.0.1/32"],"keepalive":25}}`
	loopbackTunnel(t)
	if err := EnrollBundle("-", strings.NewReader(b), false, false, false, false); err == nil {
		t.Fatal("enrolled against nothing")
	}
	if len(scripts) != 1 || !strings.Contains(scripts[0], "chain prerouting") {
		t.Fatalf("scripts %q", scripts)
	}
	*calls = nil
	a := testAgent(&tn, boot)
	a.ensureTunnel()
	if n, l := slices.Index(*calls, "nft"), slices.Index(*calls, "link add dev limdm0 type wireguard"); n < 0 || l < 0 || n > l {
		t.Fatalf("calls %q", *calls)
	}
}

// AG9, AG15: a gateway-less uplink default (LTE in raw-ip mode) carries the
// bypass; a full tunnel minus the LAN (/2 pieces) is a catch all, a /8 not.
func TestWGUplinkMore(t *testing.T) {
	ep := netip.MustParseAddr("192.0.2.1")
	main := "0.0.0.0/1 via 10.8.0.1 dev tun0\ndefault via 192.168.2.1 dev eth0 metric 100\n"
	for _, c := range []struct{ name, fib, main, want string }{
		{"gateway-less uplink", "default dev tun0", "default dev tun0 metric 50\ndefault dev wwan0 proto static metric 700\n", "192.0.2.1 dev wwan0"},
		{"full tunnel minus LAN", "128.0.0.0/2 via 10.8.0.1 dev tun0", main, "192.0.2.1 via 192.168.2.1 dev eth0"},
		{"VPN route /8", "192.0.0.0/8 via 10.8.0.1 dev tun0", main, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := fakeCoexist(t, t.TempDir())
			f.iface(t, "tun0", 65534)
			f.iface(t, "wwan0", 65534, "device=")
			f.out["-4 route get 192.0.2.1"] = "192.0.2.1 dev tun0"
			f.out["-4 route get fibmatch 192.0.2.1"] = c.fib
			f.out["-4 route show table main"] = c.main
			if got, known := wgUplink("-4", ep); strings.Join(got, " ") != c.want || !known {
				t.Fatalf("got %q %v", got, known)
			}
		})
	}
}

// AG10: without IPv6 (ipv6.disable=1) no ip -6 runs, nothing fails.
func TestWGNoIPv6(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	_ = os.RemoveAll(filepath.Join(procSys, "net/ipv6"))
	f.err["-6 rule show"] = errors.New("RTNETLINK answers: Address family not supported by protocol")
	f.vpn(t, "192.0.2.1")
	if _, err := wgBypass("10.88.0.1", netip.MustParseAddr("192.0.2.1")); err != nil || !wgBy.on {
		t.Fatal(err)
	}
	wgBypassDown(true)
	for _, c := range f.calls {
		if strings.HasPrefix(c, "-6") {
			t.Fatalf("calls %q", f.calls)
		}
	}
}

// AG11: table 4242 named in rt_tables (ip rule show prints the name, ip
// without -N): still the agent's rule, kept as it is and removed.
func TestWGNamedTable(t *testing.T) {
	f := fakeCoexist(t, t.TempDir())
	_ = os.WriteFile(wgRTTables[0], []byte("# reserved\n4242\tlimdm\n"), 0o644)
	run := wgIPRun
	wgIPRun = func(args ...string) (string, error) {
		if args[0] == "-N" {
			return "Option \"-N\" is unknown, try \"ip -help\".\n", errors.New("exit status 255")
		}
		return run(args...)
	}
	f.vpn(t, "192.0.2.1")
	f.table["-4"] = "192.0.2.1 via 192.168.2.1 dev eth0\n"
	f.rules["-4"] = "42:\tfrom all fwmark 0x1092 lookup limdm\n43:\tfrom all to 10.88.0.1 lookup main\n"
	if _, err := wgBypass("10.88.0.1", netip.MustParseAddr("192.0.2.1")); err != nil || !wgNumericOff {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "rule add") || strings.Contains(c, "rule del") {
			t.Fatalf("calls %q", f.calls)
		}
	}
	wgBypassDown(true)
	if !slices.Contains(f.calls, "-4 rule del fwmark 0x1092 table 4242 pref 42") {
		t.Fatalf("calls %q", f.calls)
	}
}

// AG13: the bypass is in place before limdm0 comes up (its first
// handshake initiation).
func TestBypassBeforeLinkUp(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	f.vpn(t, "192.0.2.1")
	ip, rules := wgIP, ""
	wgIP = func(args ...string) error {
		if strings.Join(args, " ") == "link set up dev limdm0" {
			rules = f.rules["-4"]
		}
		return ip(args...)
	}
	tn, key := testTunnel(t)
	if err := tunnelUp(tn, key); err != nil || !strings.Contains(rules, rule42) {
		t.Fatalf("%v, rules at link up %q", err, rules)
	}
}

// AG14: DNS answers in rotating order pick the same address.
func TestWGEndpointStableOrder(t *testing.T) {
	oldR, oldD, oldT := wgResolve, wgHasDefault, wgEPTry
	t.Cleanup(func() { wgResolve, wgHasDefault, wgEPTry = oldR, oldD, oldT })
	a, b := netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.10")
	answers := [][]netip.Addr{{a, b}, {b, a}}
	wgHasDefault = func(bool) bool { return true }
	wgEPTry = 0
	var got []string
	for _, ans := range answers {
		wgResolve = func(string) ([]netip.Addr, error) { return slices.Clone(ans), nil }
		ep, err := wgEndpoint("hub.example.com:51820")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ep.String())
	}
	if got[0] != got[1] || got[0] != "192.0.2.10:51820" {
		t.Fatalf("picked %q", got)
	}
}

// AG16, AG17: a changed path sets the endpoint again at that check and the
// next; each restored item is its own event.
func TestEnsureCoexistRelearnTwice(t *testing.T) {
	var dev *wgtypes.Device
	_, cfgs := fakeWG(t, &dev, true, nil)
	f := fakeCoexist(t, t.TempDir())
	tn, key := testTunnel(t)
	if err := tunnelUp(tn, key); err != nil {
		t.Fatal(err)
	}
	relearns := func() int {
		n := 0
		for _, c := range *cfgs {
			if len(c.Peers) == 1 && c.Peers[0].UpdateOnly {
				n++
			}
		}
		return n
	}
	a := testAgent(&tn, key)
	f.vpn(t, "192.0.2.1") // a VPN came up
	n := relearns()
	for _, want := range []int{1, 2, 2} {
		a.ensureCoexist(tn)
		if relearns()-n != want {
			t.Fatalf("relearns %d, want %d", relearns()-n, want)
		}
	}
	f.rules["-4"] = ""
	a.ensureCoexist(tn)
	if ev := a.pendingEvents(); len(ev) != 2 || !strings.Contains(ev[0], "policy rule 42") || !strings.Contains(ev[1], "policy rule 43") {
		t.Fatalf("events %q", ev)
	}
}
