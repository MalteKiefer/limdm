package agent

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// fakeEgressBackend makes outbound deny live in backend.
func fakeEgressBackend(t *testing.T, backend string) {
	t.Helper()
	old := egressBackend
	t.Cleanup(func() { egressBackend = old })
	egressBackend = func() string { return backend }
}

// Z1: under ufw outbound deny a bundle enrollment opens UDP to the bundle
// endpoint and TCP to the hub (only what ufw lacks), and a failed one
// closes exactly those again.
func TestEnrollEgressUFW(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	enrollTemp(t)
	fakeEgressBackend(t, "ufw")
	var enrolls atomic.Int32
	srv, fp := enrollServer(t, http.StatusUnauthorized, "invalid token", &enrolls)
	b := testBundle(t, srv, fp, 1)
	u, _ := url.Parse(b.Server)
	hub := "ufw allow out to 10.88.0.1 port " + u.Port() + " proto tcp"
	calls := fwStubs(t, `"ufw show added") echo 'Added user rules'; echo '`+hub+`';;`, "ufw")
	raw, _ := json.Marshal(b)
	if err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false); err == nil {
		t.Fatal("refused token enrolled")
	}
	c := calls()
	if !strings.Contains(c, "ufw allow out to 192.0.2.1 port 51820 proto udp") || !strings.Contains(c, "ufw delete allow out to 192.0.2.1 port 51820 proto udp") {
		t.Fatalf("bundle endpoint not opened and closed:\n%s", c)
	}
	if strings.Count(c, "10.88.0.1") != 0 {
		t.Fatalf("the hub rule ufw already had was touched:\n%s", c)
	}
	if _, err := os.Stat(enrollEgressFile()); err == nil {
		t.Fatal("record stays after a failed enrollment")
	}
}

// Z1: after a successful enrollment the rules stay until the service's
// firewall sync: not while an enrollment holds wg.lock, not without a
// tunnel (fresh record), and a rule the policy now wants stays in ufw.
func TestClearEnrollEgress(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	calls := fwStubs(t, "", "ufw")
	ep := fwRule{Out: true, To: "192.0.2.1", Port: "51820/udp"}
	hub := fwRule{Out: true, To: "10.88.0.1", Port: "8444/tcp"}
	rec, _ := json.Marshal(enrollEgress{Backend: "ufw", Rules: []fwRule{ep, hub}})
	_ = os.WriteFile(enrollEgressFile(), rec, 0o600)
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), state: State{FirewallRules: []fwRule{hub}}}

	a.clearEnrollEgress() // the old service, no tunnel yet
	if calls() != "" {
		t.Fatalf("closed before the service has the tunnel:\n%s", calls())
	}
	tn, _ := testTunnel(t)
	a.cfg.WG = &tn
	unlock, err := wgLock(syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	a.clearEnrollEgress() // an enrollment runs
	unlock()
	if calls() != "" {
		t.Fatalf("closed during an enrollment:\n%s", calls())
	}
	a.clearEnrollEgress()
	if c := calls(); !strings.Contains(c, "ufw delete allow out to 192.0.2.1 port 51820 proto udp") || strings.Contains(c, "10.88.0.1") {
		t.Fatalf("calls:\n%s", c)
	}
	if _, err := os.Stat(enrollEgressFile()); err == nil {
		t.Fatal("record stays")
	}
}

// Z1: LiMDM's nft table (Alpine, Void) gets marked rules, removed by their
// mark whatever their handles are now.
func TestEnrollEgressNft(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	fakeEgressBackend(t, "nft")
	var scripts []string
	wgNft = func(s string) error { scripts = append(scripts, s); return nil }
	fwStubs(t, `"nft -a list chain inet limdm output") printf '%s\n' 'table inet limdm {' 'chain output {'`+
		` '  ip daddr 192.0.2.1 udp dport 51820 accept comment "limdm-enroll" # handle 12'`+
		` '  ip daddr 10.9.9.9 tcp dport 443 accept # handle 4' '}' '}';;`, "nft")
	closeEgress := openEnrollEgress("https://10.88.0.1:8444", "192.0.2.1:51820")
	got := strings.Join(scripts, "")
	for _, want := range []string{`insert rule inet limdm output ip daddr 192.0.2.1 udp dport 51820 accept comment "limdm-enroll"`,
		`insert rule inet limdm output ip daddr 10.88.0.1 tcp dport 8444 accept comment "limdm-enroll"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	scripts = nil
	closeEgress()
	if len(scripts) != 1 || scripts[0] != "delete rule inet limdm output handle 12\n" {
		t.Fatalf("close: %q", scripts)
	}
}

// Z3: every address of the endpoint name gets its own wait for a slot;
// once one answered, later slots use only that one. The pending keys are
// dated to the last request.
func TestEnrollBundleEndpointAddrs(t *testing.T) {
	var dev *wgtypes.Device
	_, cfgs := fakeWG(t, &dev, false, nil)
	enrollTemp(t)
	oldR, oldD := wgResolve, wgHasDefault
	t.Cleanup(func() { wgResolve, wgHasDefault = oldR, oldD })
	wgResolve = func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}, nil
	}
	wgHasDefault = func(bool) bool { return true }
	wgHandshake = func(api.WGTunnel) bool { // the IPv4 path, tried first (AG14: fixed order), is broken
		return (*cfgs)[len(*cfgs)-1].Peers[0].Endpoint.String() == "[2001:db8::1]:51820"
	}
	var enrolls atomic.Int32
	srv, fp := enrollServer(t, http.StatusForbidden, "bootstrap slot used", &enrolls)
	b := testBundle(t, srv, fp, 3)
	b.Bootstrap.Endpoint = "hub.example:51820"
	raw, _ := json.Marshal(b)
	if err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false); err == nil {
		t.Fatal("used slots enrolled")
	}
	var eps []string
	for _, c := range *cfgs {
		eps = append(eps, c.Peers[0].Endpoint.String())
	}
	if strings.Join(eps, " ") != "192.0.2.1:51820 [2001:db8::1]:51820 [2001:db8::1]:51820 [2001:db8::1]:51820" || enrolls.Load() != 3 {
		t.Fatalf("endpoints %q, %d requests", eps, enrolls.Load())
	}

	old := time.Now().Add(-9 * time.Minute)
	for _, p := range []string{wgKeyFile + ".new", pendingKeyFile()} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ = json.Marshal(b)
	_ = EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false)
	for _, p := range []string{wgKeyFile + ".new", pendingKeyFile()} {
		if st, err := os.Stat(p); err != nil || time.Since(st.ModTime()) > time.Minute {
			t.Fatalf("%s not dated to the last request", filepath.Base(p))
		}
	}
}

// Z5: a server address local on this host (the agent on the hub host)
// counts as routed; the device's own address in a LAN is an event.
func TestTunnelOnHubHost(t *testing.T) {
	old := wgRouteDev
	t.Cleanup(func() { wgRouteDev = old })
	for dev, ok := range map[string]bool{"limdm0": true, "lo": true, "eth0": false, "": false} {
		wgRouteDev = func(string) string { return dev }
		if wgRouteOK("10.88.0.1") != ok {
			t.Errorf("route via %q: %v", dev, !ok)
		}
	}

	var d *wgtypes.Device
	fakeWG(t, &d, true, nil)
	oldNets := wgLANNets
	t.Cleanup(func() { wgLANNets = oldNets })
	wgLANNets = func() map[string][]netip.Prefix {
		return map[string][]netip.Prefix{"eth0": {netip.MustParsePrefix("10.88.0.0/29")}}
	}
	tn, key := testTunnel(t) // 10.88.0.5 in eth0's net, the server address too
	tn.ServerAddress, tn.AllowedIPs = "10.88.1.1", []string{"10.88.1.1/32"}
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.1.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.ensureTunnel()
	ev := strings.Join(a.pendingEvents(), "\n")
	if !strings.Contains(ev, "tunnel address 10.88.0.5 lies in the network 10.88.0.0/29 on eth0") || strings.Contains(ev, "server address") {
		t.Fatalf("events %q", ev)
	}
}

// Z7: a tunnel without a handshake is not given up while outbound deny
// still waits for its endpoint; the wait counts from the egress sync.
func TestFallbackWaitsForEgress(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	oldAt := wgEgressAt
	t.Cleanup(func() { wgEgressAt = oldAt })
	fwStubs(t, `"ufw status") echo 'Status: active';;`, "ufw")
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{"server":"https://10.88.0.1:8444","device_id":"d1"}`), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian"}}
	a.ensureTunnel()
	dev.Peers[0].LastHandshakeTime = time.Now()
	a.ensureTunnel()
	moved := tn
	moved.Endpoint = "198.51.100.7:51820"
	a.setTunnel(&moved)
	dead := func() {
		wgUpAt = time.Now().Add(-wgStale - time.Second)
		wgSeen = wgUpAt.Add(-time.Minute)
		dev.Peers[0].LastHandshakeTime = time.Time{}
	}
	dead()
	a.ensureTunnel()
	if a.tunnel().Endpoint != moved.Endpoint {
		t.Fatal("fell back before outbound deny let the endpoint out")
	}
	a.pol.Firewall = api.Firewall{Enforce: true, Outbound: &api.FirewallOutbound{Policy: "deny"}}
	a.syncTunnelEgress()
	if a.egressWait || time.Since(wgEgressAt) > time.Minute {
		t.Fatal("egress sync not recorded")
	}
	dead()
	a.ensureTunnel()
	if a.tunnel().Endpoint != moved.Endpoint {
		t.Fatal("fell back right after the egress sync")
	}
	wgEgressAt = time.Now().Add(-wgStale - time.Second)
	dead()
	a.ensureTunnel()
	if a.tunnel().Endpoint != tn.Endpoint {
		t.Fatal("no fallback wgStale after the egress sync")
	}
}

// Z11: run's takeup of an identity removes enroll.conf and the bundle it
// names (token and bootstrap keys).
func TestRemoveEnrollConfig(t *testing.T) {
	old := enrollOwner
	t.Cleanup(func() { enrollOwner = old })
	enrollOwner = uint32(os.Getuid())
	dir := t.TempDir()
	bundle, conf := filepath.Join(dir, "enroll-bundle.json"), filepath.Join(dir, "enroll.conf")
	_ = os.WriteFile(bundle, []byte("{}"), 0o600)
	_ = os.WriteFile(conf, []byte("bundle = "+bundle+"\n"), 0o600)
	RemoveEnrollConfig(conf)
	for _, p := range []string{bundle, conf} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s stays", filepath.Base(p))
		}
	}
}
