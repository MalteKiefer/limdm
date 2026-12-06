package agent

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// csrKey is the public key of a CSR (PEM) in DER.
func csrKey(t *testing.T, csrPEM string) string {
	t.Helper()
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(csr.PublicKey)
	return string(der)
}

// Y3: a one use token (one slot) whose answer gets lost. The same slot is
// tried once more at once; when that answer is lost too, the next run (the
// enroll.conf service retrying) sends the stored WireGuard and CSR key
// again, so the server repeats its answer. Once enrolled nothing pending
// stays; keys older than pendingMaxAge are replaced.
func TestEnrollOneUseLostAnswer(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	dir := enrollTemp(t)
	ca := newTestCA(t)
	hub, _ := wgtypes.GeneratePrivateKey()
	var mu sync.Mutex
	var reqs []api.EnrollRequest
	lose := 3
	url := ca.tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/api/v1/ca" {
			_, _ = w.Write(ca.pem)
			return
		}
		var er api.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&er)
		if reqs = append(reqs, er); len(reqs) <= lose {
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(api.EnrollResponse{DeviceID: "dev1", Cert: ca.sign(t, er.CSR, "dev1"), WG: &api.WGTunnel{
			Address: "10.88.0.7/32", ServerPublicKey: hub.PublicKey().String(), Endpoint: "192.0.2.1:51820", ServerAddress: "10.88.0.1",
			AllowedIPs: []string{"10.88.0.1/32"}, Keepalive: 25}})
	})
	b := testBundle(t, url, ca.fp, 1)
	b.Bootstrap.ServerPublicKey = hub.PublicKey().String()
	raw, _ := json.Marshal(b)
	path := filepath.Join(dir, "bundle.json")
	write := func() { _ = os.WriteFile(path, raw, 0o600) }

	write()
	if err := EnrollBundle(path, nil, false, false, false, false); err == nil || len(reqs) != 2 {
		t.Fatalf("lost twice: %v, %d requests (same slot not retried once)", err, len(reqs))
	}
	if _, err := os.Stat(pendingKeyFile()); err != nil {
		t.Fatal("pending identity key not kept for the retry")
	}
	lose = 2 // the service's next try gets the repeated answer
	if err := EnrollBundle(path, nil, false, false, false, false); err != nil {
		t.Fatal(err)
	}
	for _, r := range reqs[1:] {
		if r.WGPublicKey != reqs[0].WGPublicKey || csrKey(t, r.CSR) != csrKey(t, reqs[0].CSR) {
			t.Fatal("a retry sent other keys: the server cannot repeat its answer")
		}
	}
	for _, p := range []string{pendingKeyFile(), wgKeyFile + ".new", identityFile + ".new"} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stays", p)
		}
	}

	// old pending keys are not used again
	reqs, lose = nil, 2
	_ = os.Remove(configFile)
	_ = os.Remove(identityFile)
	write()
	_ = EnrollBundle(path, nil, false, false, false, false) // lost twice: keys stay pending
	old := time.Now().Add(-pendingMaxAge - time.Minute)
	for _, p := range []string{pendingKeyFile(), wgKeyFile + ".new"} {
		_ = os.Chtimes(p, old, old)
	}
	lose = 0
	write()
	if err := EnrollBundle(path, nil, false, false, false, false); err != nil {
		t.Fatal(err)
	}
	if last := reqs[len(reqs)-1]; last.WGPublicKey == reqs[0].WGPublicKey || csrKey(t, last.CSR) == csrKey(t, reqs[0].CSR) {
		t.Fatal("expired pending keys used again")
	}
}

// Y2: a bundle of the server the device is enrolled with (its ca.crt) on a
// device without tunnel needs no release; with a tunnel, or another
// server's bundle, the release is needed as before.
func TestBundleReenrollSameServer(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	enrollTemp(t)
	ca := newTestCA(t)
	_ = os.WriteFile(caFile, ca.pem, 0o644)
	_ = os.WriteFile(identityFile, []byte("enrolled"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{"server":"https://mdm.example.com:8444","device_id":"d1"}`), 0o600)
	upper := strings.ToUpper(ca.fp[:2]) + ":" + ca.fp[2:]
	if err := checkBundleReenroll(upper, false); err != nil {
		t.Fatalf("same server, no tunnel: %v", err)
	}
	other := newTestCA(t)
	if checkBundleReenroll(other.fp, false) == nil {
		t.Fatal("another server's bundle without release")
	}
	tn, _ := testTunnel(t)
	wg, _ := json.Marshal(Config{Server: "https://10.88.0.1:8444", DeviceID: "d1", WG: &tn})
	_ = os.WriteFile(configFile, wg, 0o600)
	if checkBundleReenroll(ca.fp, false) == nil {
		t.Fatal("device with a tunnel without release")
	}
}

// Y15: errors after agent.json was written are warnings: the device is
// enrolled, its tunnel stays, the agent takes the certificate up on start.
func TestEnrollAfterCommitWarns(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	enrollTemp(t)
	ca := newTestCA(t)
	hub, _ := wgtypes.GeneratePrivateKey()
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
	// device.pem cannot be replaced: a directory that is not empty (on a
	// device of the same server without tunnel: no release needed)
	_ = os.MkdirAll(filepath.Join(identityFile, "x"), 0o700)
	_ = os.WriteFile(caFile, ca.pem, 0o644)
	_ = os.WriteFile(configFile, []byte(`{"device_id":"d0"}`), 0o600)
	b := testBundle(t, url, ca.fp, 1)
	b.Bootstrap.ServerPublicKey = hub.PublicKey().String()
	raw, _ := json.Marshal(b)
	if err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false); err != nil {
		t.Fatalf("failure after the commit: %v", err) // and the tunnel taken down
	}
	if _, err := os.Stat(identityFile + ".new"); err != nil {
		t.Fatal("pending certificate lost")
	}

	// TakeUpIdentity: a first enrollment that stopped before the rename
	_ = os.RemoveAll(identityFile)
	if !TakeUpIdentity() || !Enrolled() || pemLeaf(must(os.ReadFile(identityFile))).Subject.CommonName != "dev1" {
		t.Fatal("pending certificate of agent.json not taken up")
	}
	if TakeUpIdentity() {
		t.Fatal("taken up twice")
	}
}

// Y15: a refused tunnel and its time are kept in agent.json, so a restart
// does not apply the wrong push again.
func TestRefusedTunnelStored(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{"server":"https://10.88.0.1:8444","device_id":"d1"}`), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.ensureTunnel()
	dev.Peers[0].LastHandshakeTime = time.Now()
	a.ensureTunnel()
	moved := tn
	moved.Endpoint = "198.51.100.7:51820"
	a.setTunnel(&moved)
	a.syncTunnelEgress() // Z7: the main loop's turn; until then no fallback
	wgUpAt = time.Now().Add(-wgStale - time.Second)
	wgSeen = wgUpAt.Add(-time.Minute)
	dev.Peers[0].LastHandshakeTime = time.Time{}
	a.ensureTunnel()
	var c Config
	if json.Unmarshal(must(os.ReadFile(configFile)), &c) != nil || c.WGRefused == nil || c.WGRefused.Endpoint != moved.Endpoint ||
		time.Since(c.WGRefusedAt) > time.Minute || c.WG.Endpoint != tn.Endpoint {
		t.Fatalf("refused tunnel not stored: %+v", c)
	}
	// after a restart (New takes the fields over) the push is still refused
	b := &Agent{cfg: c, log: a.log, wgRefused: c.WGRefused, wgRefusedAt: c.WGRefusedAt}
	b.setTunnel(&moved)
	if b.tunnel().Endpoint != tn.Endpoint {
		t.Fatal("refused tunnel taken again after a restart")
	}
}

// Y13: outbound deny allows the endpoints of the current tunnel and of the
// one it falls back to; a changed tunnel wakes the main loop for it.
func TestTunnelEgress(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	old := tunnelDirect.Load()
	t.Cleanup(func() { tunnelDirect.Store(old) })
	tunnelDirect.Store(true)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{}`), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), kick: make(chan struct{}, 1)}
	moved := tn
	moved.Endpoint = "198.51.100.7:51820"
	a.setTunnel(&moved)
	select {
	case <-a.kick:
	default:
		t.Fatal("main loop not woken")
	}
	if !a.egressDirty.Load() {
		t.Fatal("egress not marked")
	}
	rules, err := a.serverEgress()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []fwRule{{Out: true, To: "198.51.100.7", Port: "51820/udp"}, {Out: true, To: "192.0.2.1", Port: "51820/udp"},
		{Out: true, To: "10.88.0.1", Port: "8444/tcp"}} {
		if !slices.Contains(rules, want) {
			t.Errorf("missing %+v in %+v", want, rules)
		}
	}
	a.syncTunnelEgress() // no outbound deny declared: nothing to do, the mark is gone
	if a.egressDirty.Load() {
		t.Fatal("mark stays")
	}
}

// Y14: the tunnel filter also covers forwarded and DNATed traffic.
func TestTunnelFilterPrerouting(t *testing.T) {
	if !strings.Contains(wgFilterRules, "type filter hook prerouting priority -150;") || strings.Contains(wgFilterRules, "hook input") {
		t.Fatalf("filter %q", wgFilterRules)
	}
}

// Y4: the server's tunnel address inside a network of another interface
// is an event.
func TestLANCollision(t *testing.T) {
	old := wgLANNets
	t.Cleanup(func() { wgLANNets = old })
	wgLANNets = func() map[string][]netip.Prefix {
		return map[string][]netip.Prefix{"eth0": {netip.MustParsePrefix("192.168.1.0/24")}, "wlan0": {netip.MustParsePrefix("10.88.0.0/16")}}
	}
	if got := lanCollision("10.88.0.1"); got != "10.88.0.0/16 on wlan0" {
		t.Fatalf("collision %q", got)
	}
	if got := lanCollision("10.99.0.1"); got != "" {
		t.Fatalf("no collision expected: %q", got)
	}
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	a := &Agent{cfg: Config{WG: &tn, WGPublicKey: key.PublicKey().String()}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.ensureTunnel()
	if ev := strings.Join(a.pendingEvents(), "\n"); !strings.Contains(ev, "10.88.0.0/16 on wlan0") {
		t.Fatalf("no event: %q", ev)
	}
}
