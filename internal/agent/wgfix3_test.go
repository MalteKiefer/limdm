package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// loopbackTunnel lets requests to the hub address 10.88.0.1 reach a test
// server on loopback.
func loopbackTunnel(t *testing.T) {
	t.Helper()
	old := dialAddr
	t.Cleanup(func() { dialAddr = old })
	dialAddr = func(a string) string { return strings.Replace(a, "10.88.0.1:", "127.0.0.1:", 1) }
}

// testCA is a device CA with an agent listener certificate for 127.0.0.1
// and 10.88.0.1.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
	fp   string
	tls  tls.Certificate
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.88.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, cert, &leafKey.PublicKey, key)
	sum := sha256.Sum256(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), fp: hex.EncodeToString(sum[:]),
		tls: tls.Certificate{Certificate: [][]byte{leafDER, der}, PrivateKey: leafKey}}
}

// sign issues the device certificate for a CSR (PEM) with CN id.
func (ca *testCA) sign(t *testing.T, csrPEM, id string) string {
	t.Helper()
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: id},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// tlsServer serves h over TLS with the CA's listener certificate (HTTP/1.1,
// so a handler can drop the connection) and returns its URL inside the
// tunnel (10.88.0.1, see loopbackTunnel).
func (ca *testCA) tlsServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	loopbackTunnel(t)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.tls}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "10.88.0.1", 1)
}

// enrollTemp points the enrollment files into a temporary directory.
func enrollTemp(t *testing.T) string {
	t.Helper()
	oldID, oldCA, oldOwner := identityFile, caFile, enrollOwner
	t.Cleanup(func() { identityFile, caFile, enrollOwner = oldID, oldCA, oldOwner })
	dir := filepath.Dir(configFile) // fakeWG's directory
	identityFile, caFile = filepath.Join(dir, "device.pem"), filepath.Join(dir, "ca.crt")
	enrollOwner = uint32(os.Getuid())
	return dir
}

// X19, X23, X24: a bundle enrollment end to end. The first slot is refused
// by the slot check already at /ca, the second loses its answer on the
// network and enrolls on its retry through the same slot (Y3): with the
// same CSR and WireGuard key as the lost one, so the server can repeat its
// answer. agent.json, device.pem and
// wg.key belong together, nothing pending stays, the bundle file is gone
// and limdm0 runs with the device key.
func TestEnrollBundleSuccess(t *testing.T) {
	var dev *wgtypes.Device
	calls, cfgs := fakeWG(t, &dev, false, nil)
	dir := enrollTemp(t)
	ca := newTestCA(t)
	hub, _ := wgtypes.GeneratePrivateKey()
	var mu sync.Mutex
	var cas int
	var reqs []api.EnrollRequest
	url := ca.tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/api/v1/ca" {
			if cas++; cas == 1 {
				w.Header().Set(slotHeader, "refused")
				http.Error(w, "bootstrap slot used", http.StatusForbidden)
				return
			}
			_, _ = w.Write(ca.pem)
			return
		}
		var er api.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&er)
		if reqs = append(reqs, er); len(reqs) == 1 { // the answer gets lost
			c, _, _ := w.(http.Hijacker).Hijack()
			_ = c.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(api.EnrollResponse{DeviceID: "dev1", Cert: ca.sign(t, er.CSR, "dev1"), WG: &api.WGTunnel{
			Address: "10.88.0.7/32", ServerPublicKey: hub.PublicKey().String(), Endpoint: "192.0.2.1:51820", ServerAddress: "10.88.0.1",
			AllowedIPs: []string{"10.88.0.1/32"}, Keepalive: 25}})
	})
	b := testBundle(t, url, ca.fp, 3)
	b.Bootstrap.ServerPublicKey = hub.PublicKey().String()
	raw, _ := json.Marshal(b)
	path := filepath.Join(dir, "bundle.json")
	_ = os.WriteFile(path, raw, 0o600)

	if err := EnrollBundle(path, nil, true, false, false, false); err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 2 || reqs[0].CSR != reqs[1].CSR || reqs[0].WGPublicKey == "" || reqs[0].WGPublicKey != reqs[1].WGPublicKey {
		t.Fatalf("retry with other keys: %d requests", len(reqs))
	}
	var c Config
	cb, _ := os.ReadFile(configFile)
	key, kerr := readKeyFile(wgKeyFile)
	if json.Unmarshal(cb, &c) != nil || kerr != nil || c.DeviceID != "dev1" || !c.AllowScripts || c.WG == nil || c.WG.Address != "10.88.0.7/32" ||
		c.WGPublicKey != key.PublicKey().String() || c.WGPublicKey != reqs[1].WGPublicKey || c.WGPrev != nil {
		t.Fatalf("agent.json %s, key %v", cb, kerr)
	}
	if leaf := pemLeaf(must(os.ReadFile(identityFile))); leaf == nil || leaf.Subject.CommonName != "dev1" {
		t.Fatal("device.pem")
	}
	for _, p := range []string{identityFile + ".new", wgKeyFile + ".new", path} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stays", p)
		}
	}
	if string(must(os.ReadFile(caFile))) != string(ca.pem) || tunnelDirect.Load() {
		t.Fatal("ca.crt or direct mode")
	}
	if last := (*cfgs)[len(*cfgs)-1]; len(*cfgs) != 3 || *last.PrivateKey != key || last.Peers[0].Endpoint.String() != "192.0.2.1:51820" {
		t.Fatalf("%d configs, the last not the device's", len(*cfgs))
	}
	if !slices.Contains(*calls, "address add 10.88.0.7/32 dev limdm0") {
		t.Fatalf("calls %q", *calls)
	}
}

func must(b []byte, _ error) []byte { return b }

// X23, X24: only the slot check's refusal moves on; another 403 or 409 (TPM,
// a key in use) ends at the first slot, at /ca as well as at /enroll. A
// plain enrollment refused at /ca with the WireGuard hint points to the
// bundle.
func TestEnrollSlotRefusalOnlyByHeader(t *testing.T) {
	var dev *wgtypes.Device
	_, cfgs := fakeWG(t, &dev, false, nil)
	enrollTemp(t)
	ca := newTestCA(t)
	for _, c := range []struct {
		path   string
		status int
	}{{"/api/v1/ca", http.StatusForbidden}, {"/api/v1/enroll", http.StatusForbidden}, {"/api/v1/enroll", http.StatusConflict}} {
		url := ca.tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == c.path {
				http.Error(w, "TPM attestation required", c.status)
				return
			}
			_, _ = w.Write(ca.pem)
		})
		*cfgs = nil
		raw, _ := json.Marshal(testBundle(t, url, ca.fp, 4))
		if err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false); err == nil || len(*cfgs) != 1 {
			t.Errorf("%s %d: err %v, %d slots", c.path, c.status, err, len(*cfgs))
		}
	}
	url := ca.tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "wg_public_key must be the device's WireGuard public key", http.StatusBadRequest)
	})
	if err := Enroll(url, "tok", ca.fp, false, false); err == nil || !strings.Contains(err.Error(), "--bundle") {
		t.Fatalf("no bundle hint: %v", err)
	}
	if !slotRefused(&net.OpError{Op: "read", Err: syscall.ECONNRESET}) || !slotRefused(io.ErrUnexpectedEOF) || slotRefused(errors.New("CA fingerprint mismatch")) {
		t.Fatal("network errors")
	}
}

// X30: device.pem.new is taken up when it belongs to agent.json, else left.
func TestTakeUpIdentity(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	enrollTemp(t)
	ca := newTestCA(t)
	_, csr, err := newCSR()
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(identityFile, []byte("old"), 0o600)
	_ = os.WriteFile(identityFile+".new", []byte(ca.sign(t, csr, "dev2")), 0o600)
	if err := takeUpIdentity("dev1"); err != nil || string(must(os.ReadFile(identityFile))) != "old" {
		t.Fatalf("foreign pending certificate taken: %v", err)
	}
	if err := takeUpIdentity("dev2"); err != nil || pemLeaf(must(os.ReadFile(identityFile))).Subject.CommonName != "dev2" {
		t.Fatalf("pending certificate not taken up: %v", err)
	}
}

// X3: a pushed tunnel without a handshake within wgStale falls back to the
// last working one with an event and is not taken again for a while; when
// the old one dies too, the pushed one gets its chance; its handshake
// commits it.
func TestTunnelFallback(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{"server":"https://10.88.0.1:8444","device_id":"d1"}`), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	stored := func() Config {
		var c Config
		_ = json.Unmarshal(must(os.ReadFile(configFile)), &c)
		return c
	}
	dead := func() { // built wgStale ago, no handshake since
		wgUpAt = time.Now().Add(-wgStale - time.Second)
		wgSeen = wgUpAt.Add(-time.Minute)
		dev.Peers[0].LastHandshakeTime = time.Time{}
	}
	a.ensureTunnel()
	dev.Peers[0].LastHandshakeTime = time.Now()
	a.ensureTunnel()

	moved := tn
	moved.Endpoint = "198.51.100.7:51820"
	a.setTunnel(&moved)
	a.syncTunnelEgress() // Z7: the main loop's turn; until then no fallback
	if c := stored(); c.WG == nil || c.WG.Endpoint != moved.Endpoint || c.WGPrev == nil || c.WGPrev.Endpoint != tn.Endpoint {
		t.Fatalf("not stored with its fallback: %+v", c)
	}
	dead()
	a.ensureTunnel()
	ev := strings.Join(a.pendingEvents(), "\n")
	if c := stored(); a.tunnel().Endpoint != tn.Endpoint || c.WG.Endpoint != tn.Endpoint || c.WGPrev != nil ||
		dev.Peers[0].Endpoint.String() != tn.Endpoint || !strings.Contains(ev, "back to the last working tunnel") {
		t.Fatalf("no fallback: %+v, events %q", c, ev)
	}
	n := dev.Peers[0].Endpoint.String()
	a.setTunnel(&moved) // the server sends it again: not now
	if a.tunnel().Endpoint != tn.Endpoint || dev.Peers[0].Endpoint.String() != n {
		t.Fatal("refused tunnel taken again at once")
	}

	a.syncTunnelEgress()
	dead()
	a.ensureTunnel()
	if c := stored(); a.tunnel().Endpoint != moved.Endpoint || c.WGPrev == nil || dev.Peers[0].Endpoint.String() != moved.Endpoint {
		t.Fatalf("refused tunnel not tried when the old one died: %+v", c)
	}
	dev.Peers[0].LastHandshakeTime = time.Now()
	a.ensureTunnel()
	if c := stored(); c.WG.Endpoint != moved.Endpoint || c.WGPrev != nil || a.wgPrev != nil {
		t.Fatalf("not committed after its handshake: %+v", c)
	}
}

// X12: a limdm0 the agent did not set up (a hub on this host, an admin's
// tunnel) is never deleted.
func TestForeignLinkKept(t *testing.T) {
	other, _ := wgtypes.GeneratePrivateKey()
	peer, _ := wgtypes.GeneratePrivateKey()
	dev := &wgtypes.Device{PrivateKey: other, PublicKey: other.PublicKey(), Peers: []wgtypes.Peer{{PublicKey: peer.PublicKey()}}}
	calls, _ := fakeWG(t, &dev, false, nil)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	if err := tunnelUp(tn, key); err == nil || !strings.Contains(err.Error(), "not the agent's") {
		t.Fatalf("foreign link: %v", err)
	}
	// the agent's own links: unconfigured, its key, the hub as the one peer
	hub, _ := wgtypes.ParseKey(tn.ServerPublicKey)
	for _, d := range []*wgtypes.Device{{}, {PrivateKey: key, PublicKey: key.PublicKey()}, {PrivateKey: other, Peers: []wgtypes.Peer{{PublicKey: hub}}}} {
		if !wgOurs(d, tn.ServerPublicKey) {
			t.Errorf("own link %+v refused", d)
		}
	}
	if err := removeTunnel(); err != nil || slices.Contains(*calls, "link del dev limdm0") || dev == nil {
		t.Fatalf("foreign link deleted: %v %q", err, *calls)
	}
}

// X13: the tunnel address is a private address near the server's.
func TestTunnelAddr(t *testing.T) {
	tn, _ := testTunnel(t)
	for addr, ok := range map[string]bool{
		"10.88.0.5/32": true, "10.200.1.1/32": true, "10.88.0.1/32": false, "10.88.0.5/24": false, "192.168.1.1/32": false,
		"8.8.8.8/32": false, "127.0.0.2/32": false, "169.254.1.1/32": false, "224.0.0.1/32": false, "0.0.0.0/32": false,
		"fd00::5/128": false, "::ffff:10.88.0.5/128": false,
	} {
		x := tn
		x.Address = addr
		if _, err := tunnelAddr(x); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// AG12: the server address is a private IPv4 address, else rule 43
	// would pin a public address ahead of every VPN
	for _, x := range []api.WGTunnel{{Address: "fd00::5/128", ServerAddress: "fd00::1"}, {Address: "10.0.0.5/32", ServerAddress: "8.8.8.8"},
		{Address: "100.64.0.5/32", ServerAddress: "100.64.0.1"}} {
		if _, err := tunnelAddr(x); err == nil {
			t.Errorf("server %s accepted", x.ServerAddress)
		}
	}
}

// X14: limdm0 gets its inbound filter (only answers come in) with the
// tunnel and again when the table went missing; removal takes it away.
func TestTunnelFilter(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	var scripts []string
	has := false
	wgNft = func(s string) error { scripts = append(scripts, s); return nil }
	wgNftHas = func() bool { return has }
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	a := &Agent{cfg: Config{WG: &tn, WGPublicKey: key.PublicKey().String()}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.ensureTunnel()
	if len(scripts) != 1 || !strings.Contains(scripts[0], `iifname "limdm0" ct state established,related accept`) ||
		!strings.Contains(scripts[0], `iifname "limdm0" drop`) || !strings.HasPrefix(scripts[0], "table inet limdm_tunnel\ndelete table inet limdm_tunnel\n") {
		t.Fatalf("scripts %q", scripts)
	}
	has = true
	a.ensureTunnel() // current, table there
	if len(scripts) != 1 {
		t.Fatalf("reloaded: %q", scripts)
	}
	has = false // nftables restarted
	a.ensureTunnel()
	if len(scripts) != 2 {
		t.Fatal("missing table not restored")
	}
	has = true
	_ = removeTunnel()
	if len(scripts) != 3 || strings.Contains(scripts[2], "chain") {
		t.Fatalf("not removed: %q", scripts)
	}
}

// X16: setTunnel waits for no running "enroll --bundle"; enroll.conf
// cannot name standard input.
func TestSetTunnelLockAndBundleStdin(t *testing.T) {
	var dev *wgtypes.Device
	calls, _ := fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{}`), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	unlock, err := wgLock(syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	moved := tn
	moved.Endpoint = "198.51.100.7:51820"
	a.setTunnel(&moved)
	unlock()
	if a.tunnel() != &tn || len(*calls) != 0 || string(must(os.ReadFile(configFile))) != "{}" {
		t.Fatalf("changed under a running enrollment: %q", *calls)
	}

	old := enrollOwner
	t.Cleanup(func() { enrollOwner = old })
	enrollOwner = uint32(os.Getuid())
	conf := filepath.Join(t.TempDir(), "enroll.conf")
	_ = os.WriteFile(conf, []byte("bundle=-\n"), 0o600)
	if err := EnrollFromConfig(conf, false); err == nil || !strings.Contains(err.Error(), "bundle=-") {
		t.Fatalf("%v", err)
	}
	if err := EnrollBundle("-", nil, false, false, false, false); err == nil {
		t.Fatal("no input accepted")
	}
}

// X17: an endpoint name uses the family with a default route first and
// the next address after a tunnel without a handshake.
func TestWGEndpoint(t *testing.T) {
	oldR, oldD, oldT := wgResolve, wgHasDefault, wgEPTry
	t.Cleanup(func() { wgResolve, wgHasDefault, wgEPTry = oldR, oldD, oldT })
	wgResolve = func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")}, nil
	}
	wgHasDefault = func(v6 bool) bool { return v6 } // an IPv6 only network
	wgEPTry = 0
	if ep, err := wgEndpoint("hub.example.com:51820"); err != nil || ep.String() != "[2001:db8::10]:51820" {
		t.Fatalf("%v %v", ep, err)
	}
	wgEPTry++
	if ep, _ := wgEndpoint("hub.example.com:51820"); ep.String() != "192.0.2.10:51820" {
		t.Fatalf("next address: %v", ep)
	}
	if ep, err := wgEndpoint("[::ffff:192.0.2.1]:51820"); err != nil || ep.String() != "192.0.2.1:51820" {
		t.Fatalf("literal: %v %v", ep, err)
	}
	if _, err := wgEndpoint("hub.example.com:0"); err == nil {
		t.Fatal("port 0")
	}
}

// X19: a poll answer with a tunnel reaches setTunnel.
func TestPollTakesTunnel(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{}`), 0o600)
	moved := tn
	moved.Endpoint = "198.51.100.7:51820"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(api.PollResponse{WG: &moved})
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	a := &Agent{cfg: Config{Server: "http://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		client: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, addr)
		}}}}
	if _, err := a.pollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.tunnel().Endpoint != moved.Endpoint {
		t.Fatal("tunnel of the poll answer not taken")
	}
}
