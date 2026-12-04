package agent

import (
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
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// enrollServer is an agent listener on 127.0.0.1 that hands out its CA and
// answers every enrollment with status and body; it counts the enrollments
// and returns the URL and the CA fingerprint.
func enrollServer(t *testing.T, status int, body string, enrolls *atomic.Int32) (string, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.88.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ca" {
			_, _ = w.Write(caPEM)
			return
		}
		enrolls.Add(1)
		if status == http.StatusForbidden { // the test server refuses like the slot check
			w.Header().Set(slotHeader, "refused")
		}
		http.Error(w, body, status)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(caDER)
	return srv.URL, hex.EncodeToString(sum[:])
}

// testBundle: the server address 10.88.0.1 reaches the test server on
// loopback (loopbackTunnel).
func testBundle(t *testing.T, server, fp string, slots int) api.EnrollBundle {
	t.Helper()
	loopbackTunnel(t)
	srv, _ := wgtypes.GeneratePrivateKey()
	b := api.EnrollBundle{Server: strings.Replace(server, "127.0.0.1", "10.88.0.1", 1), Fingerprint: fp, Token: "tok", Bootstrap: api.WGTunnel{ServerPublicKey: srv.PublicKey().String(),
		Endpoint: "192.0.2.1:51820", ServerAddress: "10.88.0.1", AllowedIPs: []string{"10.88.0.1/32"}, Keepalive: 25}}
	for i := range slots {
		k, _ := wgtypes.GeneratePrivateKey()
		b.Slots = append(b.Slots, api.BootstrapSlot{Address: "10.88.255." + string(rune('0'+i%10)) + "/32", PrivateKey: k.String()})
	}
	return b
}

// W6: only the server address goes through the tunnel, as one host.
func TestWGConfigLimits(t *testing.T) {
	tn, key := testTunnel(t)
	if _, err := wgConfig(tn, key); err != nil {
		t.Fatal(err)
	}
	v6 := tn // AG12: the hub's pools are IPv4
	v6.Address, v6.ServerAddress, v6.AllowedIPs = "fd00::5/128", "fd00::1", []string{"fd00::1/128"}
	if _, err := wgConfig(v6, key); err == nil {
		t.Fatal("IPv6 tunnel accepted")
	}
	for name, mod := range map[string]func(*api.WGTunnel){
		"address /24":         func(x *api.WGTunnel) { x.Address = "10.88.0.5/24" },
		"default route":       func(x *api.WGTunnel) { x.AllowedIPs = []string{"0.0.0.0/0"} },
		"pool":                func(x *api.WGTunnel) { x.AllowedIPs = []string{"10.88.0.0/16"} },
		"other host":          func(x *api.WGTunnel) { x.AllowedIPs = []string{"10.88.0.1/32", "192.168.1.1/32"} },
		"no allowed":          func(x *api.WGTunnel) { x.AllowedIPs = nil },
		"no server address":   func(x *api.WGTunnel) { x.ServerAddress = "" },
		"endpoint in tunnel":  func(x *api.WGTunnel) { x.Endpoint = "10.88.0.1:51820" },
		"server address name": func(x *api.WGTunnel) { x.ServerAddress = "hub" },
		"public server": func(x *api.WGTunnel) {
			x.Address, x.ServerAddress, x.AllowedIPs = "8.8.8.9/32", "8.8.8.8", []string{"8.8.8.8/32"}
		},
	} {
		bad := tn
		bad.AllowedIPs = slicesClone(tn.AllowedIPs)
		mod(&bad)
		if _, err := wgConfig(bad, key); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if tunnelServer("https://10.88.0.1:8444", tn) != nil || tunnelServer("https://mdm.example.com:8444", tn) == nil ||
		tunnelServer("https://10.88.0.2:8444", tn) == nil {
		t.Fatal("server URL check")
	}
}

func slicesClone(s []string) []string { return append([]string(nil), s...) }

// W3: a moved literal endpoint and a handshake older than wgStale rebuild.
func TestTunnelCurrentEndpointAndHandshake(t *testing.T) {
	dev := &wgtypes.Device{}
	fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	pub, _ := wgtypes.ParseKey(tn.ServerPublicKey)
	old := wgUpAt
	t.Cleanup(func() { wgUpAt = old })
	wgUpAt = time.Time{}
	peer := wgtypes.Peer{PublicKey: pub, Endpoint: &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 51820}, LastHandshakeTime: time.Now(),
		AllowedIPs: []net.IPNet{{IP: net.ParseIP("10.88.0.1").To4(), Mask: net.CIDRMask(32, 32)}}, PersistentKeepaliveInterval: 25 * time.Second}
	dev = &wgtypes.Device{PrivateKey: key, Peers: []wgtypes.Peer{peer}}
	if !tunnelCurrent(tn, key) {
		t.Fatal("current tunnel rebuilt")
	}
	dev.Peers[0].Endpoint = &net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 51820}
	if tunnelCurrent(tn, key) {
		t.Fatal("moved endpoint kept")
	}
	dev.Peers[0] = peer
	dev.Peers[0].LastHandshakeTime = time.Now().Add(-wgStale - time.Second)
	if tunnelCurrent(tn, key) {
		t.Fatal("stale handshake kept")
	}
	wgUpAt = time.Now() // just built: time for the first handshake
	if !tunnelCurrent(tn, key) {
		t.Fatal("fresh tunnel rebuilt")
	}
	// a name as endpoint: compared after resolving, at the rebuild
	named := tn
	named.Endpoint = "hub.example.com:51820"
	if !tunnelCurrent(named, key) {
		t.Fatal("named endpoint compared literally")
	}
}

// W6: a crash between agent.json and the key rename is completed on start.
func TestLoadWGKeyRecovers(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, true, nil)
	oldK, _ := wgtypes.GeneratePrivateKey()
	newK, _ := wgtypes.GeneratePrivateKey()
	_ = os.WriteFile(wgKeyFile, []byte(oldK.String()+"\n"), 0o600)
	_ = os.WriteFile(wgKeyFile+".new", []byte(newK.String()+"\n"), 0o600)
	if k, err := loadWGKey(""); err != nil || k != oldK {
		t.Fatalf("no public key in agent.json: %v", err)
	}
	if k, err := loadWGKey(newK.PublicKey().String()); err != nil || k != newK {
		t.Fatalf("pending key not taken up: %v", err)
	}
	if k, err := readKeyFile(wgKeyFile); err != nil || k != newK {
		t.Fatal("pending key not renamed")
	}
	other, _ := wgtypes.GeneratePrivateKey()
	if _, err := loadWGKey(other.PublicKey().String()); err == nil || !strings.Contains(err.Error(), "new bundle") {
		t.Fatalf("foreign key used: %v", err)
	}
}

func TestRouteDev(t *testing.T) {
	if got := routeDev("10.88.0.1 dev limdm0 src 10.88.0.5 uid 0\n    cache\n"); got != "limdm0" {
		t.Fatalf("%q", got)
	}
	if got := routeDev("10.88.0.1 via 192.168.1.1 dev tailscale0 table 52 src 100.64.0.2"); got != "tailscale0" {
		t.Fatalf("%q", got)
	}
	if routeDev("RTNETLINK answers: Network is unreachable") != "" {
		t.Fatal("dev from an error")
	}
}

// W3: a tunnel from the server lands in agent.json beside the other keys,
// with the current one as wg_prev, and is applied at once; one that leaves
// the server URL, moves the address or carries more than the server is
// refused with an event each.
func TestSetTunnel(t *testing.T) {
	var dev *wgtypes.Device
	calls, _ := fakeWG(t, &dev, true, nil)
	tn, key := testTunnel(t)
	_ = os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600)
	_ = os.WriteFile(configFile, []byte(`{"server":"https://10.88.0.1:8444","device_id":"d1","future":1}`), 0o600)
	a := &Agent{cfg: Config{Server: "https://10.88.0.1:8444", WG: &tn, WGPublicKey: key.PublicKey().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	same := tn
	a.setTunnel(&same)
	a.setTunnel(nil)
	(&Agent{log: a.log}).setTunnel(&same) // no tunnel of its own: ignored
	if len(*calls) != 0 || len(a.pendingEvents()) != 0 {
		t.Fatalf("calls %q events %q", *calls, a.pendingEvents())
	}
	for name, mod := range map[string]func(*api.WGTunnel){
		"server address": func(x *api.WGTunnel) { x.ServerAddress, x.AllowedIPs = "10.89.0.1", []string{"10.89.0.1/32"} },
		"default route":  func(x *api.WGTunnel) { x.AllowedIPs = []string{"0.0.0.0/0"} },
		"address moved":  func(x *api.WGTunnel) { x.Address = "10.88.0.6/32" },
		"keepalive":      func(x *api.WGTunnel) { x.Keepalive = 70000 },
	} {
		bad := tn
		mod(&bad)
		n := len(a.pendingEvents())
		a.setTunnel(&bad)
		ev := a.pendingEvents()
		if a.tunnel() != &tn || len(*calls) != 0 || len(ev) != n+1 || !strings.Contains(ev[n], "refused") {
			t.Fatalf("%s: tunnel %+v, calls %q, events %q", name, a.tunnel(), *calls, ev)
		}
	}
	if b, _ := os.ReadFile(configFile); strings.Contains(string(b), `"wg"`) {
		t.Fatalf("refused tunnel stored: %s", b)
	}

	moved := tn
	moved.Endpoint = "198.51.100.7:51820"
	a.setTunnel(&moved)
	var c struct {
		Config
		Future int `json:"future"`
	}
	b, _ := os.ReadFile(configFile)
	if json.Unmarshal(b, &c) != nil || c.DeviceID != "d1" || c.Future != 1 || c.WG == nil || c.WG.Endpoint != moved.Endpoint ||
		c.WGPrev == nil || c.WGPrev.Endpoint != tn.Endpoint {
		t.Fatalf("agent.json %s", b)
	}
	if a.tunnel().Endpoint != moved.Endpoint || a.wgPrev == nil || !slices.Contains(*calls, "link add dev limdm0 type wireguard") {
		t.Fatalf("not applied: calls %q", *calls)
	}
}

// W4: random slots, the next after a missing handshake or a refusal, all
// of them; the bootstrap link goes when none works.
func TestEnrollBundleSlots(t *testing.T) {
	var dev *wgtypes.Device
	calls, cfgs := fakeWG(t, &dev, false, nil)
	var enrolls atomic.Int32
	url, fp := enrollServer(t, http.StatusForbidden, "bootstrap slot in use", &enrolls)
	b := testBundle(t, url, fp, 3)
	raw, _ := json.Marshal(b)
	err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false)
	if err == nil || enrolls.Load() != 3 || len(*cfgs) != 3 {
		t.Fatalf("err %v, enrolls %d, configs %d", err, enrolls.Load(), len(*cfgs))
	}
	used := map[wgtypes.Key]bool{}
	for _, c := range *cfgs {
		used[*c.PrivateKey] = true
	}
	if len(used) != 3 || (*calls)[len(*calls)-1] != "route del unreachable 10.88.0.1 metric 4242" {
		t.Fatalf("slots %d, calls %q", len(used), *calls)
	}

	// no handshake anywhere: every slot, then a clear text
	wgHandshake = func(api.WGTunnel) bool { return false }
	*cfgs, enrolls = nil, atomic.Int32{}
	b = testBundle(t, url, fp, 15)
	raw, _ = json.Marshal(b)
	err = EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false)
	if err == nil || !strings.Contains(err.Error(), "no bootstrap slot") || len(*cfgs) != 15 || enrolls.Load() != 0 {
		t.Fatalf("err %v, configs %d", err, len(*cfgs))
	}

	// another refusal (the token) ends at the first slot
	wgHandshake = func(api.WGTunnel) bool { return true }
	*cfgs = nil
	url2, fp2 := enrollServer(t, http.StatusUnauthorized, "invalid token", &enrolls)
	raw, _ = json.Marshal(testBundle(t, url2, fp2, 5))
	if err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false); err == nil || len(*cfgs) != 1 {
		t.Fatalf("err %v, configs %d", err, len(*cfgs))
	}

	// the server URL must be the tunnel's server address
	b = testBundle(t, "https://10.88.0.2:8444", fp, 1)
	raw, _ = json.Marshal(b)
	*cfgs = nil
	if err := EnrollBundle("-", strings.NewReader(string(raw)), false, false, false, false); err == nil || len(*cfgs) != 0 {
		t.Fatalf("bundle outside its tunnel: %v", err)
	}
}

// W6: the bundle file is root's like enroll.conf: tightened when others
// can read it, refused when someone else owns it, kept on failure.
func TestEnrollBundleFile(t *testing.T) {
	var dev *wgtypes.Device
	fakeWG(t, &dev, false, nil)
	old := enrollOwner
	t.Cleanup(func() { enrollOwner = old })
	var enrolls atomic.Int32
	url, fp := enrollServer(t, http.StatusUnauthorized, "invalid token", &enrolls)
	raw, _ := json.Marshal(testBundle(t, url, fp, 1))
	path := filepath.Join(t.TempDir(), "bundle.json")
	_ = os.WriteFile(path, raw, 0o644)
	_ = os.Chmod(path, 0o644)

	enrollOwner = uint32(os.Getuid()) + 1
	if err := EnrollBundle(path, nil, false, false, false, false); err == nil || enrolls.Load() != 0 {
		t.Fatalf("foreign bundle used: %v", err)
	}
	enrollOwner = uint32(os.Getuid())
	if err := EnrollBundle(path, nil, false, false, false, false); err == nil || enrolls.Load() != 1 {
		t.Fatalf("err %v enrolls %d", err, enrolls.Load())
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("bundle %v %v", st, err)
	}
}

// W8: a server with the hub refuses enrollment without a WireGuard key;
// the agent points to the bundle.
func TestEnrollWithoutBundleHint(t *testing.T) {
	var enrolls atomic.Int32
	url, fp := enrollServer(t, http.StatusBadRequest,
		"wg_public_key must be the device's WireGuard public key (base64, 32 bytes): the server runs the WireGuard hub", &enrolls)
	err := Enroll(url, "tok", fp, false, false)
	if err == nil || !strings.Contains(err.Error(), "--bundle") || enrolls.Load() != 1 {
		t.Fatalf("%v", err)
	}
	if slotRefused(err) || slotRefused(&enrollHTTPError{code: http.StatusConflict}) || !slotRefused(&enrollHTTPError{code: http.StatusForbidden, slot: true}) {
		t.Fatal("slot refusal")
	}
}

// W6: tunnel traffic never goes through a proxy, a declared one included.
func TestTunnelDirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	oldP := declaredProxy.Load()
	t.Cleanup(func() { declaredProxy.Store(oldP); tunnelDirect.Store(false) })
	declaredProxy.Store(&api.Proxy{HTTP: "http://127.0.0.1:1", HTTPS: "http://127.0.0.1:1"})
	tunnelDirect.Store(true)
	st := newSwapTransport(nil)
	var hit atomic.Bool
	st.direct.Store(&http.Transport{Proxy: func(*http.Request) (*neturl.URL, error) { hit.Store(true); return nil, nil }})
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := st.RoundTrip(req)
	if err != nil || !hit.Load() {
		t.Fatalf("%v, direct %v", err, hit.Load())
	}
	_ = resp.Body.Close()
}

// A symlink in place of the bundle is refused, whoever owns its target.
func TestEnrollBundleSymlink(t *testing.T) {
	old := enrollOwner
	t.Cleanup(func() { enrollOwner = old })
	enrollOwner = uint32(os.Getuid())
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	_ = os.WriteFile(target, []byte("{}"), 0o644)
	_ = os.Chmod(target, 0o644) // past the umask
	link := filepath.Join(dir, "bundle.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := EnrollBundle(link, nil, false, false, false, false); err == nil {
		t.Fatal("symlinked bundle accepted")
	}
	if st, _ := os.Stat(target); st.Mode().Perm() != 0o644 {
		t.Fatalf("link target changed: %v", st.Mode())
	}
}
