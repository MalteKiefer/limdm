package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

func setWGEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for _, k := range []string{"LIMDM_WG_ENDPOINT", "LIMDM_WG_LISTEN_PORT", "LIMDM_WG_POOL", "LIMDM_WG_INTERFACE", "LIMDM_WG_REQUIRED"} {
		t.Setenv(k, env[k])
	}
}

// The hub is off without an endpoint; every setting is checked at start.
func TestWGConfig(t *testing.T) {
	setWGEnv(t, nil)
	c, err := wgConfigFromEnv()
	if err != nil || c.on() || c.Port != 51820 || c.Iface != "limdm0" || c.Hub != netip.MustParseAddr("10.88.0.1") {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for _, bad := range []map[string]string{
		{"LIMDM_WG_ENDPOINT": "vpn.example"},
		{"LIMDM_WG_ENDPOINT": "vpn.example:0"},
		{"LIMDM_WG_POOL": "fd00::/64"},
		{"LIMDM_WG_POOL": "10.88.0.0/31"},
		{"LIMDM_WG_POOL": "10.88.0.1/16"},
		{"LIMDM_WG_LISTEN_PORT": "70000"},
		{"LIMDM_WG_INTERFACE": "lim dm"},
		{"LIMDM_WG_REQUIRED": "yes please"},
		{"LIMDM_WG_REQUIRED": "true"}, // without the hub
	} {
		setWGEnv(t, bad)
		if _, err := wgConfigFromEnv(); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// TestWGHub: bootstrap peers come with tokens and reach only enrollment,
// devices get their /32 at enrollment and are bound to their certificate,
// admins reach only the console, and peers end with their device, token or
// account.
func TestWGHub(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db := resetDB(t, dsn)
	caDir := t.TempDir()
	ca, err := loadOrCreateCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	setWGEnv(t, map[string]string{"LIMDM_WG_ENDPOINT": "vpn.example:51820", "LIMDM_WG_POOL": "10.88.0.0/24", "LIMDM_WG_REQUIRED": "true"})
	t.Setenv("LIMDM_CA_DIR", caDir)
	wgc, err := wgConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	var links []string
	var confs []wgtypes.Config
	link, configure := wgLink, wgConfigure
	t.Cleanup(func() { wgLink, wgConfigure = link, configure })
	wgLink = func(iface string, a netip.Prefix) error { links = append(links, iface+" "+a.String()); return nil }
	wgConfigure = func(_ string, c wgtypes.Config) error { confs = append(confs, c); return nil }

	s := &Server{db: db, cmdKey: testCmdKey, ca: ca, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", AgentListen: ":8444", CADir: caDir, WG: wgc}}
	s.rt.Store(&runtimeState{set: Settings{}})
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(caDir, wgKeyFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("hub key file: %v %v", fi, err)
	}
	if len(links) != 1 || links[0] != "limdm0 10.88.0.1/24" || len(confs) != 1 || !confs[0].ReplacePeers || confs[0].PrivateKey == nil {
		t.Fatalf("start: %v %+v", links, confs)
	}
	sync := func() {
		t.Helper()
		if err := s.wgSync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	live := func(kind string) (addrs []string) {
		t.Helper()
		rows, _ := db.Query(ctx, `SELECT host(address) FROM wg_peers WHERE kind=$1 AND revoked_at IS NULL ORDER BY id`, kind)
		for rows.Next() {
			var a string
			rows.Scan(&a)
			addrs = append(addrs, a)
		}
		return addrs
	}

	admin := session{Email: "admin@firma.de", Role: "admin"}
	token, bundle, err := s.createEnrollToken(ctx, admin, "wg", 0, 2, 1)
	if err != nil || bundle == nil {
		t.Fatal(bundle, err)
	}
	hubPub := s.wg.key.PublicKey().String()
	if bundle.Token != token || bundle.Server != "https://10.88.0.1:8444" || bundle.Fingerprint != ca.Fingerprint() ||
		bundle.Bootstrap.Address != "10.88.0.2/32" || bundle.Bootstrap.ServerPublicKey != hubPub || bundle.Bootstrap.Endpoint != "vpn.example:51820" {
		t.Fatalf("bundle: %+v", bundle)
	}
	if k, err := wgtypes.ParseKey(bundle.BootstrapKey); err != nil || k.PublicKey().String() == "" {
		t.Fatal("bootstrap key", err)
	}
	var stored string
	db.QueryRow(ctx, `SELECT public_key FROM wg_peers WHERE kind='bootstrap'`).Scan(&stored)
	if bk, _ := wgtypes.ParseKey(bundle.BootstrapKey); stored != bk.PublicKey().String() {
		t.Fatal("the server must store the bootstrap public key only")
	}
	sync()

	h := s.AgentHandler()
	call := func(remote, method, path string, body any, leaf *x509.Certificate) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, strings.NewReader(string(b)))
		r.RemoteAddr = remote + ":40000"
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	enroll := func(remote, pub string) (api.EnrollResponse, *x509.Certificate, int) {
		t.Helper()
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		w := call(remote, "POST", "/api/v1/enroll", api.EnrollRequest{Token: token, CSR: csr, Hostname: "h", WGPublicKey: pub}, nil)
		var resp api.EnrollResponse
		json.Unmarshal(w.Body.Bytes(), &resp)
		if w.Code != http.StatusOK {
			return resp, nil, w.Code
		}
		blk, _ := pem.Decode([]byte(resp.Cert))
		leaf, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return resp, leaf, w.Code
	}
	newKey := func() string {
		k, _ := wgtypes.GeneratePrivateKey()
		return k.PublicKey().String()
	}

	// the bootstrap address reaches the enrollment routes only
	if w := call("10.88.0.2", "POST", "/api/v1/checkin", struct{}{}, nil); w.Code != http.StatusForbidden {
		t.Fatalf("bootstrap check in: %d", w.Code)
	}
	if w := call("10.88.0.2", "GET", "/api/v1/ca", nil, nil); w.Code != http.StatusOK {
		t.Fatalf("bootstrap CA: %d", w.Code)
	}
	for _, pub := range []string{"", "bm90IGEga2V5", hubPub} {
		if _, _, code := enroll("10.88.0.2", pub); code != http.StatusBadRequest {
			t.Fatalf("enroll with WireGuard key %q: %d", pub, code)
		}
	}
	keyA := newKey()
	respA, leafA, code := enroll("10.88.0.2", keyA)
	if code != http.StatusOK || respA.WG == nil || respA.WG.Address != "10.88.0.3/32" || respA.WG.ServerAddress != "10.88.0.1" ||
		len(respA.WG.AllowedIPs) != 1 || respA.WG.AllowedIPs[0] != "10.88.0.1/32" || respA.WG.Keepalive != 25 || respA.WG.ServerPublicKey != hubPub {
		t.Fatalf("enroll A: %d %+v", code, respA.WG)
	}
	respB, leafB, code := enroll("10.88.0.2", newKey())
	if code != http.StatusOK || respB.WG.Address != "10.88.0.4/32" {
		t.Fatalf("enroll B: %d %+v", code, respB.WG)
	}
	// the token is used up: its bootstrap peer goes, the devices' peers are on the interface
	sync()
	if b := live("bootstrap"); len(b) != 0 {
		t.Fatalf("bootstrap peer of a used up token: %v", b)
	}
	last := confs[len(confs)-1]
	removed, added := 0, 0
	for _, p := range last.Peers {
		if p.Remove {
			removed++
		} else if len(p.AllowedIPs) == 1 && (p.AllowedIPs[0].String() == "10.88.0.3/32" || p.AllowedIPs[0].String() == "10.88.0.4/32") {
			added++
		}
	}
	if last.ReplacePeers || removed != 1 || added != 2 {
		t.Fatalf("sync after enrollment: %+v", last)
	}

	// a device address needs exactly that device's certificate
	if w := call("10.88.0.3", "GET", "/api/v1/ca", nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("device address without certificate: %d", w.Code)
	}
	if w := call("10.88.0.3", "GET", "/api/v1/ca", nil, leafA); w.Code != http.StatusOK {
		t.Fatalf("device A with its certificate: %d", w.Code)
	}
	if w := call("10.88.0.4", "GET", "/api/v1/ca", nil, leafA); w.Code != http.StatusForbidden {
		t.Fatalf("device A's certificate from B's address: %d", w.Code)
	}
	if w := call("10.88.0.4", "GET", "/api/v1/ca", nil, leafB); w.Code != http.StatusOK {
		t.Fatalf("device B with its certificate: %d", w.Code)
	}
	// LIMDM_WG_REQUIRED: outside the pool only the host itself; a revoked address nothing
	for remote, want := range map[string]int{"192.0.2.1": http.StatusForbidden, "127.0.0.1": http.StatusOK, "10.88.0.1": http.StatusOK, "10.88.0.2": http.StatusForbidden} {
		if w := call(remote, "GET", "/api/v1/ca", nil, nil); w.Code != want {
			t.Fatalf("%s: %d, want %d", remote, w.Code, want)
		}
	}

	// a device enrolled again (reinstall) gets a new peer; revoked addresses are free again
	if err := s.retireDevice(ctx, admin.Email, respA.DeviceID); err != nil {
		t.Fatal(err)
	}
	token, bundle, err = s.createEnrollToken(ctx, admin, "again", 0, 1, 1)
	if err != nil || bundle.Bootstrap.Address != "10.88.0.2/32" {
		t.Fatalf("address of a revoked peer not reused: %+v %v", bundle, err)
	}
	sync()
	respA2, _, code := enroll("10.88.0.2", newKey())
	if code != http.StatusOK || respA2.WG.Address != "10.88.0.3/32" {
		t.Fatalf("enroll A again: %d %+v", code, respA2.WG)
	}
	var liveA, revokedA int
	db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE revoked_at IS NULL AND device_id=$2), count(*) FILTER (WHERE revoked_at IS NOT NULL AND device_id=$1)
		FROM wg_peers`, respA.DeviceID, respA2.DeviceID).Scan(&liveA, &revokedA)
	if liveA != 1 || revokedA != 1 {
		t.Fatalf("peers of A after enrolling again: live %d revoked %d", liveA, revokedA)
	}

	// retiring a device ends its peer
	if err := s.retireDevice(ctx, admin.Email, respB.DeviceID); err != nil {
		t.Fatal(err)
	}
	sync()
	if d := live("device"); len(d) != 1 || d[0] != "10.88.0.3" {
		t.Fatalf("device peers after retiring B: %v", d)
	}

	// break glass admin access
	if _, err := db.Exec(ctx, `INSERT INTO console_users(email, role) VALUES ('ops@firma.de', 'admin')`); err != nil {
		t.Fatal(err)
	}
	if _, err := WGAdmin(ctx, dsn, "add", "nobody@firma.de"); err == nil {
		t.Fatal("admin peer for an unknown account")
	}
	conf, err := WGAdmin(ctx, dsn, "add", "ops@firma.de")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PrivateKey = ", "PublicKey = " + hubPub, "Endpoint = vpn.example:51820", "AllowedIPs = 10.88.0.1/32", "PersistentKeepalive = 25"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("admin config lacks %q:\n%s", want, conf)
		}
	}
	if list, err := WGAdmin(ctx, dsn, "list", ""); err != nil || !strings.Contains(list, "ops@firma.de") {
		t.Fatalf("list: %q %v", list, err)
	}
	sync()
	adminAddr := live("admin")
	if len(adminAddr) != 1 {
		t.Fatalf("admin peers: %v", adminAddr)
	}
	if w := call(adminAddr[0], "GET", "/api/v1/ca", nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("admin peer on the agent listener: %d", w.Code)
	}
	console := s.wgConsoleFilter(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for remote, want := range map[string]int{adminAddr[0]: http.StatusOK, "10.88.0.3": http.StatusForbidden, "192.0.2.1": http.StatusForbidden, "127.0.0.1": http.StatusOK} {
		r := httptest.NewRequest("GET", "/app/", nil)
		r.RemoteAddr = remote + ":40000"
		w := httptest.NewRecorder()
		console.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("console from %s: %d, want %d", remote, w.Code, want)
		}
	}
	// disabling the account ends its console access
	if _, err := db.Exec(ctx, `UPDATE console_users SET disabled=true WHERE email='ops@firma.de'`); err != nil {
		t.Fatal(err)
	}
	sync()
	if a := live("admin"); len(a) != 0 {
		t.Fatalf("admin peer of a disabled account: %v", a)
	}
	// the command line revokes any peer by id
	var idA string
	db.QueryRow(ctx, `SELECT id FROM wg_peers WHERE kind='device' AND revoked_at IS NULL`).Scan(&idA)
	if _, err := WGAdmin(ctx, dsn, "revoke", idA); err != nil {
		t.Fatal(err)
	}
	if _, err := WGAdmin(ctx, dsn, "revoke", idA); err == nil {
		t.Fatal("revoked twice")
	}
	var adds, revokes int
	db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='wg.peer.add'), count(*) FILTER (WHERE action='wg.peer.revoke') FROM audit_log`).Scan(&adds, &revokes)
	// peers: 2 bootstrap, A, B, A again, admin; revoked: both bootstrap, A retired, B, admin, A again by id
	if adds != 6 || revokes != 6 {
		t.Fatalf("audit: %d adds, %d revokes", adds, revokes)
	}
}
