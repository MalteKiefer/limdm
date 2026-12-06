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
	for _, k := range []string{"LIMDM_WG_ENDPOINT", "LIMDM_WG_LISTEN_PORT", "LIMDM_WG_POOL", "LIMDM_WG_INTERFACE", "LIMDM_WG_REQUIRED", "LIMDM_WG_CONSOLE_ONLY"} {
		t.Setenv(k, env[k])
	}
}

// The hub is off without an endpoint; every setting is checked at start.
func TestWGConfig(t *testing.T) {
	setWGEnv(t, nil)
	c, err := wgConfigFromEnv()
	if err != nil || c.on() || c.Port != 51820 || c.Iface != "limdmhub0" || c.Hub != netip.MustParseAddr("10.88.0.1") {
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
		{"LIMDM_WG_REQUIRED": "true"},                                            // without the hub
		{"LIMDM_WG_ENDPOINT": "vpn.example:51820", "LIMDM_WG_REQUIRED": "false"}, // implied by the hub
		{"LIMDM_WG_CONSOLE_ONLY": "true"},                                        // without the hub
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
	link, configure, state, nft := wgLink, wgConfigure, wgLinkState, nftRun
	t.Cleanup(func() { wgLink, wgConfigure, wgLinkState, nftRun = link, configure, state, nft })
	wgLink = func(iface string, a netip.Prefix, _ int) error {
		links = append(links, iface+" "+a.String())
		return nil
	}
	wgConfigure = func(_ string, c wgtypes.Config) error { confs = append(confs, c); return nil }
	wgLinkState = func(string, netip.Prefix, int) wgLinkStatus { return linkOK }
	nftRun = func(string) error { return nil }

	s := &Server{db: db, cmdKey: testCmdKey, ca: ca, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", AgentListen: ":8444", CADir: caDir, WG: wgc}}
	s.rt.Store(&runtimeState{set: Settings{}})
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(caDir, wgKeyFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("hub key file: %v %v", fi, err)
	}
	if len(links) != 1 || links[0] != "limdmhub0 10.88.0.1/24" || len(confs) != 1 || !confs[0].ReplacePeers || confs[0].PrivateKey == nil {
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

	// ff ends the grace periods (retire answer, enroll answer) at once
	ff := func() {
		t.Helper()
		if _, err := db.Exec(ctx, `UPDATE wg_peers SET revoke_after = now() - interval '1 second' WHERE revoke_after > now()`); err != nil {
			t.Fatal(err)
		}
	}

	admin := session{Email: "admin@firma.de", Role: "admin"}
	token, bundle, err := s.createEnrollToken(ctx, admin, "wg", 0, 2, 1)
	if err != nil || bundle == nil {
		t.Fatal(bundle, err)
	}
	hubPub := s.wg.key.PublicKey().String()
	if bundle.Token != token || bundle.Server != "https://10.88.0.1:8444" || bundle.Fingerprint != ca.Fingerprint() || bundle.Bootstrap.Address != "" ||
		bundle.Bootstrap.ServerPublicKey != hubPub || bundle.Bootstrap.Endpoint != "vpn.example:51820" || len(bundle.Bootstrap.AllowedIPs) != 1 ||
		bundle.Bootstrap.AllowedIPs[0] != "10.88.0.1/32" || len(bundle.Slots) != 2 || bundle.Slots[0].Address != "10.88.0.2/32" || bundle.Slots[1].Address != "10.88.0.3/32" {
		t.Fatalf("bundle: %+v", bundle)
	}
	var stored []string
	rows, _ := db.Query(ctx, `SELECT public_key FROM wg_peers WHERE kind='bootstrap' ORDER BY id`)
	for rows.Next() {
		var k string
		rows.Scan(&k)
		stored = append(stored, k)
	}
	for i, sl := range bundle.Slots {
		if bk, err := wgtypes.ParseKey(sl.PrivateKey); err != nil || stored[i] != bk.PublicKey().String() {
			t.Fatal("the server must store the bootstrap public keys only", err)
		}
	}
	sync()

	h := s.AgentHandler()
	call := func(remote, method, path string, body any, leaf *x509.Certificate) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := sock(httptest.NewRequest(method, path, strings.NewReader(string(b))), remote)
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

	// a bootstrap address reaches the enrollment routes only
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
	if code != http.StatusOK || respA.WG == nil || respA.WG.Address != "10.88.0.4/32" || respA.WG.ServerAddress != "10.88.0.1" ||
		len(respA.WG.AllowedIPs) != 1 || respA.WG.AllowedIPs[0] != "10.88.0.1/32" || respA.WG.Keepalive != 25 || respA.WG.ServerPublicKey != hubPub {
		t.Fatalf("enroll A: %d %+v", code, respA.WG)
	}
	sync()
	// the slot A came through is used: the next installer takes another one
	if _, _, code := enroll("10.88.0.2", newKey()); code != http.StatusForbidden {
		t.Fatalf("enroll through a used slot: %d", code)
	}
	respB, leafB, code := enroll("10.88.0.3", newKey())
	if code != http.StatusOK || respB.WG.Address != "10.88.0.5/32" {
		t.Fatalf("enroll B: %d %+v", code, respB.WG)
	}
	// the token is used up: its slots go once the enroll answers are out
	sync()
	if b := live("bootstrap"); len(b) != 2 {
		t.Fatalf("bootstrap slots in their grace: %v", b)
	}
	ff()
	sync()
	if b := live("bootstrap"); len(b) != 0 {
		t.Fatalf("bootstrap slots of a used up token: %v", b)
	}
	last := confs[len(confs)-1]
	removed := 0
	for _, p := range last.Peers {
		if p.Remove {
			removed++
		}
	}
	if last.ReplacePeers || removed != 2 {
		t.Fatalf("sync after enrollment: %+v", last)
	}

	// a device address needs exactly that device's certificate
	if w := call("10.88.0.4", "GET", "/api/v1/ca", nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("device address without certificate: %d", w.Code)
	}
	if w := call("10.88.0.4", "GET", "/api/v1/ca", nil, leafA); w.Code != http.StatusOK {
		t.Fatalf("device A with its certificate: %d", w.Code)
	}
	if w := call("10.88.0.5", "GET", "/api/v1/ca", nil, leafA); w.Code != http.StatusForbidden {
		t.Fatalf("device A's certificate from B's address: %d", w.Code)
	}
	if w := call("10.88.0.5", "GET", "/api/v1/ca", nil, leafB); w.Code != http.StatusOK {
		t.Fatalf("device B with its certificate: %d", w.Code)
	}
	// agents only through the tunnel: outside the pool (loopback too) an
	// enrollment route points to the bundle; the hub address (the host)
	// never reaches the enrollment routes (Z4)
	for remote, want := range map[string]int{"192.0.2.1": http.StatusBadRequest, "127.0.0.1": http.StatusBadRequest, "10.88.0.1": http.StatusForbidden, "10.88.0.2": http.StatusForbidden} {
		if w := call(remote, "GET", "/api/v1/ca", nil, nil); w.Code != want {
			t.Fatalf("%s: %d, want %d", remote, w.Code, want)
		}
	}
	if w := call("192.0.2.1", "POST", "/api/v1/enroll", struct{}{}, nil); !strings.Contains(w.Body.String(), "wg_public_key") {
		t.Fatalf("enrollment outside the tunnel: %d %s", w.Code, w.Body)
	}

	// a retired device keeps its peer for the 410, then loses it
	if err := s.retireDevice(ctx, admin.Email, respA.DeviceID); err != nil {
		t.Fatal(err)
	}
	sync()
	if d := live("device"); len(d) != 2 {
		t.Fatalf("device peers right after retiring A: %v", d)
	}
	if w := call("10.88.0.4", "POST", "/api/v1/poll", struct{}{}, leafA); w.Code != http.StatusGone {
		t.Fatalf("retired A's poll: %d", w.Code)
	}
	if w := call("10.88.0.4", "POST", "/api/v1/enroll", struct{}{}, leafA); w.Code != http.StatusForbidden {
		t.Fatalf("retired A enrolling through its old tunnel: %d", w.Code)
	}
	var due bool
	db.QueryRow(ctx, `SELECT revoke_after < now() + interval '3 minutes' FROM wg_peers WHERE device_id=$1 AND revoked_at IS NULL`, respA.DeviceID).Scan(&due)
	if !due {
		t.Fatal("the delivered 410 must end the peer within minutes")
	}
	ff()
	sync()
	if d := live("device"); len(d) != 1 || d[0] != "10.88.0.5" {
		t.Fatalf("device peers after A's 410: %v", d)
	}

	// revoked addresses wait before they are handed out again
	token, bundle, err = s.createEnrollToken(ctx, admin, "again", 0, 1, 1)
	if err != nil || len(bundle.Slots) != 1 || bundle.Slots[0].Address != "10.88.0.6/32" {
		t.Fatalf("address of a revoked peer reused at once: %+v %v", bundle, err)
	}
	sync()
	respA2, _, code := enroll("10.88.0.6", newKey())
	if code != http.StatusOK || respA2.WG.Address != "10.88.0.7/32" {
		t.Fatalf("enroll A again: %d %+v", code, respA2.WG)
	}

	// retiring B ends its peer after the grace
	if err := s.retireDevice(ctx, admin.Email, respB.DeviceID); err != nil {
		t.Fatal(err)
	}
	sync()
	ff()
	sync()
	if d := live("device"); len(d) != 1 || d[0] != "10.88.0.7" {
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
	// the console stays public by default; devices never reach it
	pass := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	console := s.wgConsoleFilter(pass, pass)
	for remote, want := range map[string]int{adminAddr[0]: http.StatusOK, "10.88.0.7": http.StatusForbidden, "192.0.2.1": http.StatusOK, "127.0.0.1": http.StatusOK} {
		r := sock(httptest.NewRequest("GET", "/app/", nil), remote)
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
	// the command line never revokes a device's tunnel (X30: retire the device)
	var idA string
	db.QueryRow(ctx, `SELECT id FROM wg_peers WHERE kind='device' AND revoked_at IS NULL`).Scan(&idA)
	if _, err := WGAdmin(ctx, dsn, "revoke", idA); err == nil || !strings.Contains(err.Error(), "retire") {
		t.Fatalf("device peer revoked on the command line: %v", err)
	}
	var adds, revokes int
	db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='wg.peer.add'), count(*) FILTER (WHERE action='wg.peer.revoke') FROM audit_log`).Scan(&adds, &revokes)
	// added: 2 slots (one entry), A, B, 1 slot, A again, admin; revoked: 2 slots, A, the slot, B, admin
	if adds != 6 || revokes != 6 {
		t.Fatalf("audit: %d adds, %d revokes", adds, revokes)
	}
}
