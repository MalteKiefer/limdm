package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestWGFix4Config: the pool lies inside one private range (Y4), the
// console only opt in needs the console listener reached directly through
// the tunnel (Y1).
func TestWGFix4Config(t *testing.T) {
	for pool, ok := range map[string]bool{"10.88.0.0/16": true, "172.16.0.0/12": true, "192.168.200.0/24": true, "10.0.0.0/8": true,
		"100.64.0.0/16": false, "8.8.0.0/16": false, "172.32.0.0/16": false, "172.0.0.0/8": false, "192.168.0.0/31": false} {
		setWGEnv(t, map[string]string{"LIMDM_WG_ENDPOINT": "vpn.example:51820", "LIMDM_WG_POOL": pool})
		if _, err := wgConfigFromEnv(); (err == nil) != ok {
			t.Errorf("pool %s: %v", pool, err)
		}
	}
	c := WGConfig{Endpoint: "vpn:1", Hub: netip.MustParseAddr("10.88.0.1"), ConsoleOnly: true}
	for listen, ok := range map[string]bool{":8443": true, "0.0.0.0:8443": true, "10.88.0.1:8443": true, "127.0.0.1:8080": false, "192.0.2.4:8443": false} {
		if err := wgConsoleCheck(c, listen, nil); (err == nil) != ok {
			t.Errorf("console listener %s: %v", listen, err)
		}
	}
	if err := wgConsoleCheck(c, ":8443", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}); err == nil || !strings.Contains(err.Error(), "LIMDM_TRUSTED_PROXIES") {
		t.Fatalf("console only behind a trusted proxy: %v", err)
	}
	c.ConsoleOnly = false
	if err := wgConsoleCheck(c, "127.0.0.1:8080", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}); err != nil {
		t.Fatal(err)
	}
}

// TestWGFix4Hub: the start refuses a pool that overlaps another interface's
// network (Y4); the console has no host exemption, a proxy upstream on the
// hub address is outside the tunnel (Y1); revocations hold when the filter
// fails (Y8); the state records the interface, wgOff that cannot clean up
// stops the start, LIMDM_WG_FORCE without need is refused (Y7); a hub start
// next to a live instance without the hub is refused, such an instance
// stops its agent API when the hub is on (Y5); one reconciler at a time (Y9);
// console access for a disabled account is a 403 (Y10); records replaced by
// a newer enrollment of the same machine are not counted (Y12).
func TestWGFix4Hub(t *testing.T) {
	ctx := context.Background()
	s, f := wgTestServer(t, nil)
	db := s.db

	// Y4: the pool on another interface of the host
	wgHostNets = func() (map[string][]netip.Prefix, error) {
		return map[string][]netip.Prefix{"limdmhub0": {netip.MustParsePrefix("10.88.0.0/16")}, "limdm0": {netip.MustParsePrefix("10.88.0.9/32")},
			"eth0": {netip.MustParsePrefix("10.88.5.0/24")}}, nil
	}
	if err := s.startWG(ctx); err == nil || !strings.Contains(err.Error(), "eth0") || len(f.ops) != 0 {
		t.Fatalf("pool on a LAN of the host: %v %v", err, f.ops)
	}
	wgHostNets = func() (map[string][]netip.Prefix, error) {
		return map[string][]netip.Prefix{"limdmhub0": {netip.MustParsePrefix("10.88.0.0/16")}, "eth0": {netip.MustParsePrefix("192.168.1.0/24")}}, nil
	}
	if _, err := s.checkWGState(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.recordWGState(ctx); err != nil {
		t.Fatal(err)
	}
	var iface string
	db.QueryRow(ctx, `SELECT value->>'iface' FROM settings WHERE key = 'wg_state'`).Scan(&iface)
	if iface != "limdmhub0" {
		t.Fatalf("recorded interface %q", iface)
	}

	// Y1: a reverse proxy on the host whose upstream is the hub address
	var got string
	mark := func(n string) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got = n })
	}
	h := s.wgConsoleFilter(mark("filtered"), mark("unfiltered"))
	r := sock(httptest.NewRequest("GET", "/app/", nil), "10.88.0.1")
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got != "filtered" {
		t.Fatalf("a request from the hub address skipped the console's network lists: %s", got)
	}
	s.wg.cfg.ConsoleOnly = true
	w := httptest.NewRecorder()
	got = ""
	h.ServeHTTP(w, sock(httptest.NewRequest("GET", "/app/", nil), "10.88.0.1"))
	if w.Code != http.StatusForbidden || got != "" {
		t.Fatalf("console only from the hub address: %d %s", w.Code, got)
	}
	s.wg.cfg.ConsoleOnly = false

	// Y10: console access for a disabled account
	db.Exec(ctx, `INSERT INTO console_users(email, role, disabled) VALUES ('off@firma.de', 'admin', true), ('ops@firma.de', 'admin', false)`)
	tx, _ := db.Begin(ctx)
	var ue *userError
	if _, _, err := s.wg.cfg.adminPeer(ctx, tx, s.wg.key, "cli", "off@firma.de", "", ""); !errors.As(err, &ue) || ue.Status != http.StatusForbidden {
		t.Fatalf("disabled account: %v", err)
	}
	tx.Rollback(ctx)
	tx, _ = db.Begin(ctx)
	if _, _, err := s.wg.cfg.adminPeer(ctx, tx, s.wg.key, "cli", "ops@firma.de", "", ""); err != nil {
		t.Fatal(err)
	}
	tx.Commit(ctx)
	if err := s.wgSync(ctx); err != nil {
		t.Fatal(err)
	}
	var peerAddr string
	db.QueryRow(ctx, `SELECT host(address) FROM wg_peers WHERE kind = 'admin' AND revoked_at IS NULL`).Scan(&peerAddr)
	addr := netip.MustParseAddr(peerAddr)
	if _, ok := s.wg.peer(addr); !ok || len(f.kernel) != 1 {
		t.Fatal("admin peer not live")
	}

	// Y9: another instance reconciles: this one leaves the peers alone
	db.Exec(ctx, `UPDATE console_users SET disabled = true WHERE email = 'ops@firma.de'`)
	other, _ := db.Begin(ctx)
	other.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockWGReconcile)
	if err := s.wgReconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var live bool
	db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE kind = 'admin' AND revoked_at IS NULL)`).Scan(&live)
	if !live {
		t.Fatal("reconciled while another instance holds the lock")
	}
	other.Rollback(ctx)

	// Y8: the filter fails at the sync that revokes the peer: it counts
	// at once and leaves the interface anyway
	f.failNft = true
	if err := s.wgSync(ctx); err == nil {
		t.Fatal("sync without nft succeeded")
	}
	f.failNft = false
	if _, ok := s.wg.peer(addr); ok || len(f.kernel) != 0 {
		t.Fatalf("revoked peer still live when the filter failed: kernel %v", f.kernel)
	}

	// Y7: LIMDM_WG_FORCE where nothing needs it
	s.cfg.WG.Force = true
	if _, err := s.checkWGState(ctx); err == nil || !strings.Contains(err.Error(), "one start only") {
		t.Fatalf("idle LIMDM_WG_FORCE: %v", err)
	}
	s.cfg.WG.Force = false
	// a hub off start whose cleanup fails stops; one whose hub was off does nothing
	f.failNft = true
	if err := s.wgOff(wgState{On: true, Iface: "limdmhub0"}); err == nil || !strings.Contains(err.Error(), "drop in") {
		t.Fatalf("failed cleanup: %v", err)
	}
	f.ops = nil
	if err := s.wgOff(wgState{}); err != nil || len(f.ops) != 0 {
		t.Fatalf("hub was off: %v %v", err, f.ops)
	}
	f.failNft = false

	// Y5: an instance without the hub (or of an older version) runs
	db.Exec(ctx, `INSERT INTO server_instances(id, hostname, version) VALUES ('old-1', 'old-host', '0.43.0')`)
	if _, err := s.checkWGState(ctx); err == nil || !strings.Contains(err.Error(), "no WireGuard hub") {
		t.Fatalf("hub on next to an instance without it: %v", err)
	}
	db.Exec(ctx, `DELETE FROM server_instances`)
	plain := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	agent := plain.wgAgentFilter(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if err := plain.wgStrayCheck(ctx); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	agent.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/checkin", nil))
	if !plain.wgStray.Load() || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("instance without the hub while the hub is on: %v %d", plain.wgStray.Load(), w.Code)
	}

	// Y12: a record replaced by a newer enrollment of the same machine is not counted
	db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname, machine_id, enrolled_at) VALUES
		('old', 's1', now() + interval '30 days', 'pc', 'm1', now() - interval '1 day'), ('new', 's2', now() + interval '30 days', 'pc', 'm1', now()),
		('lone', 's3', now() + interval '30 days', 'pc2', '', now())`)
	rec := httptest.NewRecorder()
	s.apiWG(rec, httptest.NewRequest("GET", "/api/v1/wireguard", nil), apiCaller{Role: "admin"})
	var st apiWGState
	if json.Unmarshal(rec.Body.Bytes(), &st); st.Untunneled == nil || *st.Untunneled != 2 { // "new" and "lone"
		t.Fatalf("devices without tunnel: %s", rec.Body)
	}
}

// TestWGFix4Slots: a one use token whose answer got lost: the used slot
// still reaches /ca, /enroll/check and /enroll for 10 minutes and answers
// only the enrollment it made (Y3); an enrollment through the tenant's own
// slot takes no extra share, quarantined slots do not count (Y6).
func TestWGFix4Slots(t *testing.T) {
	ctx := context.Background()
	s, _ := wgTestServer(t, map[string]string{"LIMDM_WG_POOL": "10.88.0.0/26"})
	db := s.db
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	resync := func() {
		t.Helper()
		if err := s.wgSync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	db.Exec(ctx, `INSERT INTO tenants(id, name) VALUES (2, 'b')`)
	admin := session{Email: "root@firma.de", Role: "admin"}
	h := s.AgentHandler()
	call := func(remote, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, sock(httptest.NewRequest(method, path, bytes.NewReader(b)), remote))
		return w
	}

	tok, bundle, err := s.createEnrollToken(ctx, admin, "one", 0, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	resync()
	slot := strings.TrimSuffix(bundle.Slots[0].Address, "/32")
	// the agent signs a new CSR for the same key at each attempt: the
	// repeat is recognised by the public keys, never the CSR bytes
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrOf := func() string {
		der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	req := api.EnrollRequest{Token: tok, CSR: csrOf(), Hostname: "one", WGPublicKey: newWGKey().String()}
	var first, again api.EnrollResponse
	if w := call(slot, "POST", "/api/v1/enroll", req); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &first) != nil {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	resync() // the token is spent, the slot ends
	if p, ok := s.wg.peer(netip.MustParseAddr(slot)); !ok || !p.ending {
		t.Fatal("the used slot is gone or not ending")
	}
	var left time.Duration
	db.QueryRow(ctx, `SELECT extract(epoch FROM revoke_after - now())::int * interval '1 second' FROM wg_peers WHERE kind = 'bootstrap' AND host(address) = $1`, slot).Scan(&left)
	if left < 9*time.Minute || left > 10*time.Minute {
		t.Fatalf("the used slot stays %v", left)
	}
	// the answer got lost: the installer asks again through the same slot
	if w := call(slot, "GET", "/api/v1/ca", nil); w.Code != http.StatusOK {
		t.Fatalf("/ca through the used slot: %d", w.Code)
	}
	if w := call(slot, "POST", "/api/v1/enroll/check", map[string]string{"token": tok}); w.Code != http.StatusNoContent {
		t.Fatalf("/enroll/check through the used slot: %d %s", w.Code, w.Body)
	}
	resigned := req
	if resigned.CSR = csrOf(); resigned.CSR == req.CSR {
		t.Fatal("the CSR was not signed again")
	}
	if w := call(slot, "POST", "/api/v1/enroll", resigned); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &again) != nil || again.DeviceID != first.DeviceID ||
		again.Cert != first.Cert || again.WG == nil || again.WG.Address != first.WG.Address {
		t.Fatalf("enrollment asked again through the used slot: %d %s", w.Code, w.Body)
	}
	var devices int
	db.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&devices)
	if devices != 1 {
		t.Fatalf("%d devices after the repeat", devices)
	}
	// anyone else through it: refused with the slot header
	other := api.EnrollRequest{Token: tok, CSR: newCSR(), WGPublicKey: newWGKey().String()}
	if w := call(slot, "POST", "/api/v1/enroll", other); w.Code != http.StatusForbidden || w.Header().Get(wgSlotHeader) != "refused" {
		t.Fatalf("another enrollment through the used slot: %d %s", w.Code, w.Body)
	}
	if w := call(slot, "POST", "/api/v1/checkin", nil); w.Code != http.StatusForbidden || w.Header().Get(wgSlotHeader) != "refused" {
		t.Fatalf("other routes through the used slot: %d", w.Code)
	}

	// Y6: a share of 3 for a token of 2 uses: enrolling through its slots
	// takes no extra address (the second would be the fourth otherwise),
	// quarantined slots do not count (the next token would be the fifth)
	s.wg.cfg.TenantQuota = 3
	tokB, bundleB, err := s.createEnrollToken(withTenant(ctx, 2), admin, "quota", 0, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	resync()
	reqB := api.EnrollRequest{Token: tokB, CSR: newCSR(), WGPublicKey: newWGKey().String()}
	if w := call(strings.TrimSuffix(bundleB.Slots[0].Address, "/32"), "POST", "/api/v1/enroll", reqB); w.Code != http.StatusOK {
		t.Fatalf("enroll through the tenant's own slot at its share: %d %s", w.Code, w.Body)
	}
	key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	reqC := api.EnrollRequest{Token: tokB, CSR: csrOf(), WGPublicKey: newWGKey().String()}
	if w := call(strings.TrimSuffix(bundleB.Slots[1].Address, "/32"), "POST", "/api/v1/enroll", reqC); w.Code != http.StatusOK {
		t.Fatalf("second enrollment: %d %s", w.Code, w.Body)
	}
	reqC.CSR = csrOf() // re-signed, same keys, through the other slot
	var usesLeft int
	if w := call(strings.TrimSuffix(bundleB.Slots[0].Address, "/32"), "POST", "/api/v1/enroll", reqC); w.Code != http.StatusOK ||
		db.QueryRow(ctx, `SELECT uses_left FROM enroll_tokens WHERE token_hash = $1`, sha(tokB)).Scan(&usesLeft) != nil || usesLeft != 0 {
		t.Fatalf("re-signed repeat through the other slot: %d %s uses %d", w.Code, w.Body, usesLeft)
	}
	if err := s.revokeEnrollToken(ctx, admin, sha(tokB)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.createEnrollToken(withTenant(ctx, 2), admin, "next", 0, 1, 1); err != nil {
		t.Fatalf("quarantined slots counted against the share: %v", err)
	}
}

// TestWGFix4InstallScript: the release check comes before anything is
// written, an enrolled device hands the bundle to limdm-agent enroll
// --bundle instead of refusing it (Y2, Y10), and the script parses.
func TestWGFix4InstallScript(t *testing.T) {
	s := &Server{cfg: Config{PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", AgentListen: "10.88.0.1:8444", ReleaseRepo: "o/r",
		ReleaseKey: strings.Repeat("a", 64), WG: WGConfig{Endpoint: "vpn:1", Hub: netip.MustParseAddr("10.88.0.1"), Pool: netip.MustParsePrefix("10.88.0.0/16")}}}
	var err error
	if s.ca, err = loadOrCreateCA(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.installScript(w, httptest.NewRequest("GET", "/install.sh", nil))
	script := w.Body.String()
	ver := strings.Index(script, `older "$ver" "$WG_MIN"`)
	for _, write := range []string{"cat > /etc/limdm/enroll.conf", "/etc/limdm/enroll-bundle.json", "check_bundle \"$LIMDM_BUNDLE\""} {
		if i := strings.Index(script, write); ver < 0 || i < ver {
			t.Errorf("%q before the version check", write)
		}
	}
	if strings.Contains(script, "this device is enrolled already") || !strings.Contains(script, `limdm-agent enroll --bundle "$bundle_copy" $flags`) {
		t.Fatal("an enrolled device must hand the bundle to limdm-agent enroll --bundle")
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v %s", err, out)
		}
	}
}
