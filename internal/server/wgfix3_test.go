package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// sock gives a test request the socket addresses the WireGuard checks read
// (ConnContext, http.LocalAddrContextKey): pool addresses arrive at the hub
// address 10.88.0.1, loopback at loopback, others at a public address.
func sock(r *http.Request, remote string) *http.Request {
	r.RemoteAddr = net.JoinHostPort(remote, "40000")
	local := "203.0.113.1"
	switch {
	case strings.HasPrefix(remote, "10.88."):
		local = "10.88.0.1"
	case strings.HasPrefix(remote, "127."):
		local = "127.0.0.1"
	}
	ctx := context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP(local), Port: 8444})
	ctx = context.WithValue(ctx, rawRemoteKey{}, &net.TCPAddr{IP: net.ParseIP(remote), Port: 40000})
	return r.WithContext(ctx)
}

func newCSR() string {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func newWGKey() wgtypes.Key {
	k, _ := wgtypes.GeneratePrivateKey()
	return k.PublicKey()
}

// TestWGFix3Config: hub interface limdmhub0 (never the agent's limdm0),
// MTU, force, the agent listener on the hub address by default (X12, X29),
// no proxy range inside the pool (X1).
func TestWGFix3Config(t *testing.T) {
	setWGEnv(t, map[string]string{"LIMDM_WG_INTERFACE": "limdm0", "LIMDM_WG_ENDPOINT": "vpn.example:51820"})
	if _, err := wgConfigFromEnv(); err == nil {
		t.Fatal("the agent's interface name accepted for the hub")
	}
	for _, bad := range []string{"..", "."} {
		setWGEnv(t, map[string]string{"LIMDM_WG_INTERFACE": bad})
		if _, err := wgConfigFromEnv(); err == nil {
			t.Fatalf("interface %q accepted", bad)
		}
	}
	setWGEnv(t, map[string]string{"LIMDM_WG_ENDPOINT": "vpn.example:51820"})
	t.Setenv("LIMDM_WG_MTU", "1380")
	t.Setenv("LIMDM_WG_FORCE", "true")
	c, err := wgConfigFromEnv()
	if err != nil || c.Iface != "limdmhub0" || c.MTU != 1380 || !c.Force {
		t.Fatalf("%+v %v", c, err)
	}
	t.Setenv("LIMDM_WG_MTU", "100")
	if _, err := wgConfigFromEnv(); err == nil {
		t.Fatal("MTU 100 accepted")
	}
	t.Setenv("LIMDM_WG_MTU", "")
	for listen, want := range map[string]string{"": "10.88.0.1:8444", ":8444": ":8444", "0.0.0.0:9444": "0.0.0.0:9444", "10.88.0.1:8444": "10.88.0.1:8444", "192.0.2.7:8444": "", "localhost:8444": ""} {
		got, err := wgListenCheck(c, listen, listen != "")
		if want == "" && err == nil || want != "" && (err != nil || got != want) {
			t.Errorf("listen %q: %q %v", listen, got, err)
		}
	}

	base := map[string]string{"LIMDM_DATABASE_URL": "postgres://x/y", "LIMDM_PUBLIC_URL": "https://mdm.test", "LIMDM_AGENT_URL": "https://mdm.test:8444",
		"LIMDM_SESSION_KEY": strings.Repeat("ab", 32), "LIMDM_LOCAL_LOGIN": "true"}
	for k, v := range base {
		t.Setenv(k, v)
	}
	for _, env := range []string{"LIMDM_TRUSTED_PROXIES", "LIMDM_AGENT_PROXY_PROTOCOL"} {
		t.Setenv(env, "10.0.0.0/8")
		if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "overlaps LIMDM_WG_POOL") {
			t.Errorf("%s inside the pool: %v", env, err)
		}
		t.Setenv(env, "")
	}
	t.Setenv("LIMDM_AGENT_LISTEN", "")
	if cfg, err := ConfigFromEnv(); err != nil || cfg.AgentListen != "10.88.0.1:8444" {
		t.Fatalf("agent listener with the hub: %q %v", cfg.AgentListen, err)
	}
	t.Setenv("LIMDM_AGENT_LISTEN", "192.0.2.7:8444")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("agent listener on a public address with the hub")
	}
}

// TestWGFix3Rules: the host never opens a connection into the tunnel (X14),
// pool sources and the agent port only through the hub interface (X32).
func TestWGFix3Rules(t *testing.T) {
	h := &wgHub{cfg: WGConfig{Iface: "limdmhub0", Hub: netip.MustParseAddr("10.88.0.1"), Pool: netip.MustParsePrefix("10.88.0.0/16")}, agentPort: 8444, consolePorts: []int{8443}}
	r := h.rules(nil)
	for _, want := range []string{
		`iifname != { "limdmhub0", "lo" } ip saddr 10.88.0.0/16 drop`,
		`iifname != { "limdmhub0", "lo" } tcp dport 8444 drop`,
		"hook output",
		`oifname "limdmhub0" ct state established,related accept`,
		`oifname "limdmhub0" drop`,
	} {
		if !strings.Contains(r, want) {
			t.Fatalf("rules lack %q:\n%s", want, r)
		}
	}
	// the syntax, where nft is at hand (-c checks without loading)
	if nft, err := exec.LookPath("nft"); err == nil {
		cmd := exec.Command(nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(r)
		if out, err := cmd.CombinedOutput(); err != nil && !strings.Contains(string(out), "Operation not permitted") {
			t.Fatalf("nft -c: %v %s", err, out)
		}
	}
}

// TestWGFix3Source: the tunnel identity comes from the socket only (X1):
// neither X-Forwarded-For through a local proxy nor a PROXY header makes a
// peer or the host, and ConnContext reads the address before the header.
func TestWGFix3Source(t *testing.T) {
	h := &wgHub{cfg: WGConfig{Hub: netip.MustParseAddr("10.88.0.1"), Pool: netip.MustParsePrefix("10.88.0.0/16")}}
	r := sock(httptest.NewRequest("GET", "/app/", nil), "127.0.0.1")
	r.Header.Set("X-Forwarded-For", "10.88.0.1")
	if a := h.from(r); a.IsValid() {
		t.Fatalf("X-Forwarded-For through a loopback proxy names %s", a)
	}
	// a PROXY header naming a pool address on a connection from a balancer
	r = httptest.NewRequest("GET", "/api/v1/ca", nil)
	r.RemoteAddr = "10.88.0.5:4000"
	ctx := context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("10.88.0.1"), Port: 8444})
	if a := h.from(r.WithContext(ctx)); a.IsValid() {
		t.Fatal("without the socket's own address a request counts as the tunnel")
	}
	ctx = context.WithValue(ctx, rawRemoteKey{}, &net.TCPAddr{IP: net.ParseIP("192.0.2.9"), Port: 4000})
	if a := h.from(r.WithContext(ctx)); a != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("raw address: %s", a)
	}
	// ConnContext unwraps TLS and PROXY connections
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	pc := &proxyConn{Conn: a, remote: &net.TCPAddr{IP: net.ParseIP("10.88.0.5"), Port: 1}}
	got, _ := ConnContext(context.Background(), tls.Server(pc, &tls.Config{})).Value(rawRemoteKey{}).(net.Addr)
	if got == nil || got.String() != a.RemoteAddr().String() {
		t.Fatalf("ConnContext: %v", got)
	}
}

// TestWGFix3Kernel: every sync checks the kernel (X2, X31, X18): the filter
// is loaded each time (a flushed ruleset comes back), a peer removed or a
// link taken down behind the server's back is repaired, a silent peer is
// put back once; a foreign link stops the start before anything is
// loaded, a failed start removes the filter, a hub turned off removes what
// an earlier run left.
func TestWGFix3Kernel(t *testing.T) {
	ctx := context.Background()
	s, f := wgTestServer(t, nil)
	f.link = linkForeign
	if err := s.startWG(ctx); err == nil || len(f.ops) != 0 {
		t.Fatalf("start on a foreign link: %v %v", err, f.ops)
	}
	f.link = linkOK
	fakeLink := wgLink
	wgLink = func(string, netip.Prefix, int) error { return errors.New("operation not permitted") }
	if err := s.startWG(ctx); err == nil || !strings.Contains(err.Error(), "limdm-server-wireguard.conf") || f.nft[len(f.nft)-1] != wgDropTable {
		t.Fatalf("a failed start keeps its filter: %v %v", err, f.ops)
	}
	wgLink = fakeLink
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	resync := func() {
		t.Helper()
		if err := s.wgSync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	admin := session{Email: "admin@firma.de", Role: "admin"}
	if _, _, err := s.createEnrollToken(ctx, admin, "k", 0, 2, 1); err != nil {
		t.Fatal(err)
	}
	resync()
	if len(f.kernel) != 2 {
		t.Fatalf("kernel peers: %v", f.kernel)
	}
	// the table is loaded at every sync, not only when it changes
	n := len(f.nft)
	resync()
	if len(f.nft) != n+1 || !strings.Contains(f.nft[n], "chain input") {
		t.Fatal("sync did not reload the filter")
	}
	// a peer removed with wg(8): everything is put back
	for k := range f.kernel {
		delete(f.kernel, k)
		break
	}
	resync()
	if last := f.confs[len(f.confs)-1]; !last.ReplacePeers || len(f.kernel) != 2 {
		t.Fatalf("kernel drift not repaired: %+v", f.kernel)
	}
	// the link down or readdressed: raised again
	f.link, f.linkCalls = linkDrift, 0
	resync()
	if f.linkCalls != 1 {
		t.Fatal("drifted link not repaired")
	}
	// a peer silent for more than 5 minutes is taken off and put back, once
	var silent wgtypes.Key
	for k := range f.kernel {
		silent = k
		break
	}
	f.shakes[silent] = time.Now().Add(-6 * time.Minute)
	resync()
	last := f.confs[len(f.confs)-1]
	if len(last.Peers) != 2 || !last.Peers[0].Remove || last.Peers[1].Remove || last.Peers[1].PublicKey != silent {
		t.Fatalf("silent peer not put back: %+v", last.Peers)
	}
	if hs := s.wgHandshakes(); hs[silent.String()].IsZero() {
		t.Fatal("the console lost the handshake of a peer put back")
	}
	f.shakes[silent] = time.Now().Add(-7 * time.Minute)
	n = len(f.confs)
	resync()
	if len(f.confs) != n {
		t.Fatal("silent peer put back again within 10 minutes")
	}
	// shutdown with the link gone still removes the table
	f.linkUp, f.ops = false, nil
	s.stopWG()
	if len(f.ops) != 1 || f.nft[len(f.nft)-1] != wgDropTable {
		t.Fatalf("stop without link: %v", f.ops)
	}
	// a start with the hub off clears what a crashed hub left
	f.linkUp, f.ops = true, nil
	if err := s.wgOff(wgState{On: true, Iface: "limdmhub0"}); err != nil || len(f.ops) != 2 || f.ops[0] != "del" || f.nft[len(f.nft)-1] != wgDropTable {
		t.Fatalf("hub off: %v %v", f.ops, err)
	}
	f.ops = nil
	_ = s.wgOff(wgState{})
	if len(f.ops) != 0 {
		t.Fatalf("a server that never ran the hub touched the host: %v", f.ops)
	}
}

// TestWGFix3State: the hub settings are recorded and shared (X3, X21): an
// instance with other settings than the running ones is refused, turning
// the hub off or moving the pool while devices have a tunnel needs
// LIMDM_WG_FORCE, which revokes the peers outside the new pool.
func TestWGFix3State(t *testing.T) {
	ctx := context.Background()
	s, _ := wgTestServer(t, nil)
	db := s.db
	if was, err := s.checkWGState(ctx); err != nil || was.On || s.recordWGState(ctx) != nil {
		t.Fatalf("first start: %v %v", was, err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO wg_peers(kind, public_key, address, device_id) VALUES ('device', $1, '10.88.0.9/32', 'd1')`, newWGKey().String()); err != nil {
		t.Fatal(err)
	}
	if was, err := s.checkWGState(ctx); err != nil || !was.On {
		t.Fatalf("same settings: %v %v", was, err)
	}
	// another instance runs: settings must match
	if _, err := db.Exec(ctx, `INSERT INTO server_instances(id, hostname, version, wg_on) VALUES ('other-1', 'other-host', 'x', true)`); err != nil {
		t.Fatal(err)
	}
	s.cfg.WG.ConsoleOnly = true
	if _, err := s.checkWGState(ctx); err == nil || !strings.Contains(err.Error(), "same LIMDM_WG_ENDPOINT") {
		t.Fatalf("mismatching instance: %v", err)
	}
	s.cfg.WG.ConsoleOnly = false
	db.Exec(ctx, `DELETE FROM server_instances`)
	// alone: off or another pool strands the device
	off := s.cfg.WG
	off.Endpoint = ""
	s.cfg.WG = off
	if _, err := s.checkWGState(ctx); err == nil || !strings.Contains(err.Error(), "LIMDM_WG_FORCE") {
		t.Fatalf("hub off with device tunnels: %v", err)
	}
	s.cfg.WG.Endpoint, s.cfg.WG.Pool, s.cfg.WG.Hub = "vpn.example:51820", netip.MustParsePrefix("10.77.0.0/16"), netip.MustParseAddr("10.77.0.1")
	if _, err := s.checkWGState(ctx); err == nil {
		t.Fatal("pool moved with device tunnels")
	}
	s.cfg.WG.Force = true
	if _, err := s.checkWGState(ctx); err != nil || s.recordWGState(ctx) != nil {
		t.Fatal(err)
	}
	var live int
	db.QueryRow(ctx, `SELECT count(*) FROM wg_peers WHERE revoked_at IS NULL`).Scan(&live)
	var recorded string
	db.QueryRow(ctx, `SELECT value->>'pool' FROM settings WHERE key='wg_state'`).Scan(&recorded)
	if live != 0 || recorded != "10.77.0.0/16" {
		t.Fatalf("forced pool change: %d live, recorded %q", live, recorded)
	}
}

// TestWGFix3Peers covers allocation and lifetimes: one lock order (X4),
// tenant on the row, quotas and caps, a full pool (X5), the slot bound to
// its token with the agreed refusal header (X7), the audit tenant of a
// super admin in a tenant view (X8), console access ending with sessions
// and tenant (X9), idempotent enrollment (X24), retired and deleted device
// peers (X25, X30), the reconcile branches (X19), the tunnel in check in
// answers, the device count without tunnel (X20), pruning (X21).
func TestWGFix3Peers(t *testing.T) {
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
	for _, q := range []string{
		`INSERT INTO tenants(id, name) VALUES (2, 'b')`,
		`INSERT INTO console_users(email, role, tenant_id) VALUES ('root@firma.de', 'admin', NULL), ('t2@firma.de', 'helpdesk', 2), ('grp@firma.de', 'auditor', NULL)`,
		`INSERT INTO local_admins(name, password_hash, totp_secret, role) VALUES ('bob', 'x', 'x', 'admin')`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	admin := session{Email: "root@firma.de", Role: "admin"}
	h := s.AgentHandler()
	call := func(remote, method, path string, body any, leaf *x509.Certificate) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := sock(httptest.NewRequest(method, path, bytes.NewReader(b)), remote)
		if leaf != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	slotAddr := func(b *api.EnrollBundle, i int) string { return strings.TrimSuffix(b.Slots[i].Address, "/32") }
	uses := func(token string) (n int) {
		db.QueryRow(ctx, `SELECT uses_left FROM enroll_tokens WHERE token_hash=$1`, sha(token)).Scan(&n)
		return n
	}

	// X4: token creation and enrollment at the same time never deadlock
	tokA, bundleA, err := s.createEnrollToken(withTenant(ctx, 2), admin, "a", 0, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	resync()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, err := s.createEnrollToken(ctx, admin, "race", 0, 1, 1)
			errs <- err
		}()
		go func() {
			defer wg.Done()
			if w := call(slotAddr(bundleA, i), "POST", "/api/v1/enroll", api.EnrollRequest{Token: tokA, CSR: newCSR(), WGPublicKey: newWGKey().String()}, nil); w.Code != http.StatusOK {
				errs <- errors.New(w.Body.String())
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent enroll and token create: %v", err)
		}
	}
	var t1, t2 int
	db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE tenant_id = 1), count(*) FILTER (WHERE tenant_id = 2) FROM wg_peers`).Scan(&t1, &t2)
	if t1 != 4 || t2 != 8 { // the four "race" slots; 4 slots and 4 devices of tenant 2
		t.Fatalf("tenant on the rows: %d %d", t1, t2)
	}
	resync()

	// X7: the slot of one bundle with the token of another: refused with the header, no use taken
	tokB, bundleB, err := s.createEnrollToken(ctx, admin, "b", 0, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	tokC, _, err := s.createEnrollToken(ctx, admin, "c", 0, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	resync()
	for _, path := range []string{"/api/v1/enroll/check", "/api/v1/enroll"} {
		w := call(slotAddr(bundleB, 0), "POST", path, api.EnrollRequest{Token: tokC, CSR: newCSR(), WGPublicKey: newWGKey().String()}, nil)
		if w.Code != http.StatusForbidden || w.Header().Get("X-Limdm-Slot") != "refused" || uses(tokC) != 1 {
			t.Fatalf("%s with a foreign slot: %d %q uses %d", path, w.Code, w.Header().Get("X-Limdm-Slot"), uses(tokC))
		}
	}

	// X24: the same WireGuard and certificate key again: the same answer, one use
	devKey, csr := newWGKey(), newCSR()
	req := api.EnrollRequest{Token: tokB, CSR: csr, Hostname: "same", WGPublicKey: devKey.String()}
	w := call(slotAddr(bundleB, 0), "POST", "/api/v1/enroll", req, nil)
	var first, again api.EnrollResponse
	if json.Unmarshal(w.Body.Bytes(), &first); w.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	// the answer was lost; the installer asks through its next slot
	w = call(slotAddr(bundleB, 1), "POST", "/api/v1/enroll", req, nil)
	if json.Unmarshal(w.Body.Bytes(), &again); w.Code != http.StatusOK || again.DeviceID != first.DeviceID || again.Cert != first.Cert ||
		again.WG == nil || again.WG.Address != first.WG.Address || uses(tokB) != 1 {
		t.Fatalf("enrollment asked again: %d %s, uses %d", w.Code, w.Body, uses(tokB))
	}
	// the slot used meanwhile (before a sync) refuses another enrollment
	if w := call(slotAddr(bundleB, 0), "POST", "/api/v1/enroll", api.EnrollRequest{Token: tokB, CSR: newCSR(), WGPublicKey: newWGKey().String()}, nil); w.Code != http.StatusForbidden || w.Header().Get("X-Limdm-Slot") != "refused" {
		t.Fatalf("used slot before the sync: %d %s", w.Code, w.Body)
	}
	// another certificate key with the same WireGuard key is the key in use
	req.CSR = newCSR()
	if w := call(slotAddr(bundleB, 1), "POST", "/api/v1/enroll", req, nil); w.Code != http.StatusConflict {
		t.Fatalf("same WireGuard key, other certificate key: %d", w.Code)
	}
	blk, _ := pem.Decode([]byte(first.Cert))
	leaf, _ := x509.ParseCertificate(blk.Bytes)
	resync()

	// the tunnel rides in check in answers too
	var cr api.CheckinResponse
	if w := call(strings.TrimSuffix(first.WG.Address, "/32"), "POST", "/api/v1/checkin", api.CheckinRequest{AgentVersion: "0.44.0"}, leaf); w.Code != http.StatusOK ||
		json.Unmarshal(w.Body.Bytes(), &cr) != nil || cr.WG == nil || cr.WG.Address != first.WG.Address {
		t.Fatalf("check in: %d %s", w.Code, w.Body)
	}

	// X5: revoking a token revokes its slots in the same transaction
	tokD, _, err := s.createEnrollToken(ctx, admin, "d", 0, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.revokeEnrollToken(ctx, admin, sha(tokD)); err != nil {
		t.Fatal(err)
	}
	var liveD int
	db.QueryRow(ctx, `SELECT count(*) FROM wg_peers WHERE token_hash=$1 AND revoked_at IS NULL`, sha(tokD)).Scan(&liveD)
	if liveD != 0 {
		t.Fatalf("slots of a revoked token: %d", liveD)
	}
	// a full pool (a /26: 61 peers) answers 503, not 500
	var ue *userError
	if _, _, err := s.createEnrollToken(ctx, admin, "big", 0, 100, 1); !errors.As(err, &ue) || ue.Status != http.StatusServiceUnavailable {
		t.Fatalf("full pool: %v", err)
	}
	// the tenant's share counts its 4 devices, not the 4 slots they used (Z0)
	s.wg.cfg.TenantQuota = 5
	if _, _, err := s.createEnrollToken(withTenant(ctx, 2), admin, "quota", 0, 2, 1); !errors.As(err, &ue) || ue.Status != http.StatusConflict {
		t.Fatalf("tenant quota: %v", err)
	}
	s.wg.cfg.TenantQuota = 0

	// X9: console access for every account, at most 5, ending with the sessions and the tenant
	for range 5 {
		tx, _ := db.Begin(ctx)
		_, conf, err := s.wg.cfg.adminPeer(withTenant(ctx, 2), tx, s.wg.key, "root@firma.de", "root@firma.de", "", "https://mdm.test")
		if err != nil {
			t.Fatal(err)
		}
		tx.Commit(ctx)
		// X10: split horizon DNS, MTU
		if !strings.Contains(conf, `"10.88.0.1 mdm.test" in /etc/hosts`) || !strings.Contains(conf, "MTU = 1420") {
			t.Fatalf("config text:\n%s", conf)
		}
	}
	tx, _ := db.Begin(ctx)
	if _, _, err := s.wg.cfg.adminPeer(ctx, tx, s.wg.key, "root@firma.de", "root@firma.de", "", ""); !errors.As(err, &ue) || ue.Status != http.StatusConflict {
		t.Fatalf("sixth peer: %v", err)
	}
	tx.Rollback(ctx)
	// X8: a super admin in tenant 2's view files their own peer globally
	var tenants int
	db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='wg.peer.add' AND target='root@firma.de' AND tenant_id IS NOT NULL`).Scan(&tenants)
	if tenants != 0 {
		t.Fatal("console access of a global account audited under the viewed tenant")
	}
	for _, login := range []string{"t2@firma.de", "local:bob", "grp@firma.de"} {
		tx, _ := db.Begin(ctx)
		if _, _, err := s.wg.cfg.adminPeer(ctx, tx, s.wg.key, login, login, "", ""); err != nil {
			t.Fatal(login, err)
		}
		tx.Commit(ctx)
	}
	resync()
	adminLive := func(login string) (n int) {
		db.QueryRow(ctx, `SELECT count(*) FROM wg_peers WHERE kind='admin' AND login=$1 AND revoked_at IS NULL`, login).Scan(&n)
		return n
	}
	if adminLive("root@firma.de") != 5 || adminLive("t2@firma.de") != 1 || adminLive("local:bob") != 1 {
		t.Fatal("console access peers before the changes")
	}
	if err := s.revokeSessions(ctx, db, "root@firma.de"); err != nil { // sign out everywhere
		t.Fatal(err)
	}
	db.Exec(ctx, `UPDATE console_users SET tenant_id = NULL WHERE email='t2@firma.de'`) // moved out of its tenant
	db.Exec(ctx, `UPDATE local_admins SET disabled = true WHERE name='bob'`)
	db.Exec(ctx, `UPDATE console_users SET from_group = true WHERE email='grp@firma.de'`) // role from groups it is in none of
	resync()
	if adminLive("root@firma.de") != 0 || adminLive("t2@firma.de") != 0 || adminLive("local:bob") != 0 || adminLive("grp@firma.de") != 0 {
		t.Fatalf("console access after sign out everywhere, tenant change, disabled local admin, lost group role: %d %d %d %d",
			adminLive("root@firma.de"), adminLive("t2@firma.de"), adminLive("local:bob"), adminLive("grp@firma.de"))
	}

	// X19: slots of expired and used up tokens end; a directory account set inactive loses its access
	tokE, bundleE, err := s.createEnrollToken(ctx, admin, "e", 0, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(ctx, `UPDATE enroll_tokens SET expires_at = now() - interval '1 second' WHERE token_hash=$1`, sha(tokE))
	db.Exec(ctx, `INSERT INTO console_users(email, role) VALUES ('dir@firma.de', 'admin')`)
	db.Exec(ctx, `INSERT INTO dir_users(source, user_name, email) VALUES ('scim', 'dir', 'dir@firma.de')`)
	tx, _ = db.Begin(ctx)
	if _, _, err := s.wg.cfg.adminPeer(ctx, tx, s.wg.key, "dir@firma.de", "dir@firma.de", "", ""); err != nil {
		t.Fatal(err)
	}
	tx.Commit(ctx)
	db.Exec(ctx, `UPDATE dir_users SET active = false WHERE email='dir@firma.de'`)
	resync()
	if _, ok := s.wg.peer(netip.MustParseAddr(slotAddr(bundleE, 0))); ok || adminLive("dir@firma.de") != 0 {
		t.Fatal("slot of an expired token or access of an inactive directory account still live")
	}

	// X25: a retired device keeps its peer until its certificate can no longer be renewed
	if err := s.retireDevice(ctx, admin.Email, first.DeviceID); err != nil {
		t.Fatal(err)
	}
	resync()
	var until time.Time
	var notAfter time.Time
	db.QueryRow(ctx, `SELECT p.revoke_after, d.cert_not_after FROM wg_peers p JOIN devices d ON d.id = p.device_id WHERE p.device_id=$1 AND p.revoked_at IS NULL`, first.DeviceID).Scan(&until, &notAfter)
	if d := until.Sub(notAfter); d < expiredRenewGrace-time.Minute || d > expiredRenewGrace+time.Minute {
		t.Fatalf("retired device's peer ends %v after its certificate", d)
	}
	// deleted, it keeps that date; a device deleted without retirement loses its peer at once
	var other string
	db.QueryRow(ctx, `SELECT device_id FROM wg_peers WHERE kind='device' AND revoked_at IS NULL AND device_id <> $1 LIMIT 1`, first.DeviceID).Scan(&other)
	if err := s.retentionTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM devices WHERE id = ANY($1)`, []string{first.DeviceID, other})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	resync()
	var firstLive, otherLive bool
	db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE device_id=$1 AND revoked_at IS NULL)`, first.DeviceID).Scan(&firstLive)
	db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE device_id=$1 AND revoked_at IS NULL)`, other).Scan(&otherLive)
	if !firstLive || otherLive {
		t.Fatalf("deleted devices: retired keeps %v, unretired keeps %v", firstLive, otherLive)
	}
	// X30: a device whose certificate expired beyond the renewal grace loses its peer
	var third string
	db.QueryRow(ctx, `SELECT device_id FROM wg_peers WHERE kind='device' AND revoked_at IS NULL AND device_id <> $1 LIMIT 1`, first.DeviceID).Scan(&third)
	db.Exec(ctx, `UPDATE devices SET cert_not_after = now() - interval '181 days' WHERE id=$1`, third)
	resync()
	if _, ok := s.wg.peers.Load().byDevice[third]; ok {
		t.Fatal("device with a certificate beyond renewal kept its peer")
	}

	// X20: the console counts devices without a tunnel for fleet callers
	db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('old', 's', now() + interval '30 days', 'old')`)
	rec := httptest.NewRecorder()
	s.apiWG(rec, httptest.NewRequest("GET", "/api/v1/wireguard", nil), apiCaller{Role: "admin"})
	var st apiWGState
	if json.Unmarshal(rec.Body.Bytes(), &st); st.Untunneled == nil || *st.Untunneled != 2 { // "old" and the one with the expired certificate
		t.Fatalf("devices without tunnel: %s", rec.Body)
	}

	// X21: revoked peers older than 30 days are pruned, their audit entries stay
	db.Exec(ctx, `UPDATE wg_peers SET revoked_at = now() - interval '31 days' WHERE revoked_at IS NOT NULL`)
	if err := s.prune(ctx); err != nil {
		t.Fatal(err)
	}
	var revoked, audits int
	db.QueryRow(ctx, `SELECT count(*) FROM wg_peers WHERE revoked_at IS NOT NULL`).Scan(&revoked)
	db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='wg.peer.revoke'`).Scan(&audits)
	if revoked != 0 || audits == 0 {
		t.Fatalf("prune: %d revoked rows left, %d audit entries", revoked, audits)
	}
}

// admin peers skip the allowlist (X6; the host no longer, Y1), a public client passes
// admin peers and the host skip the allowlist (X6), a public client passes
// through it.
func TestWGFix3Console(t *testing.T) {
	s, _ := wgTestServer(t, map[string]string{"LIMDM_WG_CONSOLE_ONLY": "true"})
	if err := s.startWG(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.db.Exec(context.Background(), `INSERT INTO console_users(email, role) VALUES ('ops@firma.de', 'auditor')`)
	tx, _ := s.db.Begin(context.Background())
	if _, _, err := s.wg.cfg.adminPeer(context.Background(), tx, s.wg.key, "ops@firma.de", "ops@firma.de", "", ""); err != nil {
		t.Fatal(err)
	}
	tx.Commit(context.Background())
	if err := s.wgSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	var peer string
	s.db.QueryRow(context.Background(), `SELECT host(address) FROM wg_peers WHERE kind='admin'`).Scan(&peer)
	s.rt.Store(&runtimeState{set: Settings{}, allow: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}})
	final := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	h := s.wgConsoleFilter(s.consoleFilter(final), final)
	for remote, want := range map[string]int{peer: 200, "10.88.0.1": 403, "198.51.100.7": 403, "127.0.0.1": 403} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, sock(httptest.NewRequest("GET", "/app/", nil), remote))
		if w.Code != want {
			t.Errorf("%s: %d, want %d", remote, w.Code, want)
		}
	}
}

// TestWGFix3Keys: wg-hub.key is part of the key generations that trigger a
// backup (X10).
func TestWGFix3Keys(t *testing.T) {
	dir := t.TempDir()
	s := &Server{cfg: Config{CADir: dir}}
	before, _ := s.keysHash()
	if _, err := loadWGKey(dir, true); err != nil {
		t.Fatal(err)
	}
	if after, _ := s.keysHash(); after == before {
		t.Fatal("a new hub key does not change the keys hash")
	}
}

// TestWGFix3InstallScript runs the install.sh pieces of the bundle path
// (X15, X20, X27): a symlinked, foreign owned or writable bundle and one of
// another server are refused, versions before the tunnel are recognised,
// an enrolled device refuses a bundle.
func TestWGFix3InstallScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	s := &Server{cfg: Config{PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", AgentListen: "10.88.0.1:8444", ReleaseRepo: "o/r",
		ReleaseKey: strings.Repeat("a", 64), WG: WGConfig{Endpoint: "vpn:1", Hub: netip.MustParseAddr("10.88.0.1"), Pool: netip.MustParsePrefix("10.88.0.0/16")}}}
	dir := t.TempDir()
	s.ca, err = loadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.installScript(w, httptest.NewRequest("GET", "/install.sh", nil))
	script := w.Body.String()
	if !strings.Contains(script, "WG_SERVER='https://10.88.0.1:8444'") || !strings.Contains(script, "WG_MIN='"+wgMinAgent+"'") {
		t.Fatal("script lacks the tunnel server or the minimum agent version")
	}
	// the variables and functions, without the installation itself
	fn := func(name string) string {
		m := regexp.MustCompile(`(?s)\n` + name + `\(\) \{.*?\n\}\n`).FindString(script)
		if m == "" {
			t.Fatalf("no %s in the script", name)
		}
		return m
	}
	vars := regexp.MustCompile(`(?m)^(SERVER|FINGERPRINT|WG|WG_SERVER|WG_MIN)='[^']*'`).FindAllString(script, -1)
	prelude := strings.Join(vars, "\n") + "\n" + fn("older") + fn("json_value") + fn("bundle_matches") + fn("check_bundle")
	run := func(code string) (string, error) {
		out, err := exec.Command(sh, "-c", prelude+code).CombinedOutput()
		return string(out), err
	}
	if out, err := run(`older 0.43.9 "$WG_MIN" && ! older "$WG_MIN" "$WG_MIN" && ! older 1.0.0 "$WG_MIN" && older 0.9.0 0.10.0`); err != nil {
		t.Fatalf("version comparison wrong: %s", out)
	}
	bundle := func(name, server, fp string, mode os.FileMode) string {
		b, _ := json.MarshalIndent(api.EnrollBundle{Server: server, Fingerprint: fp, Token: "lmt_x", Slots: []api.BootstrapSlot{{Address: "10.88.0.2/32"}}}, "", "  ")
		f := filepath.Join(dir, name)
		os.WriteFile(f, b, 0o600)
		os.Chmod(f, mode)
		return f
	}
	fp := s.tlsCA().Fingerprint()
	good := bundle("good.json", "https://10.88.0.1:8444", fp, 0o600)
	for f, want := range map[string]string{
		good: "",
		bundle("other.json", "https://10.88.0.1:8444", strings.Repeat("ab", 32), 0o600): "another CA fingerprint",
		bundle("server.json", "https://10.99.0.1:8444", fp, 0o600):                      "another server",
	} {
		if out, err := run(`bundle_matches "` + f + `"`); (want == "") != (err == nil) || !strings.Contains(out, want) {
			t.Errorf("%s: %v %s", filepath.Base(f), err, out)
		}
	}
	link := filepath.Join(dir, "link.json")
	os.Symlink(good, link)
	if out, err := run(`check_bundle "` + link + `"`); err == nil || !strings.Contains(out, "symbolic link") {
		t.Errorf("symlinked bundle: %v %s", err, out)
	}
	writable := bundle("writable.json", "https://10.88.0.1:8444", fp, 0o666)
	want := "must be root's" // the owner check comes first
	if os.Geteuid() == 0 {
		want = "writable by group or others"
	}
	if _, err := exec.LookPath("stat"); err == nil && os.Getenv("GOOS") != "darwin" {
		if out, err := run(`check_bundle "` + writable + `"`); err == nil || !strings.Contains(out, want) && !strings.Contains(out, "owner and mode") {
			t.Errorf("writable bundle: %v %s", err, out)
		}
	}
}
