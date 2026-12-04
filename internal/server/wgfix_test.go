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
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// wgFake records what the hub does to the host instead of doing it, and
// keeps the interface's peers like the kernel (wgDevice reads them back).
type wgFake struct {
	ops       []string // "nft", "link", "configure", in order
	nft       []string
	confs     []wgtypes.Config
	linkUp    bool
	link      wgLinkStatus // what wgLinkState reports while linkUp
	failNft   bool
	failConf  bool
	linkCalls int
	kernel    map[wgtypes.Key]netip.Addr
	shakes    map[wgtypes.Key]time.Time
	priv      wgtypes.Key
	port      int
}

func fakeWG(t *testing.T) *wgFake {
	t.Helper()
	f := &wgFake{linkUp: true, link: linkOK, kernel: map[wgtypes.Key]netip.Addr{}, shakes: map[wgtypes.Key]time.Time{}}
	link, configure, state, nft, device, del, nets, hubLinks := wgLink, wgConfigure, wgLinkState, nftRun, wgDevice, wgLinkDel, wgHostNets, wgHubLinks
	t.Cleanup(func() {
		wgLink, wgConfigure, wgLinkState, nftRun, wgDevice, wgLinkDel, wgHostNets, wgHubLinks = link, configure, state, nft, device, del, nets, hubLinks
	})
	wgHubLinks = func(k wgtypes.Key) ([]string, error) { // the fake's one interface, when it runs the hub key
		if f.linkUp && f.link != linkForeign && f.priv == k {
			return []string{"limdmhub0"}, nil
		}
		return nil, nil
	}
	wgHostNets = func() (map[string][]netip.Prefix, error) { return nil, nil } // not the test machine's networks
	wgLink = func(string, netip.Prefix, int) error {
		f.ops = append(f.ops, "link")
		f.linkCalls++
		if !f.linkUp {
			f.kernel = map[wgtypes.Key]netip.Addr{} // a new link has no peers
		}
		f.linkUp, f.link = true, linkOK
		return nil
	}
	wgLinkState = func(string, netip.Prefix, int) wgLinkStatus {
		if !f.linkUp {
			return linkMissing
		}
		return f.link
	}
	wgLinkDel = func(string) error {
		f.ops, f.linkUp = append(f.ops, "del"), false
		return nil
	}
	wgConfigure = func(_ string, c wgtypes.Config) error {
		if f.failConf {
			return errors.New("netlink down")
		}
		f.ops, f.confs = append(f.ops, "configure"), append(f.confs, c)
		if c.PrivateKey != nil {
			f.priv = *c.PrivateKey
		}
		if c.ListenPort != nil {
			f.port = *c.ListenPort
		}
		if c.ReplacePeers {
			f.kernel = map[wgtypes.Key]netip.Addr{}
		}
		for _, p := range c.Peers {
			delete(f.kernel, p.PublicKey)
			delete(f.shakes, p.PublicKey)
			if !p.Remove {
				a, _ := netip.AddrFromSlice(p.AllowedIPs[0].IP)
				f.kernel[p.PublicKey] = a.Unmap()
			}
		}
		return nil
	}
	wgDevice = func(string) (*wgtypes.Device, error) {
		d := &wgtypes.Device{PrivateKey: f.priv, ListenPort: f.port}
		for k, a := range f.kernel {
			d.Peers = append(d.Peers, wgtypes.Peer{PublicKey: k, LastHandshakeTime: f.shakes[k],
				AllowedIPs: []net.IPNet{{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)}}})
		}
		return d, nil
	}
	nftRun = func(s string) error {
		if f.failNft {
			return errors.New("nft: command not found")
		}
		f.ops, f.nft = append(f.ops, "nft"), append(f.nft, s)
		return nil
	}
	return f
}

// The filter lets peers reach the agent port of the hub address, admin
// peers the console ports, nothing else of the host, nothing forwarded; it
// lives in its own table and replaces itself atomically.
func TestWGRules(t *testing.T) {
	h := &wgHub{cfg: WGConfig{Iface: "limdm0", Hub: netip.MustParseAddr("10.88.0.1"), Pool: netip.MustParsePrefix("10.88.0.0/16")}, agentPort: 8444, consolePorts: []int{443, 8443}}
	r := h.rules(nil)
	for _, want := range []string{
		"table inet limdm_wg {}\ndelete table inet limdm_wg\ntable inet limdm_wg {",
		`iifname "limdm0" ct state established,related accept`,
		`iifname "limdm0" ip daddr 10.88.0.1 tcp dport 8444 accept`,
		`iifname "limdm0" drop`,
		"hook forward",
		`oifname "limdm0" drop`,
	} {
		if !strings.Contains(r, want) {
			t.Fatalf("rules lack %q:\n%s", want, r)
		}
	}
	if strings.Contains(r, "8443") || strings.Contains(r, "docker") || strings.Count(r, "table inet") != 3 {
		t.Fatalf("console open without admin peers, or another table touched:\n%s", r)
	}
	r = h.rules([]netip.Addr{netip.MustParseAddr("10.88.0.9"), netip.MustParseAddr("10.88.0.12")})
	if !strings.Contains(r, `iifname "limdm0" ip saddr { 10.88.0.9, 10.88.0.12 } ip daddr 10.88.0.1 tcp dport { 443, 8443 } accept`) {
		t.Fatalf("admin rule:\n%s", r)
	}
	if strings.Index(r, "tcp dport 8444") > strings.Index(r, `iifname "limdm0" drop`) {
		t.Fatal("the drop must come last")
	}
}

func wgTestServer(t *testing.T, env map[string]string) (*Server, *wgFake) {
	t.Helper()
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	db := resetDB(t, dsn)
	caDir := t.TempDir()
	ca, err := loadOrCreateCA(caDir)
	if err != nil {
		t.Fatal(err)
	}
	e := map[string]string{"LIMDM_WG_ENDPOINT": "vpn.example:51820", "LIMDM_WG_POOL": "10.88.0.0/16"}
	for k, v := range env {
		e[k] = v
	}
	setWGEnv(t, e)
	t.Setenv("LIMDM_CA_DIR", caDir)
	wgc, err := wgConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	f := fakeWG(t)
	s := &Server{db: db, cmdKey: testCmdKey, ca: ca, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", AgentListen: ":8444", Listen: ":8443", CADir: caDir, WG: wgc}}
	s.rt.Store(&runtimeState{set: Settings{}})
	return s, f
}

// TestWGFix covers the review fixes on the server: filter first, link
// re-created, peers only after a configure, flush at shutdown, one slot per
// token use within a tenant limit, the slot error statuses, grace for
// wiped devices, the tunnel in poll answers, revocations through the
// directory and tenants under the right tenant, the hub key shared by all
// instances, the restore replay and the console only opt in.
func TestWGFix(t *testing.T) {
	ctx := context.Background()
	s, f := wgTestServer(t, nil)
	db := s.db

	// without nft the hub does not start: the tunnel would be an open door
	f.failNft = true
	if err := s.startWG(ctx); err == nil || !strings.Contains(err.Error(), "nft") {
		t.Fatalf("start without nft: %v", err)
	}
	f.failNft, f.ops = false, nil
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.ops) < 3 || f.ops[0] != "nft" || f.ops[1] != "link" {
		t.Fatalf("the filter must be up before the link: %v", f.ops)
	}
	sync := func() {
		t.Helper()
		if err := s.wgSync(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// a link deleted behind the server's back comes back with every peer
	f.linkUp, f.linkCalls = false, 0
	sync()
	if f.linkCalls != 1 || !f.confs[len(f.confs)-1].ReplacePeers {
		t.Fatalf("link not re-created: %d %+v", f.linkCalls, f.confs[len(f.confs)-1])
	}

	// one slot per use; the tenant may hold at most wgMaxSlots
	admin := session{Email: "admin@firma.de", Role: "admin"}
	if _, b, err := s.createEnrollToken(ctx, admin, "big", 0, 500, 1); err != nil || len(b.Slots) != 500 {
		t.Fatalf("500 uses: %v", err)
	}
	if _, _, err := s.createEnrollToken(ctx, admin, "big2", 0, 500, 1); err != nil {
		t.Fatal(err)
	}
	var ue *userError
	if _, _, err := s.createEnrollToken(ctx, admin, "one too many", 0, 1, 1); !errors.As(err, &ue) || ue.Status != http.StatusConflict {
		t.Fatalf("slot limit: %v", err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM enroll_tokens`); err != nil {
		t.Fatal(err)
	}
	sync()
	// revoked slots count against the limit while quarantined (X5)
	if _, err := db.Exec(ctx, `UPDATE wg_peers SET revoked_at = now() - interval '11 minutes' WHERE revoked_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	token, bundle, err := s.createEnrollToken(ctx, admin, "wg", 0, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	sync()
	slot := strings.TrimSuffix(bundle.Slots[0].Address, "/32")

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
	csr := func() string {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	}
	devKey, _ := wgtypes.GeneratePrivateKey()
	// a bad token through a slot is not a slot problem: the installer must
	// not try the next one (it does so on 403 and 409)
	if w := call(slot, "POST", "/api/v1/enroll", api.EnrollRequest{Token: "lmt_wrong", CSR: csr(), WGPublicKey: devKey.PublicKey().String()}, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token through a slot: %d", w.Code)
	}
	w := call(slot, "POST", "/api/v1/enroll", api.EnrollRequest{Token: token, CSR: csr(), Hostname: "w", WGPublicKey: devKey.PublicKey().String()}, nil)
	var resp api.EnrollResponse
	if json.Unmarshal(w.Body.Bytes(), &resp); w.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	blk, _ := pem.Decode([]byte(resp.Cert))
	leaf, _ := x509.ParseCertificate(blk.Bytes)
	devAddr := strings.TrimSuffix(resp.WG.Address, "/32")

	// a configure that fails puts no new peer into the source checks
	f.failConf = true
	if err := s.wgSync(ctx); err == nil {
		t.Fatal("configure failure not reported")
	}
	if _, ok := s.wg.peer(netip.MustParseAddr(devAddr)); ok {
		t.Fatal("a peer not on the interface passes the source check")
	}
	f.failConf = false
	sync()

	// the used slot answers only its own enrollment again (Y3): another one
	// gets 403 (try the next), the device gets its tunnel in every poll
	if w := call(slot, "POST", "/api/v1/enroll", api.EnrollRequest{Token: token, CSR: csr(), WGPublicKey: newWGKey().String()}, nil); w.Code != http.StatusForbidden {
		t.Fatalf("used slot: %d", w.Code)
	}
	var poll api.PollResponse
	if w := call(devAddr, "POST", "/api/v1/poll", struct{}{}, leaf); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &poll) != nil ||
		poll.WG == nil || poll.WG.Address != resp.WG.Address {
		t.Fatalf("poll: %d %s", w.Code, w.Body)
	}
	if poll.WG.Endpoint != "vpn.example:51820" || poll.WG.AllowedIPs[0] != "10.88.0.1/32" {
		t.Fatalf("poll tunnel: %+v", poll.WG)
	}
	// no key material in the audit log, a fingerprint is enough
	var detail string
	db.QueryRow(ctx, `SELECT detail FROM audit_log WHERE action='wg.peer.add' AND target=$1`, resp.DeviceID).Scan(&detail)
	if strings.Contains(detail, devKey.PublicKey().String()) || !strings.Contains(detail, devKey.PublicKey().String()[:8]) {
		t.Fatalf("audit detail: %q", detail)
	}

	// a wiped device keeps its tunnel an hour for its final reports
	if _, err := db.Exec(ctx, `UPDATE devices SET wiped_at = now() WHERE id=$1`, resp.DeviceID); err != nil {
		t.Fatal(err)
	}
	sync()
	if _, ok := s.wg.peer(netip.MustParseAddr(devAddr)); !ok {
		t.Fatal("wiped device lost its tunnel at once")
	}
	db.Exec(ctx, `UPDATE devices SET wiped_at = now() - interval '61 minutes' WHERE id=$1`, resp.DeviceID)
	sync()
	if _, ok := s.wg.peer(netip.MustParseAddr(devAddr)); ok {
		t.Fatal("wiped device kept its tunnel")
	}

	// admin peers end with a directory deletion and a disabled tenant,
	// audited under their tenant
	for _, q := range []string{
		`INSERT INTO tenants(id, name) VALUES (2, 'b')`,
		`INSERT INTO console_users(email, role, tenant_id) VALUES ('dir@firma.de', 'admin', NULL), ('t2@firma.de', 'admin', 2)`,
		`INSERT INTO dir_users(source, user_name, email) VALUES ('scim', 'dir', 'dir@firma.de')`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	addAdmin := func(login string) netip.Addr {
		t.Helper()
		tx, _ := db.Begin(ctx)
		defer tx.Rollback(ctx)
		// the peer records the account's tenant and session generation (X9)
		var tenant *int64
		var gen int64
		tx.QueryRow(ctx, `SELECT tenant_id, session_gen FROM console_users WHERE email=$1`, login).Scan(&tenant, &gen)
		_, addrs, err := s.wg.cfg.addPeers(ctx, tx, login, []wgNewPeer{{kind: "admin", key: devKey.PublicKey(), login: login, tenant: deref(tenant), gen: &gen}})
		if err != nil {
			t.Fatal(err)
		}
		tx.Commit(ctx)
		devKey, _ = wgtypes.GeneratePrivateKey()
		return addrs[0]
	}
	dirPeer, t2Peer := addAdmin("dir@firma.de"), addAdmin("t2@firma.de")
	sync()
	if !strings.Contains(f.nft[len(f.nft)-1], dirPeer.String()) {
		t.Fatal("admin peer not in the filter")
	}
	db.Exec(ctx, `DELETE FROM dir_users WHERE email='dir@firma.de'`)
	db.Exec(ctx, `UPDATE tenants SET disabled=true WHERE id=2`)
	sync()
	if _, ok := s.wg.peer(dirPeer); ok {
		t.Fatal("admin peer of a person deleted in the directory")
	}
	if _, ok := s.wg.peer(t2Peer); ok {
		t.Fatal("admin peer of a disabled tenant")
	}
	if strings.Contains(f.nft[len(f.nft)-1], dirPeer.String()) {
		t.Fatal("revoked admin peer still in the filter")
	}
	var tenant *int64
	db.QueryRow(ctx, `SELECT tenant_id FROM audit_log WHERE action='wg.peer.revoke' AND target='t2@firma.de'`).Scan(&tenant)
	if tenant == nil || *tenant != 2 {
		t.Fatalf("system revocation audited under tenant %v", tenant)
	}

	// a peer revoked after the backup stays revoked after a restore
	var id int64
	var addr string
	db.QueryRow(ctx, `UPDATE wg_peers SET revoked_at = NULL WHERE login='dir@firma.de' RETURNING id, host(address)`).Scan(&id, &addr)
	applied, _, err := s.replay(ctx, "restore", 0, []replayEntry{{1, "wg.peer.revoke", "dir@firma.de", "admin " + addr + ": revoked in the console"}})
	var live bool
	db.QueryRow(ctx, `SELECT revoked_at IS NULL FROM wg_peers WHERE id=$1`, id).Scan(&live)
	if err != nil || applied != 1 || live {
		t.Fatalf("replay: %d %v live %v", applied, err, live)
	}

	// an instance with another hub key is refused
	other, _ := wgtypes.GeneratePrivateKey()
	if err := s.checkWGKey(ctx, other); err == nil {
		t.Fatal("instance with another hub key accepted")
	}

	// shutdown: peers off first, then the filter; a failed flush keeps it
	f.failConf, f.ops = true, nil
	s.stopWG()
	if len(f.ops) != 0 {
		t.Fatalf("filter removed although the peers stayed: %v", f.ops)
	}
	s.wg.stopped, f.failConf = false, false
	s.stopWG()
	if len(f.ops) != 2 || f.ops[0] != "configure" || !f.confs[len(f.confs)-1].ReplacePeers || len(f.confs[len(f.confs)-1].Peers) != 0 ||
		f.ops[1] != "nft" || f.nft[len(f.nft)-1] != wgDropTable {
		t.Fatalf("shutdown: %v", f.ops)
	}
	if err := s.wgSync(ctx); err != nil || len(f.ops) != 2 {
		t.Fatal("sync after shutdown", err)
	}
}

// TestWGConsoleOnly: the opt in limits the console to admin
// peers (the host and a proxy on it no longer, Y1), never a loopback reverse proxy,
// and keeps the machine routes open.
func TestWGConsoleOnly(t *testing.T) {
	s, _ := wgTestServer(t, map[string]string{"LIMDM_WG_CONSOLE_ONLY": "true"})
	if !s.cfg.WG.ConsoleOnly {
		t.Fatal("LIMDM_WG_CONSOLE_ONLY not read")
	}
	if err := s.startWG(context.Background()); err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	console := s.wgConsoleFilter(ok, ok)
	for _, c := range []struct {
		remote, path string
		want         int
	}{
		{"192.0.2.1", "/app/", http.StatusForbidden},
		{"127.0.0.1", "/app/", http.StatusForbidden}, // a local reverse proxy
		{"10.88.0.1", "/app/", http.StatusForbidden}, // the host or a proxy on it is no admin peer (Y1)
		{"192.0.2.1", "/healthz", http.StatusOK},
		{"192.0.2.1", "/readyz", http.StatusOK},
		{"192.0.2.1", "/install.sh", http.StatusOK},
		{"192.0.2.1", "/scim/v2/Users", http.StatusOK},
		{"192.0.2.1", "/network/crl.pem", http.StatusOK},
		{"192.0.2.1", "/metrics", http.StatusForbidden}, // open only without the opt in (X9)
	} {
		r := sock(httptest.NewRequest("GET", c.path, nil), c.remote)
		w := httptest.NewRecorder()
		console.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s %s: %d, want %d", c.remote, c.path, w.Code, c.want)
		}
	}
}
