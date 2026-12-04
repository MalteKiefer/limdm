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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestWGConsole: the hub state, console access peers that are personal
// (own for everybody, all for a global admin, none for a tenant admin's
// neighbour), the device tunnel on the device page, and a WireGuard key in
// use that an enrollment cannot take over.
func TestWGConsole(t *testing.T) {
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
	setWGEnv(t, map[string]string{"LIMDM_WG_ENDPOINT": "vpn.example:51820", "LIMDM_WG_POOL": "10.88.0.0/24"})
	wgc, err := wgConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	seen := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	handshakes := map[wgtypes.Key]time.Time{}
	link, configure, device, state, nft := wgLink, wgConfigure, wgDevice, wgLinkState, nftRun
	t.Cleanup(func() { wgLink, wgConfigure, wgDevice, wgLinkState, nftRun = link, configure, device, state, nft })
	wgLinkState = func(string, netip.Prefix, int) wgLinkStatus { return linkOK }
	nftRun = func(string) error { return nil }
	wgLink = func(string, netip.Prefix, int) error { return nil }
	wgConfigure = func(string, wgtypes.Config) error { return nil }
	wgDevice = func(string) (*wgtypes.Device, error) {
		d := &wgtypes.Device{}
		for k, at := range handshakes {
			d.Peers = append(d.Peers, wgtypes.Peer{PublicKey: k, LastHandshakeTime: at})
		}
		return d, nil
	}

	s := &Server{db: db, cmdKey: testCmdKey, ca: ca, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{
		PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", AgentListen: ":8444", CADir: caDir, WG: wgc,
		MultiTenant: true, SessionKey: bytes.Repeat([]byte{5}, 32), StaleAfter: 24 * time.Hour}}
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, OIDCIssuer: "https://idp.test", OIDCClientID: "x"}, auth: &oidcAuth{}})
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO tenants(id, name) VALUES (2, 'b')`,
		`INSERT INTO console_users(email, role, tenant_id) VALUES ('root@msp.test', 'admin', NULL), ('audit@msp.test', 'auditor', NULL),
			('help@msp.test', 'helpdesk', NULL), ('a@b.test', 'admin', 2), ('c@b.test', 'admin', 2)`,
		`INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tenant_id) VALUES ('d1', 's', now(), 'alpha', 2), ('d2', 's', now(), 'beta', 2)`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	srv := httptest.NewServer(s.AdminHandler())
	defer srv.Close()
	sess := func(email, role string) session {
		return session{Email: email, Role: role, IAT: time.Now(), Last: time.Now()}
	}
	root, auditor, help, tenantA, tenantC := sess("root@msp.test", "admin"), sess("audit@msp.test", "auditor"), sess("help@msp.test", "helpdesk"),
		sess("a@b.test", "admin"), sess("c@b.test", "admin")
	tenantA.Tenant, tenantC.Tenant = 2, 2 // the CSRF token covers the tenant the session acts for
	call := func(se session, method, path, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: s.seal(se)})
		req.Header.Set(csrfHeader, s.csrfToken(se))
		req.Header.Set("Origin", "https://mdm.test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	privRe := regexp.MustCompile(`PrivateKey = (\S+)`)
	create := func(se session, note string) (float64, wgtypes.Key) {
		t.Helper()
		code, out := call(se, "POST", "/api/v1/wireguard/admin-peers", `{"note":"`+note+`"}`)
		conf, _ := out["config"].(string)
		m := privRe.FindStringSubmatch(conf)
		if code != http.StatusCreated || m == nil || out["login"] != se.Email || !strings.Contains(conf, "Endpoint = vpn.example:51820") {
			t.Fatalf("create for %s: %d %v", se.Email, code, out)
		}
		k, err := wgtypes.ParseKey(m[1])
		if err != nil {
			t.Fatal(err)
		}
		return out["id"].(float64), k.PublicKey()
	}

	// the hub state; peer numbers of the whole fleet only for global accounts
	if code, st := call(auditor, "GET", "/api/v1/wireguard", ""); code != 200 || st["enabled"] != true || st["hub_address"] != "10.88.0.1" ||
		st["pool"] != "10.88.0.0/24" || st["required"] != true || st["console_only"] != false || st["peers"] == nil {
		t.Fatalf("state: %d %v", code, st)
	}
	if code, st := call(tenantA, "GET", "/api/v1/wireguard", ""); code != 200 || st["peers"] != nil {
		t.Fatalf("state for a tenant admin: %d %v", code, st)
	}
	// X9: every role reads the state, the fleet numbers stay with those who see the fleet
	if code, st := call(help, "GET", "/api/v1/wireguard", ""); code != 200 || st["peers"] != nil || st["devices_without_tunnel"] != nil {
		t.Fatalf("state for helpdesk: %d %v", code, st)
	}

	// console access is created for the caller only, by every role (X9), never stored with its private key
	rootID, rootKey := create(root, "laptop")
	aID, _ := create(tenantA, "")
	cID, _ := create(tenantC, "")
	create(help, "")
	var note, stored string
	db.QueryRow(ctx, `SELECT note, public_key FROM wg_peers WHERE id=$1`, int64(rootID)).Scan(&note, &stored)
	if note != "laptop" || stored != rootKey.String() {
		t.Fatalf("stored peer: %q %q", note, stored)
	}
	handshakes[rootKey] = seen
	if err := s.wgSync(ctx); err != nil { // handshakes come from the last sync (X32)
		t.Fatal(err)
	}

	list := func(se session) (all bool, logins []string, items []any) {
		t.Helper()
		code, out := call(se, "GET", "/api/v1/wireguard/admin-peers", "")
		if code != 200 {
			t.Fatalf("list for %s: %d %v", se.Email, code, out)
		}
		items, _ = out["items"].([]any)
		for _, it := range items {
			logins = append(logins, it.(map[string]any)["login"].(string))
		}
		return out["all"] == true, logins, items
	}
	if all, logins, items := list(root); !all || len(logins) != 4 || items[0].(map[string]any)["last_handshake"] != seen.Format(time.RFC3339) ||
		items[0].(map[string]any)["mine"] != true || items[1].(map[string]any)["mine"] != false {
		t.Fatalf("global admin's list: %v %v", all, items)
	}
	if all, logins, _ := list(tenantA); all || len(logins) != 1 || logins[0] != "a@b.test" {
		t.Fatalf("tenant admin's list: %v %v", all, logins)
	}
	if all, logins, _ := list(auditor); all || len(logins) != 0 {
		t.Fatalf("auditor's list: %v %v", all, logins)
	}

	// revoking: own peer, or any for a global admin; others' peers stay hidden
	del := func(se session, id float64) int {
		t.Helper()
		code, _ := call(se, "DELETE", "/api/v1/wireguard/admin-peers/"+strconv.Itoa(int(id)), "")
		return code
	}
	if code := del(tenantA, cID); code != http.StatusNotFound {
		t.Fatalf("tenant admin revokes a neighbour's peer: %d", code)
	}
	if code := del(tenantA, rootID); code != http.StatusNotFound {
		t.Fatalf("tenant admin revokes the global admin's peer: %d", code)
	}
	if code := del(tenantA, aID); code != http.StatusNoContent {
		t.Fatalf("tenant admin revokes their own peer: %d", code)
	}
	if code := del(root, cID); code != http.StatusNoContent {
		t.Fatalf("global admin revokes a tenant admin's peer: %d", code)
	}
	if code := del(root, cID); code != http.StatusNotFound {
		t.Fatalf("revoked twice: %d", code)
	}
	var revokes int
	db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='wg.peer.revoke' AND detail LIKE '%revoked in the console'`).Scan(&revokes)
	if revokes != 2 {
		t.Fatalf("audited revocations: %d", revokes)
	}

	// the device page shows the tunnel; null without one
	devKey, _ := wgtypes.GeneratePrivateKey()
	victim := devKey.PublicKey()
	if _, err := db.Exec(ctx, `INSERT INTO wg_peers(kind, public_key, address, device_id) VALUES ('device', $1, '10.88.0.9/32', 'd1')`, victim.String()); err != nil {
		t.Fatal(err)
	}
	handshakes[victim] = seen
	if err := s.wgSync(ctx); err != nil {
		t.Fatal(err)
	}
	code, d := call(tenantA, "GET", "/api/v1/devices/d1/detail", "")
	tun, _ := d["tunnel"].(map[string]any)
	if code != 200 || tun["address"] != "10.88.0.9" || tun["last_handshake"] != seen.Format(time.RFC3339) {
		t.Fatalf("device tunnel: %d %v", code, d["tunnel"])
	}
	if code, d := call(tenantA, "GET", "/api/v1/devices/d2/detail", ""); code != 200 || d["tunnel"] != nil {
		t.Fatalf("device without tunnel: %d %v", code, d["tunnel"])
	}

	// an enrollment with another device's live key is refused; that device keeps its tunnel
	token, bundle, err := s.createEnrollToken(withTenant(ctx, 2), tenantA, "", 0, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.wgSync(ctx); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	b, _ := json.Marshal(api.EnrollRequest{Token: token, CSR: csr, Hostname: "thief", WGPublicKey: victim.String()})
	r := sock(httptest.NewRequest("POST", "/api/v1/enroll", bytes.NewReader(b)), strings.TrimSuffix(bundle.Slots[0].Address, "/32")) // a bootstrap slot of the token
	w := httptest.NewRecorder()
	s.AgentHandler().ServeHTTP(w, r)
	var live bool
	db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE public_key=$1 AND device_id='d1' AND revoked_at IS NULL)`, victim.String()).Scan(&live)
	if w.Code != http.StatusConflict || !live {
		t.Fatalf("enrollment with a key in use: %d %s, victim live %v", w.Code, w.Body, live)
	}
	var uses int
	if db.QueryRow(ctx, `SELECT uses_left FROM enroll_tokens WHERE token_hash=$1`, sha(token)).Scan(&uses); uses != 1 {
		t.Fatalf("the refused enrollment used the token: %d", uses)
	}

	// with the hub off: state says so, no console access to create, no handshakes
	s.wg = nil
	srv = httptest.NewServer(s.AdminHandler()) // the WireGuard filter is decided when the handler is built
	defer srv.Close()
	if code, st := call(root, "GET", "/api/v1/wireguard", ""); code != 200 || st["enabled"] != false {
		t.Fatalf("state with the hub off: %d %v", code, st)
	}
	if code, _ := call(root, "POST", "/api/v1/wireguard/admin-peers", `{}`); code != http.StatusConflict {
		t.Fatalf("create with the hub off: %d", code)
	}
	if code, d := call(tenantA, "GET", "/api/v1/devices/d1/detail", ""); code != 200 || d["tunnel"] != nil { // X11: no tunnel without the hub
		t.Fatalf("device tunnel with the hub off: %d %v", code, d["tunnel"])
	}
}
