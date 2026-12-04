package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TestWGFix5Quota: slots of revoked tokens count toward the tenant's share,
// so a create and revoke loop hits it (Z0); with more than one tenant and
// no LIMDM_WG_TENANT_QUOTA each tenant gets the default share (Z13).
func TestWGFix5Quota(t *testing.T) {
	for _, c := range []struct{ quota, tenants, want int }{{0, 1, 0}, {0, 2, wgDefaultQuota}, {5, 3, 5}, {5, 1, 5}} {
		if got := (WGConfig{TenantQuota: c.quota}).quota(c.tenants); got != c.want {
			t.Errorf("quota %d with %d tenants: %d", c.quota, c.tenants, got)
		}
	}
	ctx := context.Background()
	s, _ := wgTestServer(t, nil)
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	s.db.Exec(ctx, `INSERT INTO tenants(id, name) VALUES (2, 'b')`)
	s.wg.cfg.TenantQuota = 10
	admin := session{Email: "root@firma.de", Role: "admin"}
	var ue *userError
	for i := range 3 {
		tok, _, err := s.createEnrollToken(withTenant(ctx, 2), admin, "loop", 0, 5, 1)
		if i == 2 {
			if !errors.As(err, &ue) || ue.Status != http.StatusConflict {
				t.Fatalf("third token of a create and revoke loop: %v", err)
			}
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := s.revokeEnrollToken(ctx, admin, sha(tok)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestWGFix5Hub: with the hub the agent listener reads no PROXY header and
// Settings refuse PROXY sources in the pool (Z2); the host never reaches
// the enrollment routes and is logged once (Z4); without a loadable filter
// every peer leaves the interface until one loads (Z6); admin peers skip
// the console's network lists only with the console only opt in (Z12).
func TestWGFix5Hub(t *testing.T) {
	ctx := context.Background()
	s, f := wgTestServer(t, nil)
	var logs bytes.Buffer
	s.log = slog.New(slog.NewTextHandler(&logs, nil))
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}

	// Z2
	ln, err := s.AgentListener("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ln.(proxyListener); ok {
		t.Fatal("the agent listener reads PROXY headers with the hub")
	}
	ln.Close()
	s.rt.Store(&runtimeState{set: Settings{StaleHours: 24, LocalLogin: true}})
	root := session{Email: "admin@firma.de", Role: "admin", Super: true}
	in := s.settings()
	in.Ops.AgentProxyFrom = []string{"10.88.5.0/24"}
	if _, err := s.saveSettings(ctx, root, "127.0.0.1", "operations", in); err == nil || !strings.Contains(err.Error(), "WireGuard pool") {
		t.Fatalf("PROXY source in the pool: %v", err)
	}
	in.Ops.AgentProxyFrom = []string{"192.0.2.0/24"}
	if _, err := s.saveSettings(ctx, root, "127.0.0.1", "operations", in); err != nil {
		t.Fatalf("PROXY source outside the pool: %v", err)
	}
	s.rt.Store(&runtimeState{set: Settings{}})

	// Z4
	h := s.AgentHandler()
	call := func(remote, method, path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, sock(httptest.NewRequest(method, path, strings.NewReader("{}")), remote))
		return w.Code
	}
	for _, p := range []string{"/api/v1/ca", "/api/v1/enroll/check"} {
		if c := call("10.88.0.1", map[bool]string{true: "GET", false: "POST"}[p == "/api/v1/ca"], p); c != http.StatusForbidden {
			t.Fatalf("%s from the host: %d", p, c)
		}
	}
	if c := call("10.88.0.1", "POST", "/api/v1/checkin"); c == http.StatusForbidden {
		t.Fatal("check in from the host refused by the source check")
	}
	if n := strings.Count(logs.String(), "from the host itself"); n != 1 {
		t.Fatalf("host requests logged %d times", n)
	}

	// an admin peer for Z6 and Z12
	s.db.Exec(ctx, `INSERT INTO console_users(email, role) VALUES ('ops@firma.de', 'admin')`)
	tx, _ := s.db.Begin(ctx)
	if _, _, err := s.wg.cfg.adminPeer(ctx, tx, s.wg.key, "cli", "ops@firma.de", "", ""); err != nil {
		t.Fatal(err)
	}
	tx.Commit(ctx)
	if err := s.wgSync(ctx); err != nil {
		t.Fatal(err)
	}
	var peerAddr string
	s.db.QueryRow(ctx, `SELECT host(address) FROM wg_peers WHERE kind = 'admin'`).Scan(&peerAddr)
	addr := netip.MustParseAddr(peerAddr)

	// Z12
	var got string
	mark := func(n string) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got = n })
	}
	cf := s.wgConsoleFilter(mark("filtered"), mark("unfiltered"))
	for _, only := range []bool{false, true} {
		s.wg.cfg.ConsoleOnly, got = only, ""
		cf.ServeHTTP(httptest.NewRecorder(), sock(httptest.NewRequest("GET", "/app/", nil), peerAddr))
		if want := map[bool]string{false: "filtered", true: "unfiltered"}[only]; got != want {
			t.Fatalf("admin peer, console only %v: %s", only, got)
		}
	}
	s.wg.cfg.ConsoleOnly = false

	// Z6: the table is there, its reload fails: the peers stay
	has := nftHasTable
	t.Cleanup(func() { nftHasTable = has })
	nftHasTable = func() bool { return true }
	f.failNft = true
	if err := s.wgSync(ctx); err == nil {
		t.Fatal("sync without nft succeeded")
	}
	if _, ok := s.wg.peer(addr); !ok || len(f.kernel) != 1 {
		t.Fatalf("a failed reload of a loaded filter took the peers off: %v", f.kernel)
	}
	// the table is gone and cannot be loaded: no peer stays on the interface
	nftHasTable = func() bool { return false }
	if err := s.wgSync(ctx); err == nil {
		t.Fatal("sync without nft succeeded")
	}
	if _, ok := s.wg.peer(addr); ok || len(f.kernel) != 0 || f.linkUp != true {
		t.Fatalf("peers on an unfiltered interface: %v link %v", f.kernel, f.linkUp)
	}
	f.failNft = false
	if err := s.wgSync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.wg.peer(addr); !ok || len(f.kernel) != 1 {
		t.Fatalf("peers not back once the filter loads: %v", f.kernel)
	}
}

// TestWGFix5Leftovers: a host starting with the hub off removes an interface
// with the hub key even when another host recorded the hub off, by the
// interface name the state keeps (Z8); a hub under a new
// LIMDM_WG_INTERFACE removes the old interface first.
func TestWGFix5Leftovers(t *testing.T) {
	ctx := context.Background()
	s, f := wgTestServer(t, map[string]string{"LIMDM_WG_INTERFACE": "hubold"})
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.recordWGState(ctx); err != nil {
		t.Fatal(err)
	}
	on := s.cfg.WG
	// another host records the hub off: the interface name stays
	s.cfg.WG = WGConfig{Iface: "limdmhub0"}
	if err := s.recordWGState(ctx); err != nil {
		t.Fatal(err)
	}
	old, err := s.checkWGState(ctx)
	if err != nil || old.On || old.Iface != "hubold" {
		t.Fatalf("recorded state after the hub went off: %+v %v", old, err)
	}
	// this host still has the interface with the hub key
	f.ops = nil
	if err := s.wgOff(old); err != nil || !slices.Contains(f.ops, "del") || !slices.Contains(f.ops, "nft") || f.nft[len(f.nft)-1] != wgDropTable {
		t.Fatalf("leftover not removed: %v %v", err, f.ops)
	}
	// nothing left: nothing done
	f.ops = nil
	if err := s.wgOff(old); err != nil || len(f.ops) != 0 {
		t.Fatalf("clean host: %v %v", err, f.ops)
	}

	// the hub under a new name: the interface of the old name goes first
	s.cfg.WG = on
	s.cfg.WG.Iface = "hubnew"
	s.stopWG()
	var deleted []string
	wgHubLinks = func(wgtypes.Key) ([]string, error) { return []string{"hubold", "hubnew"}, nil }
	wgLinkDel = func(n string) error {
		deleted = append(deleted, n)
		return nil
	}
	f.ops = nil
	if err := s.startWG(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(deleted, []string{"hubold"}) {
		t.Fatalf("interfaces removed at the start: %v", deleted)
	}
	wgHubLinks = func(wgtypes.Key) ([]string, error) { return nil, errors.New("operation not permitted") }
	if err := s.startWG(ctx); err == nil || !strings.Contains(err.Error(), "CAP_NET_ADMIN") {
		t.Fatalf("start without reading the interfaces: %v", err)
	}
}

// TestWGFix5Stray: an instance without the hub refuses the console too when
// the installation runs the hub with the console only opt in (Z10).
func TestWGFix5Stray(t *testing.T) {
	ctx := context.Background()
	s, _ := wgTestServer(t, nil)
	db := s.db
	for _, only := range []bool{false, true} {
		db.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('wg_state', jsonb_build_object('on', true, 'console_only', $1::boolean))
			ON CONFLICT (key) DO UPDATE SET value = excluded.value`, only)
		plain := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		plain.rt.Store(&runtimeState{set: Settings{}})
		if err := plain.wgStrayCheck(ctx); err != nil {
			t.Fatal(err)
		}
		var got bool
		h := plain.wgConsoleFilter(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got = true }), nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/app/", nil))
		if got == only || only && w.Code != http.StatusForbidden {
			t.Fatalf("console of a stray instance, console only %v: served %v %d", only, got, w.Code)
		}
		got = false
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/network/crl.pem", nil))
		if !got {
			t.Fatal("the CRL refused on a stray instance")
		}
	}
}

// TestWGFix5InstallScript: a device with its tunnel ignores a bundle before
// anything is installed; device.pem.new counts as enrolled and the service
// starts before a failure ends the script (Z11).
func TestWGFix5InstallScript(t *testing.T) {
	s := &Server{cfg: Config{PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", AgentListen: "10.88.0.1:8444", ReleaseRepo: "o/r",
		ReleaseKey: strings.Repeat("a", 64), WG: WGConfig{Endpoint: "vpn:1", Hub: netip.MustParseAddr("10.88.0.1"), Pool: netip.MustParsePrefix("10.88.0.0/16")}}}
	var err error
	if s.ca, err = loadOrCreateCA(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.installScript(w, httptest.NewRequest("GET", "/install.sh", nil))
	script := w.Body.String()
	skip := strings.Index(script, `grep -Eqs '"wg": *\{' /etc/limdm/agent.json`)
	if skip < 0 || skip > strings.Index(script, `check_bundle "$LIMDM_BUNDLE"`) || skip > strings.Index(script, "apt-get update") ||
		!strings.HasPrefix(script[skip:], "grep -Eqs '\"wg\": *\\{' /etc/limdm/agent.json; then\n            echo") || !strings.Contains(script[skip:skip+300], "exit 0") {
		t.Fatal("a device with its tunnel must skip the bundle before installing")
	}
	start, fail := strings.Index(script, "systemctl enable --now limdm-agent.service"), strings.Index(script, `echo "$failed" >&2`)
	if !strings.Contains(script, "[ ! -f /etc/limdm/device.pem.new ]") || start < 0 || fail < start {
		t.Fatal("the service must start before a failed enrollment ends the script")
	}
}
