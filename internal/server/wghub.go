package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// WireGuard hub: the server runs the interface limdm0, every device,
// enrolling installer and admin gets one /32 of the pool, and agents reach
// the agent listener only through it. Peers live in wg_peers; every
// instance keeps its interface and its nftables filter in line with the
// live rows (wgSync), woken by NOTIFY limdm_wg and once a minute.

// WGConfig is the hub configuration; off without LIMDM_WG_ENDPOINT. With the
// hub on, the agent listener takes requests only through the tunnel; the
// console stays public unless ConsoleOnly.
type WGConfig struct {
	Endpoint    string       // public host:port written into the configs
	Port        int          // UDP listen port
	Pool        netip.Prefix // peer addresses
	Hub         netip.Addr   // the server's address, the first of the pool
	Iface       string
	ConsoleOnly bool // LIMDM_WG_CONSOLE_ONLY: the console only for admin peers and the host
}

func (c WGConfig) on() bool { return c.Endpoint != "" }

var wgIfaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func wgConfigFromEnv() (WGConfig, error) {
	c := WGConfig{Endpoint: os.Getenv("LIMDM_WG_ENDPOINT"), Iface: envOr("LIMDM_WG_INTERFACE", "limdm0")}
	if c.Endpoint != "" {
		host, port, err := net.SplitHostPort(c.Endpoint)
		if p, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || p < 1 || p > 65535 {
			return c, errors.New("LIMDM_WG_ENDPOINT must be host:port, the public address of the WireGuard hub")
		}
	}
	var err error
	if c.Port, err = envInt("LIMDM_WG_LISTEN_PORT", 51820, 1, 65535); err != nil {
		return c, err
	}
	c.Pool, err = netip.ParsePrefix(envOr("LIMDM_WG_POOL", "10.88.0.0/16"))
	// IPv4 only, and room for the hub and at least one peer
	if err != nil || !c.Pool.Addr().Is4() || c.Pool != c.Pool.Masked() || c.Pool.Bits() < 8 || c.Pool.Bits() > 30 {
		return c, errors.New("LIMDM_WG_POOL must be an IPv4 network from /8 to /30, e.g. 10.88.0.0/16")
	}
	c.Hub = c.Pool.Addr().Next()
	if !wgIfaceRe.MatchString(c.Iface) {
		return c, errors.New("LIMDM_WG_INTERFACE must be an interface name of up to 15 letters, digits, _ . or -")
	}
	// LIMDM_WG_REQUIRED is implied by the hub (agents only through the
	// tunnel) and kept for configurations that set it
	if v := os.Getenv("LIMDM_WG_REQUIRED"); v != "" {
		req, err := strconv.ParseBool(v)
		switch {
		case err != nil:
			return c, errors.New("LIMDM_WG_REQUIRED must be true or false")
		case req && !c.on():
			return c, errors.New("LIMDM_WG_REQUIRED needs the hub: set LIMDM_WG_ENDPOINT")
		case !req && c.on():
			return c, errors.New("LIMDM_WG_REQUIRED=false is not possible with the hub: agents reach the server only through the tunnel (remove the setting; the console stays public unless LIMDM_WG_CONSOLE_ONLY=true)")
		}
	}
	if v := os.Getenv("LIMDM_WG_CONSOLE_ONLY"); v != "" {
		if c.ConsoleOnly, err = strconv.ParseBool(v); err != nil {
			return c, errors.New("LIMDM_WG_CONSOLE_ONLY must be true or false")
		}
	}
	if c.ConsoleOnly && !c.on() {
		return c, errors.New("LIMDM_WG_CONSOLE_ONLY needs the hub: set LIMDM_WG_ENDPOINT")
	}
	return c, nil
}

// tunnel is the configuration for a peer at addr.
func (c WGConfig) tunnel(hubKey wgtypes.Key, addr netip.Addr) api.WGTunnel {
	return api.WGTunnel{Address: netip.PrefixFrom(addr, 32).String(), ServerPublicKey: hubKey.PublicKey().String(), Endpoint: c.Endpoint,
		ServerAddress: c.Hub.String(), AllowedIPs: []string{netip.PrefixFrom(c.Hub, 32).String()}, Keepalive: 25}
}

// wgKeyFile holds the hub's private key in the CA directory, so backup and
// restore carry it and every instance with the same directory uses it.
const wgKeyFile = "wg-hub.key"

// loadWGKey reads the hub key; create makes it on first use.
func loadWGKey(dir string, create bool) (wgtypes.Key, error) {
	path := filepath.Join(dir, wgKeyFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		k, kerr := wgtypes.GeneratePrivateKey()
		if kerr != nil {
			return k, kerr
		}
		f, ferr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if ferr == nil {
			_, ferr = f.WriteString(k.String() + "\n")
			if cerr := f.Close(); ferr == nil {
				ferr = cerr
			}
			return k, ferr
		}
		if !errors.Is(ferr, os.ErrExist) {
			return k, ferr
		}
		b, err = os.ReadFile(path) // another process was faster
	}
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("WireGuard hub key: %w", err)
	}
	return wgtypes.ParseKey(strings.TrimSpace(string(b)))
}

// wgPeer is a live peer as the source checks see it. ending: its reason
// ended and it waits only for its last answer to get out (revoke_after).
type wgPeer struct {
	kind, device string
	key          wgtypes.Key
	ending       bool
}

// wgPeers are the peers on the interface, by address and by device.
type wgPeers struct {
	byAddr   map[netip.Addr]wgPeer
	byDevice map[string]netip.Addr
}

type wgHub struct {
	cfg          WGConfig
	key          wgtypes.Key
	agentPort    int
	consolePorts []int // the console listener and the public URL (a reverse proxy)
	kick         chan struct{}
	peers        atomic.Pointer[wgPeers] // for the source checks and the tunnel in poll answers

	mu      sync.Mutex                 // one sync at a time, none after stop
	applied map[wgtypes.Key]netip.Addr // on the interface; nil: replace everything at the next sync
	live    map[wgtypes.Key]netip.Addr // on the interface after the last successful configure
	fw      string                     // the nftables script applied last
	stopped bool
}

func (h *wgHub) peer(a netip.Addr) (wgPeer, bool) {
	m := h.peers.Load()
	if m == nil {
		return wgPeer{}, false
	}
	p, ok := m.byAddr[a]
	return p, ok
}

// wgLink creates and addresses the interface (wgctrl cannot create links),
// wgLinkExists tells whether it is there, wgConfigure sets key and peers,
// nftRun loads an nftables script. Variables so tests run without root.
var (
	wgLink = func(iface string, addr netip.Prefix) error {
		if _, err := net.InterfaceByName(iface); err != nil {
			if err := ipCmd("link", "add", "dev", iface, "type", "wireguard"); err != nil {
				return err
			}
		}
		if err := ipCmd("address", "replace", addr.String(), "dev", iface); err != nil {
			return err
		}
		return ipCmd("link", "set", "up", "dev", iface)
	}
	wgLinkExists = func(iface string) bool {
		_, err := net.InterfaceByName(iface)
		return err == nil
	}
	wgConfigure = func(iface string, c wgtypes.Config) error {
		cl, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer func() { _ = cl.Close() }()
		return cl.ConfigureDevice(iface, c)
	}
	nftRun = func(script string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
)

func ipCmd(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// wgTable is the hub's own nftables table; the hub never touches another
// (Docker, firewalld and ufw keep theirs).
const wgTable = "limdm_wg"

// rules is the nftables filter of the hub interface: peers reach the agent
// port of the hub address, admin peers also the console ports, nothing else
// of this host, and nothing is forwarded to or from the tunnel (Docker's
// published ports are DNAT and go through forward). The first two lines
// make the load atomic whether the table exists or not.
func (h *wgHub) rules(admins []netip.Addr) string {
	i := strconv.Quote(h.cfg.Iface)
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %[1]s {}\ndelete table inet %[1]s\ntable inet %[1]s {\n", wgTable)
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %s ct state established,related accept\n", i)
	fmt.Fprintf(&b, "\t\tiifname %s ip daddr %s tcp dport %d accept\n", i, h.cfg.Hub, h.agentPort)
	if len(admins) > 0 {
		a := make([]string, len(admins))
		for n, x := range admins {
			a[n] = x.String()
		}
		p := make([]string, len(h.consolePorts))
		for n, x := range h.consolePorts {
			p[n] = strconv.Itoa(x)
		}
		fmt.Fprintf(&b, "\t\tiifname %s ip saddr { %s } ip daddr %s tcp dport { %s } accept\n", i, strings.Join(a, ", "), h.cfg.Hub, strings.Join(p, ", "))
	}
	fmt.Fprintf(&b, "\t\tiifname %s drop\n\t}\n", i)
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %s drop\n\t\toifname %s drop\n\t}\n}\n", i, i)
	return b.String()
}

// listenPort is the port of a listen address or URL host, def without one.
func listenPort(hostport string, def int) int {
	_, p, err := net.SplitHostPort(hostport)
	if n, perr := strconv.Atoi(p); err == nil && perr == nil && n > 0 {
		return n
	}
	return def
}

// startWG brings up the hub with the peers of the database; New calls it
// under the startup lock, so only one instance creates the key. The filter
// comes first: the interface is never up without it.
func (s *Server) startWG(ctx context.Context) error {
	key, err := loadWGKey(s.cfg.CADir, true)
	if err != nil {
		return err
	}
	if err := s.checkWGKey(ctx, key); err != nil {
		return err
	}
	c := s.cfg.WG
	h := &wgHub{cfg: c, key: key, kick: make(chan struct{}, 1), agentPort: listenPort(s.cfg.AgentListen, 8444)}
	h.consolePorts = []int{listenPort(s.cfg.Listen, 8443)}
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Host != "" {
		h.consolePorts = append(h.consolePorts, listenPort(u.Host, 443))
	}
	slices.Sort(h.consolePorts)
	h.consolePorts = slices.Compact(h.consolePorts)
	s.wg = h
	h.fw = h.rules(nil)
	if err := nftRun(h.fw); err != nil {
		return fmt.Errorf("nftables filter for %s (the hub needs the nft command; without the filter every peer reaches every port of this host): %w", c.Iface, err)
	}
	if err := wgLink(c.Iface, netip.PrefixFrom(c.Hub, c.Pool.Bits())); err != nil {
		return fmt.Errorf("WireGuard interface %s (the server needs CAP_NET_ADMIN and the wireguard kernel module): %w", c.Iface, err)
	}
	return s.wgSync(ctx)
}

// checkWGKey makes every instance run the same hub key: agents trust one
// public key, an instance with its own would strand them (as checkSharedKeys
// for the CAs). The first instance records it.
func (s *Server) checkWGKey(ctx context.Context, key wgtypes.Key) error {
	pub := key.PublicKey().String()
	var stored string
	if err := s.db.QueryRow(ctx, `INSERT INTO settings(key, value) VALUES ('wg_hub_key', to_jsonb($1::text))
		ON CONFLICT (key) DO UPDATE SET key = settings.key RETURNING value #>> '{}'`, pub).Scan(&stored); err != nil {
		return err
	}
	if stored != pub {
		return fmt.Errorf("the WireGuard hub key %s in %s differs from the one the other server instances use: give every instance the same CA directory", wgKeyFile, s.cfg.CADir)
	}
	return nil
}

// stopWG takes the peers off the interface, then the filter: without peers
// nothing arrives, the other order would leave the interface open a moment.
// Close calls it at shutdown; a server started without the hub finds both
// gone.
func (s *Server) stopWG() {
	h := s.wg
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = true
	if err := wgConfigure(h.cfg.Iface, wgtypes.Config{ReplacePeers: true}); err != nil {
		s.log.Error("WireGuard: removing the peers at shutdown, the filter stays", "err", err)
		return
	}
	if err := nftRun("delete table inet " + wgTable + "\n"); err != nil {
		s.log.Error("WireGuard: removing the nftables filter at shutdown", "err", err)
	}
}

// wgKick asks the hub loop for a sync (a peer changed somewhere).
func (s *Server) wgKick() {
	if s.wg == nil {
		return
	}
	select {
	case s.wg.kick <- struct{}{}:
	default:
	}
}

// wgLoop syncs on every notification and once a minute, which also ends
// bootstrap peers of tokens that expired and peers whose grace ran out.
func (s *Server) wgLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wg.kick:
		}
		if err := s.wgSync(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("WireGuard sync", "err", err)
		}
	}
}

// wgSync revokes peers whose device, token or account is gone, then puts
// the live peers on the interface, each allowed exactly its /32, and the
// admin peers into the filter.
func (s *Server) wgSync(ctx context.Context) error {
	h := s.wg
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped {
		return nil
	}
	if err := s.wgReconcile(ctx); err != nil {
		s.log.Error("WireGuard peer revocation", "err", err) // the interface still follows the database
	}
	rows, err := s.db.Query(ctx, `SELECT kind, public_key, address, coalesce(device_id, ''), revoke_after IS NOT NULL FROM wg_peers WHERE revoked_at IS NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	want := map[wgtypes.Key]netip.Addr{}
	st := wgPeers{byAddr: map[netip.Addr]wgPeer{}, byDevice: map[string]netip.Addr{}}
	var admins []netip.Addr
	for rows.Next() {
		var p wgPeer
		var pub string
		var addr netip.Prefix
		if err := rows.Scan(&p.kind, &pub, &addr, &p.device, &p.ending); err != nil {
			return err
		}
		if p.key, err = wgtypes.ParseKey(pub); err != nil {
			continue // never stored: keys are parsed before they are saved
		}
		a := addr.Addr()
		want[p.key] = a
		st.byAddr[a] = p
		if p.device != "" {
			st.byDevice[p.device] = a
		}
		if p.kind == "admin" && !p.ending {
			admins = append(admins, a)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// the link may be gone (ip link del, a network restart): make it again
	// and put every peer on it
	if !wgLinkExists(h.cfg.Iface) {
		if err := wgLink(h.cfg.Iface, netip.PrefixFrom(h.cfg.Hub, h.cfg.Pool.Bits())); err != nil {
			return err
		}
		h.applied = nil
	}
	if err := s.wgApply(want); err != nil {
		// revocations count at once, new peers once they are on the interface
		for a, p := range st.byAddr {
			if h.live[p.key] != a {
				delete(st.byAddr, a)
				delete(st.byDevice, p.device)
			}
		}
		h.peers.Store(&st)
		return err
	}
	h.peers.Store(&st)
	slices.SortFunc(admins, netip.Addr.Compare)
	if fw := h.rules(admins); fw != h.fw {
		if err := nftRun(fw); err != nil {
			return fmt.Errorf("nftables filter: %w", err)
		}
		h.fw = fw
	}
	return nil
}

// wgApply puts want on the interface: the changes, or everything after a
// failure or a new link.
func (s *Server) wgApply(want map[wgtypes.Key]netip.Addr) error {
	h := s.wg
	var c wgtypes.Config
	if h.applied == nil {
		c.PrivateKey, c.ListenPort, c.ReplacePeers = &h.key, &h.cfg.Port, true
	}
	for k, a := range want {
		if old, ok := h.applied[k]; !ok || old != a {
			c.Peers = append(c.Peers, wgtypes.PeerConfig{PublicKey: k, ReplaceAllowedIPs: true,
				AllowedIPs: []net.IPNet{{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)}}})
		}
	}
	for k := range h.applied {
		if _, ok := want[k]; !ok {
			c.Peers = append(c.Peers, wgtypes.PeerConfig{PublicKey: k, Remove: true})
		}
	}
	if h.applied != nil && len(c.Peers) == 0 {
		return nil
	}
	if err := wgConfigure(h.cfg.Iface, c); err != nil {
		h.applied = nil
		return err
	}
	h.applied, h.live = want, want
	return nil
}

// wgTunnelOf is the current tunnel of a device for its poll and check in
// answers (a changed endpoint or hub key reaches the fleet), nil without one.
func (s *Server) wgTunnelOf(id string) *api.WGTunnel {
	if s.wg == nil {
		return nil
	}
	m := s.wg.peers.Load()
	if m == nil {
		return nil
	}
	a, ok := m.byDevice[id]
	if !ok {
		return nil
	}
	t := s.wg.cfg.tunnel(s.wg.key, a)
	return &t
}

// wgRetireDelivered: the device got its 410 (deviceAuth). Its peer stayed
// for that answer and goes two minutes later, once it left.
func (s *Server) wgRetireDelivered(ctx context.Context, id string) {
	if s.wg == nil {
		return
	}
	if _, err := s.db.Exec(ctx, `UPDATE wg_peers SET revoke_after = now() + interval '2 minutes'
		WHERE kind = 'device' AND device_id = $1 AND revoked_at IS NULL AND (revoke_after IS NULL OR revoke_after > now() + interval '2 minutes')`, id); err != nil {
		s.log.Error("WireGuard: recording the delivered retire answer", "device", id, "err", err)
	}
}

// wgReconcile revokes the peers whose reason to exist ended: the device was
// retired or deleted (after its 410 got out, at the latest after 30 days)
// or wiped an hour ago (its final reports), the token revoked, expired or
// used up, a bootstrap slot used (two minutes after, for the enroll
// answer), the console account disabled, deleted, without role or its
// tenant disabled, or deleted in the directory. Every instance runs it; the
// UPDATE lets only one of them revoke and audit a peer.
func (s *Server) wgReconcile(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT p.id, p.login, (c.email IS NOT NULL OR l.name IS NOT NULL)
			AND NOT EXISTS (SELECT 1 FROM tenants t WHERE t.disabled AND t.id = coalesce(c.tenant_id, l.tenant_id)),
			coalesce(c.from_group, false), coalesce(c.oidc_groups, '{}')
		FROM wg_peers p LEFT JOIN console_users c ON c.email = p.login AND NOT c.disabled
		LEFT JOIN local_admins l ON $1 || l.name = p.login AND NOT l.disabled
		WHERE p.kind = 'admin' AND p.revoked_at IS NULL`, localPrefix)
	if err != nil {
		return err
	}
	type admin struct {
		id               int64
		login            string
		enabled, fromGrp bool
		claim            []string
	}
	admins, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (a admin, err error) {
		return a, r.Scan(&a.id, &a.login, &a.enabled, &a.fromGrp, &a.claim)
	})
	if err != nil {
		return err
	}
	gone := []int64{}
	for _, a := range admins {
		if a.enabled && a.fromGrp { // the role follows the directory groups (account)
			role, _, err := s.groupRole(ctx, a.login, a.claim)
			if err != nil {
				continue // a lookup failure is not a lost role
			}
			a.enabled = role != ""
		}
		if !a.enabled {
			gone = append(gone, a.id)
		}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// a retired or deleted device keeps its peer for the 410 that makes the
	// agent release its management (deviceAuth, wgRetireDelivered)
	if _, err := tx.Exec(ctx, `UPDATE wg_peers p SET revoke_after = now() + interval '30 days'
		WHERE kind = 'device' AND revoked_at IS NULL AND revoke_after IS NULL
		AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.id = p.device_id AND NOT d.retired)`); err != nil {
		return err
	}
	for _, r := range []struct{ why, cond string }{
		{"device retired or deleted: its retire answer delivered or 30 days passed", `kind = 'device' AND revoke_after <= now()`},
		{"device wiped an hour ago", `kind = 'device' AND EXISTS (SELECT 1 FROM devices d WHERE d.id = p.device_id AND d.wiped_at < now() - interval '1 hour')`},
		{"enrollment slot used, or the token revoked, expired or used up", `kind = 'bootstrap' AND (revoke_after <= now() OR revoke_after IS NULL AND NOT EXISTS (SELECT 1 FROM enroll_tokens t
			WHERE t.token_hash = p.token_hash AND t.uses_left > 0 AND t.expires_at > now() AND t.tenant_id IN (SELECT id FROM tenants WHERE NOT disabled)))`},
		{"console account disabled, deleted or without role, its tenant disabled, or deleted in the directory", `kind = 'admin' AND (id = ANY($1::bigint[]) OR revoke_after <= now()
			OR EXISTS (SELECT 1 FROM dir_users u WHERE lower(u.email) = lower(p.login) AND NOT u.active))`},
	} {
		args := []any{}
		if strings.Contains(r.cond, "$1") {
			args = append(args, gone)
		}
		if err := wgRevoke(ctx, tx, "system", r.why, r.cond, args...); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// wgRevoke revokes the live peers matching cond (on wg_peers p) and files
// each under the tenant of its device, token or account; the hubs resync
// at the commit.
func wgRevoke(ctx context.Context, tx pgx.Tx, actor, why, cond string, args ...any) error {
	rows, err := tx.Query(ctx, `UPDATE wg_peers p SET revoked_at = now() WHERE revoked_at IS NULL AND (`+cond+`)
		RETURNING kind, host(address), coalesce(device_id, login, left(encode(token_hash, 'hex'), 12), ''),
		coalesce((SELECT tenant_id FROM devices WHERE id = p.device_id), (SELECT tenant_id FROM enroll_tokens WHERE token_hash = p.token_hash),
			(SELECT tenant_id FROM console_users WHERE email = p.login), (SELECT tenant_id FROM local_admins WHERE 'local:' || name = p.login), 0)`, args...)
	if err != nil {
		return err
	}
	type peer struct {
		kind, addr, target string
		tenant             int64
	}
	gone, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (p peer, err error) {
		return p, r.Scan(&p.kind, &p.addr, &p.target, &p.tenant)
	})
	if err != nil || len(gone) == 0 {
		return err
	}
	for _, p := range gone {
		if err := audit(withAuditTenant(ctx, p.tenant), tx, actor, "wg.peer.revoke", p.target, p.kind+" "+p.addr+": "+why); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `SELECT pg_notify('limdm_wg', '')`)
	return err
}

// wgNewPeer is a peer to add: a device, a bootstrap slot of a token or an
// admin's console access.
type wgNewPeer struct {
	kind      string
	key       wgtypes.Key // public
	device    string
	tokenHash []byte
	login     string
	note      string
}

// errWGKeyInUse: a live peer has the key. Never replaced: anyone with an
// enrollment token could otherwise end another device's tunnel by sending
// its public key, and agents make a fresh key for every enrollment.
var errWGKeyInUse = errors.New("the WireGuard key is already in use by another peer")

// wgQuarantine: a revoked address is not handed out again for this long,
// so a packet or a source map entry of the old peer never meets a new one.
const wgQuarantine = "10 minutes"

// addPeers allocates the lowest free pool addresses and adds the peers of
// one kind in tx under one audit entry; a device's earlier peer is
// replaced, a key in use refused.
func (c WGConfig) addPeers(ctx context.Context, tx pgx.Tx, actor string, ps []wgNewPeer) ([]int64, []netip.Addr, error) {
	keys := make([]string, len(ps))
	for i, p := range ps {
		keys[i] = p.key.String()
		if p.device != "" {
			if err := wgRevoke(ctx, tx, actor, "replaced by the device's new peer", `kind = 'device' AND device_id = $1`, p.device); err != nil {
				return nil, nil, err
			}
		}
	}
	// one allocation at a time across instances, until the commit
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockWGPool); err != nil {
		return nil, nil, err
	}
	var inUse bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE public_key = ANY($1) AND revoked_at IS NULL)`, keys).Scan(&inUse); err != nil || inUse {
		return nil, nil, cmp.Or(err, errWGKeyInUse)
	}
	rows, err := tx.Query(ctx, `SELECT address FROM wg_peers WHERE revoked_at IS NULL OR revoked_at > now() - interval '`+wgQuarantine+`'`)
	if err != nil {
		return nil, nil, err
	}
	used, err := pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
	if err != nil {
		return nil, nil, err
	}
	taken := map[netip.Addr]bool{}
	for _, u := range used {
		taken[u.Addr()] = true
	}
	// ponytail: a linear scan per call, fine for a /16; a free list if pools grow to millions
	addrs := make([]netip.Addr, 0, len(ps))
	for a := c.Hub.Next(); len(addrs) < len(ps) && c.Pool.Contains(a.Next()); a = a.Next() { // never the broadcast address
		if !taken[a] {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) < len(ps) {
		return nil, nil, errors.New("the WireGuard pool (LIMDM_WG_POOL) has no free address")
	}
	ids := make([]int64, len(ps))
	for i, p := range ps {
		err = tx.QueryRow(ctx, `INSERT INTO wg_peers(kind, public_key, address, device_id, token_hash, login, note) VALUES ($1, $2, $3, NULLIF($4, ''), $5, NULLIF($6, ''), $7)
			RETURNING id`, p.kind, keys[i], netip.PrefixFrom(addrs[i], 32), p.device, p.tokenHash, p.login, p.note).Scan(&ids[i])
		if err != nil {
			return nil, nil, err
		}
	}
	p := ps[0]
	target := cmp.Or(p.device, p.login)
	if p.tokenHash != nil {
		target = fmt.Sprintf("%x", p.tokenHash)[:12]
	}
	// a short key fingerprint: enough to match the interface, no key material in the log
	detail := fmt.Sprintf("%s %s key %.8s", p.kind, addrs[0], keys[0])
	if len(ps) > 1 {
		detail = fmt.Sprintf("%s %d slots from %s to %s", p.kind, len(ps), addrs[0], addrs[len(addrs)-1])
	}
	if err := audit(ctx, tx, actor, "wg.peer.add", target, detail); err != nil {
		return nil, nil, err
	}
	_, err = tx.Exec(ctx, `SELECT pg_notify('limdm_wg', '')`)
	return ids, addrs, err
}

// wgBundleHint: a device enrolls through the bootstrap tunnel of the
// enrollment bundle while the hub runs.
const wgBundleHint = "this server takes agents only through its WireGuard hub (enrollment needs wg_public_key): enroll with the enrollment bundle from the console (limdm-agent enroll --bundle FILE, or install.sh with LIMDM_BUNDLE)"

// wgDeviceKey checks the WireGuard key of an enroll request: required while
// the hub runs, and never the hub's own.
func (s *Server) wgDeviceKey(req api.EnrollRequest) (wgtypes.Key, error) {
	if s.wg == nil {
		return wgtypes.Key{}, nil
	}
	k, err := wgtypes.ParseKey(req.WGPublicKey)
	if err != nil || k == s.wg.key.PublicKey() {
		return k, errors.New("wg_public_key must be the device's WireGuard public key, " + wgBundleHint)
	}
	return k, nil
}

// wgMaxSlots bounds the live bootstrap slots of a tenant, so enrollment
// tokens cannot drain the pool the devices need.
const wgMaxSlots = 1000

// wgBootstrap adds one bootstrap slot per use of a new token and returns
// the bundle that carries their private keys, the only copy.
func (s *Server) wgBootstrap(ctx context.Context, tx pgx.Tx, actor, token string, uses int, tenant int64) (*api.EnrollBundle, error) {
	n := min(uses, tokenHardUses)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockWGPool); err != nil {
		return nil, err
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM wg_peers p JOIN enroll_tokens t ON t.token_hash = p.token_hash
		WHERE p.kind = 'bootstrap' AND p.revoked_at IS NULL AND t.tenant_id = $1`, tenant).Scan(&open); err != nil {
		return nil, err
	}
	if open+n > wgMaxSlots {
		return nil, &userError{http.StatusConflict, fmt.Sprintf("too many open enrollment slots: a tenant may hold %d (one per remaining token use); revoke unused enrollment tokens or create one with fewer uses", wgMaxSlots)}
	}
	privs := make([]wgtypes.Key, n)
	ps := make([]wgNewPeer, n)
	for i := range ps {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		privs[i], ps[i] = k, wgNewPeer{kind: "bootstrap", key: k.PublicKey(), tokenHash: sha(token)}
	}
	_, addrs, err := s.wg.cfg.addPeers(ctx, tx, actor, ps)
	if err != nil {
		return nil, err
	}
	b := &api.EnrollBundle{Server: "https://" + net.JoinHostPort(s.wg.cfg.Hub.String(), strconv.Itoa(s.wg.agentPort)), Fingerprint: s.tlsCA().Fingerprint(),
		Token: token, Bootstrap: s.wg.cfg.tunnel(s.wg.key, addrs[0])}
	b.Bootstrap.Address = "" // each slot brings its own
	for i, a := range addrs {
		b.Slots = append(b.Slots, api.BootstrapSlot{Address: netip.PrefixFrom(a, 32).String(), PrivateKey: privs[i].String()})
	}
	return b, nil
}

// wgSlotUsed: the bootstrap slot an enrollment came through goes two
// minutes after the commit, when the answer is out.
func (s *Server) wgSlotUsed(ctx context.Context, tx pgx.Tx, r *http.Request, tokenHash []byte) error {
	if s.wg == nil {
		return nil
	}
	a := wgSource(r)
	if p, ok := s.wg.peer(a); !ok || p.kind != "bootstrap" {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE wg_peers SET revoke_after = now() + interval '2 minutes'
		WHERE kind = 'bootstrap' AND address = $1 AND token_hash = $2 AND revoked_at IS NULL AND revoke_after IS NULL`, netip.PrefixFrom(a, 32), tokenHash)
	return err
}

// wgSource is the request's source address: the connection address, after
// a PROXY header or the X-Forwarded-For of a trusted proxy (clientIP).
func wgSource(r *http.Request) netip.Addr {
	a, _ := netip.ParseAddr(clientIP(r))
	return a.Unmap()
}

// wgAgentFilter applies the tunnel identities on the agent listener: a
// bootstrap address reaches only the enrollment routes, a device address
// only with that device's client certificate (a retired one only the 410
// of deviceAuth), an admin address nothing, and nothing from outside the
// pool but the host itself through the hub address (break glass).
func (s *Server) wgAgentFilter(next http.Handler) http.Handler {
	if s.wg == nil {
		return next
	}
	enrollRoutes := map[string]bool{"GET /api/v1/ca": true, "POST /api/v1/enroll": true, "POST /api/v1/enroll/check": true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := wgSource(r)
		p, isPeer := s.wg.peer(a)
		route := enrollRoutes[r.Method+" "+r.URL.Path]
		ok := true
		switch {
		case isPeer && p.kind == "bootstrap":
			ok = route && !p.ending
		case isPeer && p.kind == "device":
			leaf, err := s.verifyDevice(r, true)
			ok = err == nil && leaf.Subject.CommonName == p.device && (!p.ending || !route)
		case isPeer:
			ok = false // admin peers reach the console only
		case a == s.wg.cfg.Hub:
			// only the host holds the hub address: peers cannot send from it
			// (WireGuard allows each its /32), other interfaces drop it as a
			// martian. A local reverse proxy on loopback does not count.
		default:
			ok = false // outside the tunnel, or a peer revoked a moment ago
		}
		if !ok {
			s.log.Warn("agent request refused by the WireGuard source check", "ip", a.String(), "path", logSafe(r.URL.Path))
			// 403 tells an installer to try its next bootstrap slot; an
			// enrollment from outside the tunnel is a request error (400,
			// wg_public_key: the agent points to the bundle)
			if !isPeer && route && !s.wg.cfg.Pool.Contains(a) {
				problem(w, http.StatusBadRequest, wgBundleHint)
				return
			}
			problem(w, http.StatusForbidden, "access from this network is not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// wgConsoleFilter keeps device and bootstrap peers off the console; with
// LIMDM_WG_CONSOLE_ONLY only admin peers and the host itself (break glass:
// an SSH port forward to the hub address) reach it. Health checks, SCIM,
// metrics, the install script and the CRL stay open for the machines that
// use them.
func (s *Server) wgConsoleFilter(next http.Handler) http.Handler {
	if s.wg == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; consoleOpenPath(p) || p == "/metrics" || p == "/network/crl.pem" {
			next.ServeHTTP(w, r)
			return
		}
		a := wgSource(r)
		p, isPeer := s.wg.peer(a)
		ok := true
		switch {
		case isPeer:
			ok = p.kind == "admin" && !p.ending
		case a == s.wg.cfg.Hub: // the host itself, as on the agent listener
		case s.wg.cfg.Pool.Contains(a):
			ok = false
		default:
			ok = !s.wg.cfg.ConsoleOnly
		}
		if !ok {
			s.log.Warn("console request refused by the WireGuard source check", "ip", a.String())
			s.errorPage(w, r, session{}, http.StatusForbidden, "access from this network is not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// WGAdmin is limdm-server wg-admin: break glass console access when no
// admin can reach the console. add prints a wg-quick configuration with a
// key made here and shown once, list the live peers, revoke ends one.
func WGAdmin(ctx context.Context, databaseURL, op, arg string) (string, error) {
	c, err := wgConfigFromEnv()
	if err != nil {
		return "", err
	}
	if !c.on() {
		return "", errors.New("the WireGuard hub is off: set LIMDM_WG_ENDPOINT (use -env)")
	}
	caDir := envOr("LIMDM_CA_DIR", "/var/lib/limdm-server/ca")
	hubKey, err := loadWGKey(caDir, false)
	if err != nil {
		return "", fmt.Errorf("%w (start the server with the hub once first)", err)
	}
	pc, err := pgxPoolConfig(databaseURL, 4)
	if err != nil {
		return "", err
	}
	db, err := newPool(ctx, pc)
	if err != nil {
		return "", err
	}
	defer db.Close()
	if err := migrate(ctx, db); err != nil {
		return "", err
	}
	if op == "list" {
		return wgList(ctx, db)
	}
	if op != "add" && op != "revoke" {
		return "", errors.New("operation must be add, list or revoke")
	}
	if err := cliAuditKey(ctx, db, caDir); err != nil {
		return "", err
	}
	actor := "cli:" + os.Getenv("USER")
	tx, err := db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if op == "revoke" {
		id, err := strconv.ParseInt(arg, 10, 64)
		if err != nil {
			return "", errors.New("revoke needs the peer id (wg-admin list)")
		}
		var live bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE id=$1 AND revoked_at IS NULL)`, id).Scan(&live); err != nil || !live {
			return "", cmp.Or(err, fmt.Errorf("no live peer %d", id))
		}
		if err := wgRevoke(ctx, tx, actor, "revoked on the command line", `id = $1`, id); err != nil {
			return "", err
		}
		return fmt.Sprintf("peer %d revoked\n", id), tx.Commit(ctx)
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM console_users WHERE email=$1 AND NOT disabled)
		OR EXISTS(SELECT 1 FROM local_admins WHERE $2 || name = $1 AND NOT disabled)`, arg, localPrefix).Scan(&ok); err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("add needs an enabled console account: its email, or local:NAME for a local admin")
	}
	_, conf, err := c.adminPeer(ctx, tx, hubKey, actor, arg, "")
	if err != nil {
		return "", err
	}
	return conf, tx.Commit(ctx)
}

// adminPeer adds console access for login in tx and returns its id and
// wg-quick configuration; the private key exists only in that text.
func (c WGConfig) adminPeer(ctx context.Context, tx pgx.Tx, hubKey wgtypes.Key, actor, login, note string) (int64, string, error) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return 0, "", err
	}
	ids, addrs, err := c.addPeers(ctx, tx, actor, []wgNewPeer{{kind: "admin", key: k.PublicKey(), login: login, note: note}})
	if err != nil {
		return 0, "", err
	}
	id, t := ids[0], c.tunnel(hubKey, addrs[0])
	return id, fmt.Sprintf(`# LiMDM console access for %s (peer %d). The private key is shown only now and
# stored nowhere: save this as /etc/wireguard/limdm.conf (mode 0600) and run
# wg-quick up limdm, then open the console at the hub address %s.
[Interface]
PrivateKey = %s
Address = %s

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s
PersistentKeepalive = %d
`, login, id, t.ServerAddress, k, t.Address, t.ServerPublicKey, t.Endpoint, strings.Join(t.AllowedIPs, ", "), t.Keepalive), nil
}

func wgList(ctx context.Context, db *pgxpool.Pool) (string, error) {
	rows, err := db.Query(ctx, `SELECT id, kind, host(address), coalesce(device_id, login, left(encode(token_hash, 'hex'), 12), ''), created_at
		FROM wg_peers WHERE revoked_at IS NULL ORDER BY id`)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	var id int64
	var kind, addr, who string
	var at time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &kind, &addr, &who, &at}, func() error {
		fmt.Fprintf(&b, "%-6d %-9s %-15s %-40s %s\n", id, kind, addr, who, at.UTC().Format(time.RFC3339))
		return nil
	})
	return b.String(), err
}
