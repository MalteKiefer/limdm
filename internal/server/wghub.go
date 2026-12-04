package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// WireGuard hub: the server runs the interface limdm0, every device,
// enrolling installer and admin gets one /32 of the pool, and the agent and
// console listeners can be bound to the hub address so no LiMDM port but the
// UDP one is public. Peers live in wg_peers; every instance keeps its
// interface in line with the live rows (wgSync), woken by NOTIFY limdm_wg
// and once a minute.

// WGConfig is the hub configuration; off without LIMDM_WG_ENDPOINT.
type WGConfig struct {
	Endpoint string       // public host:port written into the configs
	Port     int          // UDP listen port
	Pool     netip.Prefix // peer addresses
	Hub      netip.Addr   // the server's address, the first of the pool
	Iface    string
	Required bool // refuse requests that do not come through the tunnel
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
	if v := os.Getenv("LIMDM_WG_REQUIRED"); v != "" {
		if c.Required, err = strconv.ParseBool(v); err != nil {
			return c, errors.New("LIMDM_WG_REQUIRED must be true or false")
		}
	}
	if c.Required && !c.on() {
		return c, errors.New("LIMDM_WG_REQUIRED needs the hub: set LIMDM_WG_ENDPOINT")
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

// wgPeer is a live peer as the source checks see it.
type wgPeer struct{ kind, device string }

type wgHub struct {
	cfg     WGConfig
	key     wgtypes.Key
	applied map[wgtypes.Key]netip.Addr // on the interface; nil: replace everything at the next sync
	kick    chan struct{}
	peers   atomic.Pointer[map[netip.Addr]wgPeer] // live peers by address, for the source checks
}

func (h *wgHub) peer(a netip.Addr) (wgPeer, bool) {
	m := h.peers.Load()
	if m == nil {
		return wgPeer{}, false
	}
	p, ok := (*m)[a]
	return p, ok
}

// wgLink creates and addresses the interface (wgctrl cannot create links);
// wgConfigure sets key and peers. Variables so tests run without root.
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
	wgConfigure = func(iface string, c wgtypes.Config) error {
		cl, err := wgctrl.New()
		if err != nil {
			return err
		}
		defer func() { _ = cl.Close() }()
		return cl.ConfigureDevice(iface, c)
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

// startWG brings up the hub with the peers of the database; New calls it
// under the startup lock, so only one instance creates the key.
func (s *Server) startWG(ctx context.Context) error {
	key, err := loadWGKey(s.cfg.CADir, true)
	if err != nil {
		return err
	}
	c := s.cfg.WG
	s.wg = &wgHub{cfg: c, key: key, kick: make(chan struct{}, 1)}
	if err := wgLink(c.Iface, netip.PrefixFrom(c.Hub, c.Pool.Bits())); err != nil {
		return fmt.Errorf("WireGuard interface %s (the server needs CAP_NET_ADMIN and the wireguard kernel module): %w", c.Iface, err)
	}
	return s.wgSync(ctx)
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
// bootstrap peers of tokens that expired.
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
// the live peers on the interface, each allowed exactly its /32.
func (s *Server) wgSync(ctx context.Context) error {
	h := s.wg
	if err := s.wgReconcile(ctx); err != nil {
		s.log.Error("WireGuard peer revocation", "err", err) // the interface still follows the database
	}
	rows, err := s.db.Query(ctx, `SELECT kind, public_key, address, coalesce(device_id, '') FROM wg_peers WHERE revoked_at IS NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	want := map[wgtypes.Key]netip.Addr{}
	peers := map[netip.Addr]wgPeer{}
	for rows.Next() {
		var kind, pub, device string
		var addr netip.Prefix
		if err := rows.Scan(&kind, &pub, &addr, &device); err != nil {
			return err
		}
		k, err := wgtypes.ParseKey(pub)
		if err != nil {
			continue // never stored: keys are parsed before they are saved
		}
		want[k] = addr.Addr()
		peers[addr.Addr()] = wgPeer{kind, device}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	h.peers.Store(&peers) // the source checks follow the database even if the interface fails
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
	h.applied = want
	return nil
}

// wgReconcile revokes the peers whose reason to exist ended: the device was
// retired, deleted or wiped, the token revoked, expired or used up, the
// console account disabled, deleted or left without a role. Every instance
// runs it; the UPDATE lets only one of them revoke and audit a peer.
func (s *Server) wgReconcile(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT p.id, p.login, c.email IS NOT NULL OR l.name IS NOT NULL, coalesce(c.from_group, false), coalesce(c.oidc_groups, '{}')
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
	for _, r := range []struct{ why, cond string }{
		{"device retired, wiped or deleted", `kind = 'device' AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.id = p.device_id AND NOT d.retired AND d.wiped_at IS NULL)`},
		{"enrollment token revoked, expired or used up", `kind = 'bootstrap' AND NOT EXISTS (SELECT 1 FROM enroll_tokens t WHERE t.token_hash = p.token_hash AND t.uses_left > 0 AND t.expires_at > now())`},
		{"console account disabled, deleted or without role", `kind = 'admin' AND (id = ANY($1::bigint[]) OR EXISTS (SELECT 1 FROM dir_users u WHERE lower(u.email) = lower(p.login) AND NOT u.active))`},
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
// each; the hubs resync at the commit.
func wgRevoke(ctx context.Context, tx pgx.Tx, actor, why, cond string, args ...any) error {
	rows, err := tx.Query(ctx, `UPDATE wg_peers p SET revoked_at = now() WHERE revoked_at IS NULL AND (`+cond+`)
		RETURNING kind, host(address), coalesce(device_id, login, left(encode(token_hash, 'hex'), 12), '')`, args...)
	if err != nil {
		return err
	}
	type peer struct{ kind, addr, target string }
	gone, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (p peer, err error) {
		return p, r.Scan(&p.kind, &p.addr, &p.target)
	})
	if err != nil || len(gone) == 0 {
		return err
	}
	for _, p := range gone {
		if err := audit(ctx, tx, actor, "wg.peer.revoke", p.target, p.kind+" "+p.addr+": "+why); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `SELECT pg_notify('limdm_wg', '')`)
	return err
}

// wgNewPeer is a peer to add: a device, the bootstrap tunnel of a token or
// an admin's console access.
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

// addPeer allocates the lowest free pool address and adds the peer in tx;
// a device's earlier peer is replaced, a key in use refused.
func (c WGConfig) addPeer(ctx context.Context, tx pgx.Tx, actor string, p wgNewPeer) (int64, netip.Addr, error) {
	if p.device != "" {
		if err := wgRevoke(ctx, tx, actor, "replaced by the device's new peer", `kind = 'device' AND device_id = $1`, p.device); err != nil {
			return 0, netip.Addr{}, err
		}
	}
	// one allocation at a time across instances, until the commit
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockWGPool); err != nil {
		return 0, netip.Addr{}, err
	}
	var inUse bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE public_key = $1 AND revoked_at IS NULL)`, p.key.String()).Scan(&inUse); err != nil || inUse {
		return 0, netip.Addr{}, cmp.Or(err, errWGKeyInUse)
	}
	rows, err := tx.Query(ctx, `SELECT address FROM wg_peers WHERE revoked_at IS NULL`)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	used, err := pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
	if err != nil {
		return 0, netip.Addr{}, err
	}
	taken := map[netip.Addr]bool{}
	for _, u := range used {
		taken[u.Addr()] = true
	}
	// ponytail: a linear scan per new peer, fine for a /16; a free list if pools grow to millions
	var addr netip.Addr
	for a := c.Hub.Next(); c.Pool.Contains(a.Next()); a = a.Next() { // never the broadcast address
		if !taken[a] {
			addr = a
			break
		}
	}
	if !addr.IsValid() {
		return 0, addr, errors.New("the WireGuard pool (LIMDM_WG_POOL) has no free address")
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO wg_peers(kind, public_key, address, device_id, token_hash, login, note) VALUES ($1, $2, $3, NULLIF($4, ''), $5, NULLIF($6, ''), $7)
		RETURNING id`, p.kind, p.key.String(), netip.PrefixFrom(addr, 32), p.device, p.tokenHash, p.login, p.note).Scan(&id)
	if err != nil {
		return 0, addr, err
	}
	target := cmp.Or(p.device, p.login)
	if p.tokenHash != nil {
		target = fmt.Sprintf("%x", p.tokenHash)[:12]
	}
	if err := audit(ctx, tx, actor, "wg.peer.add", target, fmt.Sprintf("%s %s key %s", p.kind, addr, p.key)); err != nil {
		return 0, addr, err
	}
	_, err = tx.Exec(ctx, `SELECT pg_notify('limdm_wg', '')`)
	return id, addr, err
}

// wgDeviceKey checks the WireGuard key of an enroll request: required while
// the hub runs, and never the hub's own.
func (s *Server) wgDeviceKey(req api.EnrollRequest) (wgtypes.Key, error) {
	if s.wg == nil {
		return wgtypes.Key{}, nil
	}
	k, err := wgtypes.ParseKey(req.WGPublicKey)
	if err != nil || k == s.wg.key.PublicKey() {
		return k, errors.New("wg_public_key must be the device's WireGuard public key (base64, 32 bytes): the server runs the WireGuard hub")
	}
	return k, nil
}

// wgBootstrap adds the bootstrap peer of a new token and returns the bundle
// that carries its private key, the only copy.
func (s *Server) wgBootstrap(ctx context.Context, tx pgx.Tx, actor, token string) (*api.EnrollBundle, error) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	_, addr, err := s.wg.cfg.addPeer(ctx, tx, actor, wgNewPeer{kind: "bootstrap", key: k.PublicKey(), tokenHash: sha(token)})
	if err != nil {
		return nil, err
	}
	_, port, _ := net.SplitHostPort(s.cfg.AgentListen)
	return &api.EnrollBundle{Server: "https://" + net.JoinHostPort(s.wg.cfg.Hub.String(), cmp.Or(port, "8444")), Fingerprint: s.tlsCA().Fingerprint(),
		Token: token, Bootstrap: s.wg.cfg.tunnel(s.wg.key, addr), BootstrapKey: k.String()}, nil
}

// wgSource is the request's source address: the connection address, after
// a PROXY header or the X-Forwarded-For of a trusted proxy (clientIP).
func wgSource(r *http.Request) netip.Addr {
	a, _ := netip.ParseAddr(clientIP(r))
	return a.Unmap()
}

// wgLocal: the host itself, over loopback (an SSH port forward) or the hub
// address.
func (h *wgHub) local(a netip.Addr) bool { return a.IsLoopback() || a == h.cfg.Hub }

// wgAgentFilter applies the tunnel identities on the agent listener: a
// bootstrap address reaches only the enrollment routes, a device address
// only with that device's client certificate, an admin address nothing;
// with LIMDM_WG_REQUIRED nothing from outside the pool but the host itself.
func (s *Server) wgAgentFilter(next http.Handler) http.Handler {
	if s.wg == nil {
		return next
	}
	enrollRoutes := map[string]bool{"GET /api/v1/ca": true, "POST /api/v1/enroll": true, "POST /api/v1/enroll/check": true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := wgSource(r)
		p, isPeer := s.wg.peer(a)
		ok := true
		switch {
		case isPeer && p.kind == "bootstrap":
			ok = enrollRoutes[r.Method+" "+r.URL.Path]
		case isPeer && p.kind == "device":
			leaf, err := s.verifyDevice(r, true)
			ok = err == nil && leaf.Subject.CommonName == p.device
		case isPeer:
			ok = false // admin peers reach the console only
		case s.wg.local(a):
		case s.wg.cfg.Pool.Contains(a):
			ok = false // a peer revoked a moment ago
		default:
			ok = !s.wg.cfg.Required
		}
		if !ok {
			s.log.Warn("agent request refused by the WireGuard source check", "ip", a.String(), "path", logSafe(r.URL.Path))
			problem(w, http.StatusForbidden, "access from this network is not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// wgConsoleFilter keeps device and bootstrap peers off the console; with
// LIMDM_WG_REQUIRED only admin peers and the host itself (break glass over
// an SSH port forward) reach it.
func (s *Server) wgConsoleFilter(next http.Handler) http.Handler {
	if s.wg == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := wgSource(r)
		p, isPeer := s.wg.peer(a)
		ok := true
		switch {
		case isPeer:
			ok = p.kind == "admin"
		case s.wg.local(a):
		case s.wg.cfg.Pool.Contains(a):
			ok = false
		default:
			ok = !s.wg.cfg.Required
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
	id, addr, err := c.addPeer(ctx, tx, actor, wgNewPeer{kind: "admin", key: k.PublicKey(), login: login, note: note})
	if err != nil {
		return 0, "", err
	}
	t := c.tunnel(hubKey, addr)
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
