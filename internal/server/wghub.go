package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	mathbits "math/bits"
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

// WireGuard hub: the server runs the interface limdmhub0, every device,
// enrolling installer and admin gets one /32 of the pool, and agents reach
// the agent listener only through it. Peers live in wg_peers; every
// instance keeps its interface and its nftables filter in line with the
// live rows and checks the kernel state (wgSync), woken by NOTIFY limdm_wg
// and once a minute.

// WGConfig is the hub configuration; off without LIMDM_WG_ENDPOINT. With the
// hub on, the agent listener takes requests only through the tunnel; the
// console stays public unless ConsoleOnly.
type WGConfig struct {
	Endpoint    string       // public host:port written into the configs
	Port        int          // UDP listen port
	Pool        netip.Prefix // peer addresses
	Hub         netip.Addr   // the server's address, the first of the pool
	Iface       string
	MTU         int  // LIMDM_WG_MTU of the hub interface and admin configs
	TenantQuota int  // LIMDM_WG_TENANT_QUOTA: addresses a tenant may hold, live and quarantined; 0: wgDefaultQuota with more than one tenant, else only the pool
	ConsoleOnly bool // LIMDM_WG_CONSOLE_ONLY: the console only for admin peers and the host
	Force       bool // LIMDM_WG_FORCE: start although the change cuts off devices with a tunnel (they enroll again)
}

func (c WGConfig) on() bool { return c.Endpoint != "" }

var wgIfaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// agentIface is the agent's own tunnel: a server that is also a managed
// device would have its hub and its agent fight over one interface.
const agentIface = "limdm0"

func wgConfigFromEnv() (WGConfig, error) {
	c := WGConfig{Endpoint: os.Getenv("LIMDM_WG_ENDPOINT"), Iface: envOr("LIMDM_WG_INTERFACE", "limdmhub0")}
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
	if c.MTU, err = envInt("LIMDM_WG_MTU", 1420, 1280, 9000); err != nil {
		return c, err
	}
	if c.TenantQuota, err = envInt("LIMDM_WG_TENANT_QUOTA", 0, 0, 1<<24); err != nil {
		return c, err
	}
	c.Pool, err = netip.ParsePrefix(envOr("LIMDM_WG_POOL", "10.88.0.0/16"))
	// IPv4 inside one private range (the agent accepts only private tunnel
	// addresses: another pool would fail every enrollment), room for the
	// hub and at least one peer
	if err != nil || !c.Pool.Addr().Is4() || c.Pool != c.Pool.Masked() || c.Pool.Bits() > 30 || !slices.ContainsFunc(rfc1918, func(b netip.Prefix) bool {
		return b.Bits() <= c.Pool.Bits() && b.Contains(c.Pool.Addr())
	}) {
		return c, errors.New("LIMDM_WG_POOL must be an IPv4 network up to /30 inside one private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) that no device network uses, e.g. 10.88.0.0/16")
	}
	c.Hub = c.Pool.Addr().Next()
	if !wgIfaceRe.MatchString(c.Iface) || c.Iface == "." || c.Iface == ".." {
		return c, errors.New("LIMDM_WG_INTERFACE must be an interface name of up to 15 letters, digits, _ . or -")
	}
	if c.Iface == agentIface {
		return c, errors.New("LIMDM_WG_INTERFACE must not be limdm0, the tunnel of the LiMDM agent (default limdmhub0)")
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
	for _, b := range []struct {
		env string
		v   *bool
	}{{"LIMDM_WG_CONSOLE_ONLY", &c.ConsoleOnly}, {"LIMDM_WG_FORCE", &c.Force}} {
		if v := os.Getenv(b.env); v != "" {
			if *b.v, err = strconv.ParseBool(v); err != nil {
				return c, fmt.Errorf("%s must be true or false", b.env)
			}
		}
	}
	if c.ConsoleOnly && !c.on() {
		return c, errors.New("LIMDM_WG_CONSOLE_ONLY needs the hub: set LIMDM_WG_ENDPOINT")
	}
	return c, nil
}

var rfc1918 = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

// wgConsoleCheck: with LIMDM_WG_CONSOLE_ONLY the console listener must be
// reached directly through the tunnel, since only the socket names an
// admin peer. A reverse proxy hides it (every request would come from the
// proxy), and a listener off the hub address is out of the tunnel's reach.
func wgConsoleCheck(c WGConfig, listen string, proxies []netip.Prefix) error {
	if !c.ConsoleOnly {
		return nil
	}
	if len(proxies) > 0 {
		return errors.New("LIMDM_WG_CONSOLE_ONLY needs the console listener reached directly through the tunnel, no reverse proxy: remove LIMDM_TRUSTED_PROXIES")
	}
	host, _, err := net.SplitHostPort(listen)
	if a, perr := netip.ParseAddr(host); err == nil && (host == "" || perr == nil && (a.IsUnspecified() || a == c.Hub)) {
		return nil
	}
	return fmt.Errorf("LIMDM_LISTEN=%s: LIMDM_WG_CONSOLE_ONLY needs the console listener on the hub address %s or on all addresses, reached directly through the tunnel (no reverse proxy)", listen, c.Hub)
}

// wgListenCheck is the agent listener with the hub on: the hub address by
// default; all addresses pass (the nftables table and the source check
// keep the port closed outside the tunnel), another specific address not:
// it would offer the agent API where no tunnel leads.
func wgListenCheck(c WGConfig, listen string, set bool) (string, error) {
	if !set {
		return net.JoinHostPort(c.Hub.String(), "8444"), nil
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return listen, fmt.Errorf("LIMDM_AGENT_LISTEN: %w", err)
	}
	if a, err := netip.ParseAddr(host); host == "" || err == nil && (a.IsUnspecified() || a == c.Hub) {
		return listen, nil
	}
	return listen, fmt.Errorf("LIMDM_AGENT_LISTEN=%s: with the WireGuard hub the agent listener binds the hub address %s (the default) or all addresses, no other", listen, c.Hub)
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
		ferr := writeFileSync(path, []byte(k.String()+"\n"), 0o600, true)
		if ferr == nil {
			return k, nil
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
	token        []byte // a bootstrap slot's token hash: the slot enrolls only with it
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
	peers        atomic.Pointer[wgPeers]              // for the source checks and the tunnel in poll answers
	hs           atomic.Pointer[map[string]time.Time] // last handshakes by public key, read at each sync (console)

	mu      sync.Mutex                 // one sync at a time, none after stop
	applied map[wgtypes.Key]netip.Addr // on the interface; nil: replace everything at the next sync
	live    map[wgtypes.Key]netip.Addr // on the interface after the last successful configure
	resetAt map[wgtypes.Key]time.Time  // when a silent peer was last put back (wgCheckKernel)
	stopped bool

	hostSeen atomic.Bool // an agent request from the host was logged (wgAgentFilter)
}

func (h *wgHub) peer(a netip.Addr) (wgPeer, bool) {
	m := h.peers.Load()
	if m == nil {
		return wgPeer{}, false
	}
	p, ok := m.byAddr[a]
	return p, ok
}

// addr is the hub's address on its interface.
func (h *wgHub) addr() netip.Prefix { return netip.PrefixFrom(h.cfg.Hub, h.cfg.Pool.Bits()) }

// wgLinkStatus is what the kernel has under the hub's interface name.
type wgLinkStatus int

const (
	linkMissing wgLinkStatus = iota
	linkForeign              // an interface of another kind (a network card): never filtered, never taken over
	linkDrift                // the WireGuard interface, but down, without the hub address or with another MTU
	linkOK
)

// wgLink creates, addresses and raises the interface (wgctrl cannot create
// links), wgLinkState reads it, wgLinkDel removes it, wgConfigure sets key
// and peers, nftRun loads an nftables script. Variables so tests run
// without root.
var (
	wgLink = func(iface string, addr netip.Prefix, mtu int) error {
		if _, err := net.InterfaceByName(iface); err != nil {
			if err := ipCmd("link", "add", "dev", iface, "type", "wireguard"); err != nil {
				return err
			}
		}
		if err := ipCmd("address", "replace", addr.String(), "dev", iface); err != nil {
			return err
		}
		return ipCmd("link", "set", "dev", iface, "mtu", strconv.Itoa(mtu), "up")
	}
	wgLinkState = func(iface string, addr netip.Prefix, mtu int) wgLinkStatus {
		ifc, err := net.InterfaceByName(iface)
		if err != nil {
			return linkMissing
		}
		// the name is checked (wgIfaceRe, not . or ..)
		if b, _ := os.ReadFile("/sys/class/net/" + iface + "/uevent"); !bytes.Contains(b, []byte("DEVTYPE=wireguard")) {
			return linkForeign
		}
		if ifc.Flags&net.FlagUp == 0 || ifc.MTU != mtu {
			return linkDrift
		}
		as, _ := ifc.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(n.IP)
				ones, _ := n.Mask.Size()
				if netip.PrefixFrom(ip.Unmap(), ones) == addr {
					return linkOK
				}
			}
		}
		return linkDrift
	}
	wgLinkDel = func(iface string) error { return ipCmd("link", "del", "dev", iface) }
	// wgHubLinks lists the WireGuard interfaces of this host that run the
	// hub key: what a hub left under its recorded or an earlier name. It
	// fails without CAP_NET_ADMIN as soon as any WireGuard interface exists.
	wgHubLinks = func(key wgtypes.Key) ([]string, error) {
		cl, err := wgctrl.New()
		if err != nil {
			return nil, err
		}
		defer func() { _ = cl.Close() }()
		ds, err := cl.Devices()
		if err != nil {
			return nil, err
		}
		var names []string
		for _, d := range ds {
			if d.PrivateKey == key {
				names = append(names, d.Name)
			}
		}
		return names, nil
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
	// nftHasTable is the cheap check between syncs: is the table still loaded
	nftHasTable = func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "nft", "list", "table", "inet", wgTable).Run() == nil
	}
	// wgHostNets lists the IPv4 networks of the host by interface: its
	// addresses and the routes of the main table.
	// ponytail: /proc/net/route only, routes in other tables (policy routing
	// of a VPN) are not seen; read them over netlink if that matters
	wgHostNets = func() (map[string][]netip.Prefix, error) {
		ifs, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		nets := map[string][]netip.Prefix{}
		for _, ifc := range ifs {
			as, _ := ifc.Addrs()
			for _, a := range as {
				if n, ok := a.(*net.IPNet); ok {
					ip, _ := netip.AddrFromSlice(n.IP)
					if ones, _ := n.Mask.Size(); ip.Unmap().Is4() {
						nets[ifc.Name] = append(nets[ifc.Name], netip.PrefixFrom(ip.Unmap(), ones).Masked())
					}
				}
			}
		}
		b, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return nets, nil // not Linux: the addresses only
		}
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ..., hex in host byte order (little endian)
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 8 {
				continue
			}
			dst, err1 := strconv.ParseUint(f[1], 16, 32)
			mask, err2 := strconv.ParseUint(f[7], 16, 32)
			if bits := mathbits.OnesCount32(uint32(mask)); err1 == nil && err2 == nil && bits > 0 { // not the default route
				nets[f[0]] = append(nets[f[0]], netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(dst), byte(dst >> 8), byte(dst >> 16), byte(dst >> 24)}), bits).Masked())
			}
		}
		return nets, nil
	}
)

// wgHostOverlap refuses a pool that overlaps a network of another
// interface: the filter drops pool sources arriving anywhere but on the hub
// interface, which would cut the host off that LAN or VPN (and its SSH).
// The hub's own interface and the agent's tunnel (a server that is also a
// managed device) do not count.
func wgHostOverlap(c WGConfig) error {
	nets, err := wgHostNets()
	if err != nil {
		return fmt.Errorf("reading the host's networks: %w", err)
	}
	for ifc, ps := range nets {
		if ifc == c.Iface || ifc == agentIface || ifc == "lo" {
			continue
		}
		for _, p := range ps {
			if p.Overlaps(c.Pool) {
				return fmt.Errorf("LIMDM_WG_POOL %s overlaps the network %s of the interface %s on this host: choose a pool that neither this host nor any device network uses", c.Pool, p, ifc)
			}
		}
	}
	return nil
}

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

// wgDropTable removes the table whether it exists or not.
const wgDropTable = "table inet " + wgTable + " {}\ndelete table inet " + wgTable + "\n"

// rules is the nftables filter of the hub interface: peers reach the agent
// port of the hub address, admin peers also the console ports, nothing else
// of this host, nothing is forwarded to or from the tunnel (Docker's
// published ports are DNAT and go through forward), and the host opens no
// connection into the tunnel (it only answers). From any other interface
// nothing may claim a pool address, and the agent port is closed there even
// with the agent listener on all addresses. The first two lines make the
// load atomic whether the table exists or not.
func (h *wgHub) rules(admins []netip.Addr) string {
	i := strconv.Quote(h.cfg.Iface)
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %[1]s {}\ndelete table inet %[1]s\ntable inet %[1]s {\n", wgTable)
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname != { %s, \"lo\" } ip saddr %s drop\n", i, h.cfg.Pool)
	fmt.Fprintf(&b, "\t\tiifname != { %s, \"lo\" } tcp dport %d drop\n", i, h.agentPort)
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
	fmt.Fprintf(&b, "\t\tiifname %s drop\n\t\toifname %s drop\n\t}\n", i, i)
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\toifname %s ct state established,related accept\n\t\toifname %s drop\n\t}\n}\n", i, i)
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

// wgCapHint names what a hub needs from the host, for start errors.
const wgCapHint = "CAP_NET_ADMIN and AF_NETLINK from the drop in /usr/share/limdm/limdm-server-wireguard.conf (install it to /etc/systemd/system/limdm-server.service.d/wireguard.conf; https://docs.limdm.com/wireguard/server/)"

// startWG brings up the hub with the peers of the database; New calls it
// under the startup lock, so only one instance creates the key. The filter
// comes first: the interface is never up without it. A failed start takes
// down what it set up.
func (s *Server) startWG(ctx context.Context) error {
	key, err := loadWGKey(s.cfg.CADir, true)
	if err != nil {
		return err
	}
	if err := s.checkWGKey(ctx, key); err != nil {
		return err
	}
	c := s.cfg.WG
	h := &wgHub{cfg: c, key: key, kick: make(chan struct{}, 1), agentPort: listenPort(s.cfg.AgentListen, 8444), resetAt: map[wgtypes.Key]time.Time{}}
	h.consolePorts = []int{listenPort(s.cfg.Listen, 8443)}
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Host != "" {
		h.consolePorts = append(h.consolePorts, listenPort(u.Host, 443))
	}
	slices.Sort(h.consolePorts)
	h.consolePorts = slices.Compact(h.consolePorts)
	s.wg = h
	if host, _, _ := net.SplitHostPort(s.cfg.AgentListen); host == "" || host == "0.0.0.0" || host == "::" {
		s.log.Warn("WireGuard hub: the agent listener is on all addresses; the nftables table and the source check keep it closed outside the tunnel, binding it to the hub address (unset LIMDM_AGENT_LISTEN) closes it for good", "listen", s.cfg.AgentListen)
	}
	if wgLinkState(c.Iface, h.addr(), c.MTU) == linkForeign {
		return fmt.Errorf("the interface %s exists and is no WireGuard device: choose another LIMDM_WG_INTERFACE", c.Iface)
	}
	if err := wgHostOverlap(c); err != nil {
		return err
	}
	// the hub under an earlier LIMDM_WG_INTERFACE: it holds the listen port
	// and its peers would stay outside the new filter
	links, err := wgHubLinks(key)
	if err != nil {
		return fmt.Errorf("listing the WireGuard interfaces (the hub needs %s): %w", wgCapHint, err)
	}
	for _, l := range links {
		if l == c.Iface {
			continue
		}
		if err := wgLinkDel(l); err != nil {
			return fmt.Errorf("removing %s, the hub interface under an earlier LIMDM_WG_INTERFACE: %w", l, err)
		}
		s.log.Info("WireGuard: removed the hub interface of an earlier LIMDM_WG_INTERFACE", "interface", l)
	}
	if c.TenantQuota == 0 {
		var tenants int
		if err := s.db.QueryRow(ctx, `SELECT count(*) FROM tenants`).Scan(&tenants); err != nil {
			return err
		}
		if tenants > 1 {
			s.log.Info("WireGuard: LIMDM_WG_TENANT_QUOTA is 0 with more than one tenant: each tenant may hold the default share of the pool", "addresses", wgDefaultQuota)
		}
	}
	if err := nftRun(h.rules(nil)); err != nil {
		return fmt.Errorf("nftables filter for %s (the hub needs the nft command and %s; without the filter every peer reaches every port of this host): %w", c.Iface, wgCapHint, err)
	}
	if err := wgLink(c.Iface, h.addr(), c.MTU); err != nil {
		s.wgTeardown()
		return fmt.Errorf("WireGuard interface %s (the server needs %s and the wireguard kernel module): %w", c.Iface, wgCapHint, err)
	}
	if err := s.wgSync(ctx); err != nil {
		s.wgTeardown()
		return err
	}
	return nil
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
		return fmt.Errorf("the WireGuard hub key %s in %s differs from the one the other server instances use: give every instance the same CA directory. "+
			"After a deliberate key change (wg-hub.key lost or replaced; every device then enrolls again) remove the record with: DELETE FROM settings WHERE key = 'wg_hub_key' (https://docs.limdm.com/wireguard/server/)", wgKeyFile, s.cfg.CADir)
	}
	return nil
}

// wgState is the hub configuration of the installation, recorded at each
// start (settings wg_state): every instance runs the same, and a change
// that would cut off the devices needs LIMDM_WG_FORCE.
type wgState struct {
	On          bool   `json:"on"`
	Endpoint    string `json:"endpoint,omitempty"`
	Port        int    `json:"port,omitempty"`
	Pool        string `json:"pool,omitempty"`
	ConsoleOnly bool   `json:"console_only,omitempty"`
	Iface       string `json:"iface,omitempty"` // what a start with the hub off removes
}

func (c WGConfig) state() wgState {
	if !c.on() {
		return wgState{}
	}
	return wgState{On: true, Endpoint: c.Endpoint, Port: c.Port, Pool: c.Pool.String(), ConsoleOnly: c.ConsoleOnly, Iface: c.Iface}
}

func (st wgState) String() string {
	if !st.On {
		return "hub off"
	}
	return fmt.Sprintf("endpoint %s, listen port %d, pool %s, console only %v, interface %s", st.Endpoint, st.Port, st.Pool, st.ConsoleOnly, st.Iface)
}

func init() { auditActions["wg.endpoint_change"] = "WireGuard endpoint changed" }

// checkWGState compares this instance's hub settings with the recorded
// ones (New, under the startup lock; recordWGState records them once the
// start succeeded). Refused: the hub on while a live instance runs without
// it (it would keep the public agent API; server_instances.wg_on), settings
// other than those of the instances running now (the hub runs on all with
// the same pool, endpoint, port, console rule and interface; to change
// them, stop all), and without LIMDM_WG_FORCE turning the hub off or
// changing its listen port or pool while devices have a tunnel (the agent
// reaches the server only through it; they would need a new enrollment),
// or live peers outside the pool. Forced, peers outside the new pool are
// revoked; LIMDM_WG_FORCE where nothing needs it is refused, so it never
// stays set unnoticed. It returns the recorded state.
func (s *Server) checkWGState(ctx context.Context) (wgState, error) {
	c := s.cfg.WG
	cur := c.state()
	var old wgState
	var raw []byte
	switch err := s.db.QueryRow(ctx, `SELECT value FROM settings WHERE key = 'wg_state'`).Scan(&raw); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return old, err
	default:
		if err := json.Unmarshal(raw, &old); err != nil {
			return old, fmt.Errorf("settings wg_state: %w", err)
		}
	}
	var devices, outside int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE kind = 'device'), count(*) FILTER (WHERE $1 AND NOT address <<= $2::inet)
		FROM wg_peers WHERE revoked_at IS NULL`, cur.On, c.Pool).Scan(&devices, &outside); err != nil {
		return old, err
	}
	host, _ := os.Hostname()
	// instances of a version before the column count as without the hub
	var others, plain int
	if err := s.db.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE NOT coalesce(wg_on, false)) FROM server_instances
		WHERE seen_at > now() - interval '`+instanceAlive+`' AND hostname <> $1`, host).Scan(&others, &plain); err != nil {
		return old, err
	}
	if cur.On && plain > 0 {
		return old, fmt.Errorf("%d running server instances have no WireGuard hub and serve the agent API outside the tunnel: turn the hub on only with every instance stopped or running this version with the same hub settings", plain)
	}
	if old.On && old != cur && others > 0 {
		return old, fmt.Errorf("the other server instances run with the WireGuard settings %s, this one with %s: every instance needs the same LIMDM_WG_ENDPOINT, LIMDM_WG_LISTEN_PORT, LIMDM_WG_POOL, LIMDM_WG_CONSOLE_ONLY and LIMDM_WG_INTERFACE (to change them, stop every instance first)", old, cur)
	}
	strands := old.On && devices > 0 && (!cur.On || cur.Port != old.Port || cur.Pool != old.Pool)
	if (strands || outside > 0) && !c.Force {
		fix := "Undo the change, or set LIMDM_WG_FORCE=true for one start and enroll those devices again"
		if paused, _, err := restoreFlags(ctx, s.db); err == nil && paused {
			// the settings came with the backup: the environment is what differs
			fix = "This database was restored: set the LIMDM_WG_* values of the backup's host (its server.env). Do not use LIMDM_WG_FORCE here, it cuts off every device for good"
		}
		return old, fmt.Errorf("%d devices have a WireGuard tunnel (%d live peers outside the pool) with the settings of the last start (%s); this start (%s) would cut them off for good, the agent reaches the server only through the tunnel. %s", devices, outside, old, cur, fix)
	}
	if c.Force && !strands && outside == 0 {
		return old, errors.New("LIMDM_WG_FORCE=true but this start changes nothing that needs it: remove it from the environment, it is meant for one start only")
	}
	if outside > 0 {
		s.log.Warn("WireGuard: LIMDM_WG_FORCE revokes the peers outside the pool", "peers", outside, "pool", c.Pool.String())
		if err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			// the audit lock before any peer row, as everywhere (wgPoolLock)
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7363)`); err != nil {
				return err
			}
			return wgRevoke(ctx, tx, "system", "outside the WireGuard pool after a forced change (LIMDM_WG_FORCE)", `NOT address <<= $1::inet`, c.Pool)
		}); err != nil {
			return old, err
		}
	}
	// agents take a new endpoint over the running tunnel; a host restored
	// elsewhere is reached only through the old one (an IP literal: never)
	if old.On && cur.On && devices > 0 && cur.Endpoint != old.Endpoint {
		s.log.Warn("WireGuard: LIMDM_WG_ENDPOINT changed while devices have a tunnel: they move to the new endpoint only while the old one still reaches this server; otherwise keep the old endpoint (repoint its DNS name) or enroll them again",
			"devices", devices, "was", old.Endpoint, "now", cur.Endpoint)
		// the log line is gone after the next start records the new endpoint
		if err := s.auditAction(ctx, "system", "wg.endpoint_change", cur.Endpoint,
			fmt.Sprintf("was %s, now %s, %d devices with a tunnel", old.Endpoint, cur.Endpoint, devices), nil); err != nil {
			return old, err
		}
	}
	if strands {
		s.log.Warn("WireGuard: LIMDM_WG_FORCE: the hub settings changed although devices have a tunnel; they enroll again", "devices", devices, "was", old.String(), "now", cur.String())
	}
	return old, nil
}

// recordWGState records this instance's hub settings once its start
// succeeded: a start that fails leaves the recorded state alone, so it
// never blocks the instances that run. With the hub off the interface name
// of the last hub stays, for the other hosts' wgOff.
func (s *Server) recordWGState(ctx context.Context) error {
	b, err := json.Marshal(s.cfg.WG.state())
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('wg_state', $1) ON CONFLICT (key) DO UPDATE SET value =
		CASE WHEN ($1::jsonb->>'on')::boolean THEN $1::jsonb ELSE $1::jsonb || jsonb_strip_nulls(jsonb_build_object('iface', settings.value->'iface')) END, updated_at = now()`, b)
	return err
}

// wgOff runs at a start with the hub off and removes what a hub left on
// this host (a crash skips stopWG; stopWG keeps the empty link): every
// WireGuard interface with the hub key and the nftables table. When the
// hub ran at the last start that always happens; otherwise (another host
// turned it off and recorded that) when such an interface is found, or the
// recorded one is a WireGuard interface that cannot be read. A host that
// never ran the hub touches nothing. A cleanup that fails stops the start,
// the next start tries again: the drop in stays until the server started
// once with the hub off.
func (s *Server) wgOff(old wgState) error {
	key, err := loadWGKey(s.cfg.CADir, false)
	if err != nil && !old.On {
		return nil // no hub ever ran with this CA directory
	}
	var errs []error
	var links []string
	if err == nil {
		links, err = wgHubLinks(key)
	}
	iface := cmp.Or(old.Iface, s.cfg.WG.Iface)
	if st := wgLinkState(iface, netip.Prefix{}, 0); err != nil && st != linkMissing && st != linkForeign {
		if old.On {
			links = []string{iface} // the hub's by the recorded state; without a key to compare
		} else {
			errs = append(errs, fmt.Errorf("interface %s: %w", iface, err))
		}
	}
	for _, l := range links {
		if err := wgLinkDel(l); err != nil {
			errs = append(errs, fmt.Errorf("interface %s: %w", l, err))
		}
	}
	if old.On || len(links) > 0 {
		if err := nftRun(wgDropTable); err != nil {
			errs = append(errs, fmt.Errorf("nftables table inet %s: %w", wgTable, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("what the WireGuard hub left on this host could not be removed (%w): turning the hub off needs %s for one more start; keep the drop in until the server started once with the hub off, then remove it", err, wgCapHint)
	}
	return nil
}

// wgStrayCheck runs with each heartbeat of an instance without the hub:
// when the recorded state says the hub is on (another instance turned it
// on, an instance with the hub started past this one), this instance would
// serve the agent API outside the tunnel, and with console_only the
// console too. It stops doing so (503, 403) until it is restarted with the
// hub settings.
func (s *Server) wgStrayCheck(ctx context.Context) error {
	if s.wg != nil || s.wgStray.Load() {
		return nil
	}
	var on, consoleOnly bool
	err := s.db.QueryRow(ctx, `SELECT coalesce((value->>'on')::boolean, false), coalesce((value->>'console_only')::boolean, false)
		FROM settings WHERE key = 'wg_state'`).Scan(&on, &consoleOnly)
	if err != nil {
		return ignoreNoRows(err)
	}
	if on {
		s.wgStrayConsole.Store(consoleOnly)
		s.wgStray.Store(true)
		s.log.Error("WireGuard: the installation runs the hub, this instance does not: the agent API answers 503 until this instance is restarted with the same LIMDM_WG_* settings")
	}
	return nil
}

// stopWG takes the hub down at shutdown (Close) and stops its syncs.
func (s *Server) stopWG() {
	h := s.wg
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = true
	s.wgTeardown()
}

// wgTeardown takes the peers off the interface, then the filter: without
// peers nothing arrives, the other order would leave the interface open a
// moment. When the peers cannot be removed the filter stays; a link that
// is gone has no peers, its table goes all the same.
func (s *Server) wgTeardown() {
	h := s.wg
	if wgLinkState(h.cfg.Iface, h.addr(), h.cfg.MTU) != linkMissing {
		if err := wgConfigure(h.cfg.Iface, wgtypes.Config{ReplacePeers: true}); err != nil {
			s.log.Error("WireGuard: removing the peers, the filter stays", "err", err)
			return
		}
	}
	h.applied = nil
	if err := nftRun(wgDropTable); err != nil {
		s.log.Error("WireGuard: removing the nftables filter", "err", err)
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
// Every 10 seconds it checks that the nftables table is still loaded (a
// flushed ruleset would leave the interface unfiltered until the next
// sync) and syncs at once when it is gone.
func (s *Server) wgLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	check := time.NewTicker(10 * time.Second)
	defer check.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wg.kick:
		case <-check.C:
			if nftHasTable() {
				continue
			}
			s.log.Warn("WireGuard: the nftables table inet " + wgTable + " is gone (ruleset flushed?), loading it again")
		}
		if err := s.wgSync(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("WireGuard sync", "err", err)
		}
	}
}

// wgSync revokes peers whose device, token or account is gone, then makes
// the kernel match the database, checked each time and never taken from a
// cache: the interface up with the hub address (created again when gone),
// the filter loaded (atomic; a flushed ruleset comes back within 10
// seconds, wgLoop), the live peers on the interface, each allowed exactly its /32.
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
	rows, err := s.db.Query(ctx, `SELECT kind, public_key, address, coalesce(device_id, ''), revoke_after IS NOT NULL, token_hash FROM wg_peers WHERE revoked_at IS NULL`)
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
		if err := rows.Scan(&p.kind, &pub, &addr, &p.device, &p.ending, &p.token); err != nil {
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
	// revocations count for the source checks at once, whatever fails
	// below; new peers once they are on the interface
	h.storeLive(st)
	if err := s.wgLinkAndFilter(admins); err != nil {
		if !nftHasTable() {
			// no filter at all: never an open interface, the peers wait
			// off it (the link stays) until a load succeeds (wgLoop, 10 s)
			s.wgPeersOff()
		} else {
			s.wgRemoveGone(want) // a revoked peer leaves the interface even when the link or the filter fails
		}
		return err
	}
	stale := s.wgCheckKernel(want)
	if err := s.wgApply(want, stale); err != nil {
		s.wgRemoveGone(want)
		return err
	}
	h.peers.Store(&st)
	return nil
}

// storeLive publishes the peers of st that are on the interface already.
func (h *wgHub) storeLive(st wgPeers) {
	n := wgPeers{byAddr: map[netip.Addr]wgPeer{}, byDevice: map[string]netip.Addr{}}
	for a, p := range st.byAddr {
		if h.live[p.key] == a {
			n.byAddr[a] = p
			if p.device != "" {
				n.byDevice[p.device] = a
			}
		}
	}
	h.peers.Store(&n)
}

// wgLinkAndFilter loads the filter and makes the interface exist, up with
// the hub address. The filter first: it matches the interface by name, and
// a link that cannot be set up never keeps it from loading.
func (s *Server) wgLinkAndFilter(admins []netip.Addr) error {
	h := s.wg
	slices.SortFunc(admins, netip.Addr.Compare)
	if err := nftRun(h.rules(admins)); err != nil {
		return fmt.Errorf("nftables filter: %w", err)
	}
	switch wgLinkState(h.cfg.Iface, h.addr(), h.cfg.MTU) {
	case linkForeign:
		return fmt.Errorf("the interface %s is no WireGuard device anymore: it was replaced behind the server's back", h.cfg.Iface)
	case linkMissing: // ip link del, a network restart: make it again with every peer
		h.applied = nil
		fallthrough
	case linkDrift: // taken down or readdressed
		if err := wgLink(h.cfg.Iface, h.addr(), h.cfg.MTU); err != nil {
			return err
		}
	}
	return nil
}

// wgPeersOff takes every peer off the interface and out of the source
// checks; the next sync that loads the filter puts them back.
func (s *Server) wgPeersOff() {
	h := s.wg
	h.peers.Store(&wgPeers{byAddr: map[netip.Addr]wgPeer{}, byDevice: map[string]netip.Addr{}})
	if st := wgLinkState(h.cfg.Iface, h.addr(), h.cfg.MTU); st == linkMissing || st == linkForeign {
		return
	}
	if err := wgConfigure(h.cfg.Iface, wgtypes.Config{ReplacePeers: true}); err != nil {
		s.log.Error("WireGuard: taking the peers off the interface without a filter", "err", err)
		return
	}
	h.applied, h.live = nil, map[wgtypes.Key]netip.Addr{}
	s.log.Error("WireGuard: the nftables filter cannot be loaded, every peer is off the interface until it can")
}

// wgRemoveGone takes the peers that are no longer wanted off the interface
// alone, when the rest of a sync cannot run.
func (s *Server) wgRemoveGone(want map[wgtypes.Key]netip.Addr) {
	h := s.wg
	var c wgtypes.Config
	for k := range h.live {
		if _, ok := want[k]; !ok {
			c.Peers = append(c.Peers, wgtypes.PeerConfig{PublicKey: k, Remove: true})
		}
	}
	if st := wgLinkState(h.cfg.Iface, h.addr(), h.cfg.MTU); len(c.Peers) == 0 || st == linkMissing || st == linkForeign {
		return // nothing to remove, or no hub interface that could carry it
	}
	if err := wgConfigure(h.cfg.Iface, c); err != nil {
		s.log.Error("WireGuard: removing revoked peers", "err", err)
		return
	}
	live := map[wgtypes.Key]netip.Addr{}
	for k, a := range h.live {
		if _, ok := want[k]; ok {
			live[k] = a
		}
	}
	h.applied, h.live = nil, live // the next sync puts the rest in line
}

// wgCheckKernel reads the interface: another key, listen port or peer set
// than applied (wg set by hand, a peer removed) makes the next configure
// replace everything. It keeps the last handshakes for the console (of
// this instance: each instance has its own interface) and returns the
// peers to put back: a device whose clock went back sends handshakes older
// than the last one the hub stored, which WireGuard drops until the peer is
// new, so a peer silent for 5 minutes is put back, at most every 10.
func (s *Server) wgCheckKernel(want map[wgtypes.Key]netip.Addr) []wgtypes.Key {
	h := s.wg
	d, err := wgDevice(h.cfg.Iface)
	if err != nil {
		s.log.Warn("WireGuard: reading the interface", "err", err)
		return nil
	}
	if d.PrivateKey != h.key || d.ListenPort != h.cfg.Port || len(d.Peers) != len(h.applied) {
		h.applied = nil
	}
	prev := map[string]time.Time{}
	if m := h.hs.Load(); m != nil {
		prev = *m
	}
	hs := map[string]time.Time{}
	var stale []wgtypes.Key
	now := time.Now()
	for _, p := range d.Peers {
		a, ok := h.applied[p.PublicKey]
		if !ok || len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != netip.PrefixFrom(a, 32).String() {
			h.applied = nil
		}
		k := p.PublicKey.String()
		t := p.LastHandshakeTime
		if t.IsZero() {
			t = prev[k]
		}
		if !t.IsZero() && want[p.PublicKey].IsValid() {
			hs[k] = t // a peer put back has none until its next handshake
		}
		if t := p.LastHandshakeTime; !t.IsZero() && now.Sub(t) > 5*time.Minute && now.Sub(h.resetAt[p.PublicKey]) > 10*time.Minute {
			stale = append(stale, p.PublicKey)
			h.resetAt[p.PublicKey] = now
		}
	}
	for k, t := range h.resetAt {
		if now.Sub(t) > time.Hour {
			delete(h.resetAt, k)
		}
	}
	h.hs.Store(&hs)
	return stale
}

// wgApply puts want on the interface: the changes and the silent peers to
// put back, or everything after a failure, a new link or a kernel state
// that differs.
func (s *Server) wgApply(want map[wgtypes.Key]netip.Addr, stale []wgtypes.Key) error {
	h := s.wg
	var c wgtypes.Config
	if h.applied == nil {
		c.PrivateKey, c.ListenPort, c.ReplacePeers = &h.key, &h.cfg.Port, true
	}
	peer := func(k wgtypes.Key, a netip.Addr) wgtypes.PeerConfig {
		return wgtypes.PeerConfig{PublicKey: k, ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)}}}
	}
	for k, a := range want {
		if old, ok := h.applied[k]; !ok || old != a {
			c.Peers = append(c.Peers, peer(k, a))
		}
	}
	for k := range h.applied {
		if _, ok := want[k]; !ok {
			c.Peers = append(c.Peers, wgtypes.PeerConfig{PublicKey: k, Remove: true})
		}
	}
	for _, k := range stale {
		if a, ok := want[k]; ok && h.applied != nil && h.applied[k] == a {
			c.Peers = append(c.Peers, wgtypes.PeerConfig{PublicKey: k, Remove: true}, peer(k, a))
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
// answers (a changed endpoint reaches the fleet), nil without one. Address
// and hub address never change for a peer.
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

// wgReconcile revokes the peers whose reason to exist ended: the device
// was retired or deleted (after its 410 got out, at the latest when its
// certificate can no longer be renewed, so the 410 still reaches a device
// that was offline; a device deleted without retirement never gets one),
// its certificate expired beyond the renewal grace, or it was wiped an hour
// ago (its final reports); the token revoked, expired or used up, a
// bootstrap slot used (wgSlotUsedFor after, for the enroll answer); the
// console account disabled, deleted, without role or its tenant disabled
// or changed, its sessions ended (sign out everywhere, credential change,
// account edit: wg_peers.session_gen), or deleted in the directory. Every
// instance calls it, one runs it at a time (lockWGReconcile).
func (s *Server) wgReconcile(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT p.id, p.login, (c.email IS NOT NULL OR l.name IS NOT NULL)
			AND coalesce(c.session_gen, l.session_gen) IS NOT DISTINCT FROM p.session_gen
			AND coalesce(c.tenant_id, l.tenant_id) IS NOT DISTINCT FROM p.tenant_id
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
	grace := expiredRenewGrace.Seconds()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// one instance at a time; the others resync with what it revoked. The
	// audit lock before any peer row, as enrollments and the console's
	// revoke take them: the other order deadlocks against them
	var mine bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, lockWGReconcile).Scan(&mine); err != nil || !mine {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7363)`); err != nil {
		return err
	}
	// a retired device keeps its peer for the 410 that makes the agent
	// release its management (deviceAuth, wgRetireDelivered) as long as its
	// certificate can still be renewed (wg_device_deleted does the same
	// when the record is deleted); rows deleted before that trigger
	for _, q := range []string{
		`UPDATE wg_peers p SET revoke_after = greatest(d.cert_not_after, d.pending_not_after) + make_interval(secs => $1)
			FROM devices d WHERE p.kind = 'device' AND p.revoked_at IS NULL AND p.revoke_after IS NULL AND d.id = p.device_id AND d.retired`,
		`UPDATE wg_peers p SET revoke_after = CASE WHEN EXISTS (SELECT 1 FROM deleted_devices t WHERE t.id = p.device_id)
				THEN now() + make_interval(secs => $1::float8 + $2::float8) ELSE now() END
			WHERE p.kind = 'device' AND p.revoked_at IS NULL AND p.revoke_after IS NULL AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.id = p.device_id)`,
	} {
		args := []any{grace}
		if strings.Contains(q, "$2") {
			args = append(args, deviceCertTTL.Seconds())
		}
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			return err
		}
	}
	for _, r := range []struct {
		why, cond string
		args      []any
	}{
		{"device retired or deleted: its retire answer delivered, or its certificate can no longer be renewed", `kind = 'device' AND revoke_after <= now()`, nil},
		{"device certificate expired beyond the renewal grace", `kind = 'device' AND EXISTS (SELECT 1 FROM devices d WHERE d.id = p.device_id
			AND greatest(d.cert_not_after, d.pending_not_after) < now() - make_interval(secs => $1))`, []any{grace}},
		{"device wiped an hour ago", `kind = 'device' AND EXISTS (SELECT 1 FROM devices d WHERE d.id = p.device_id AND d.wiped_at < now() - interval '1 hour')`, nil},
		{"enrollment slot used, or the token revoked, expired or used up", `kind = 'bootstrap' AND (revoke_after <= now() OR revoke_after IS NULL AND NOT EXISTS (SELECT 1 FROM enroll_tokens t
			WHERE t.token_hash = p.token_hash AND t.uses_left > 0 AND t.expires_at > now() AND t.tenant_id IN (SELECT id FROM tenants WHERE NOT disabled)))`, nil},
		{"console account disabled, deleted, changed or without role, its sessions ended, its tenant disabled, or deleted in the directory", `kind = 'admin' AND (id = ANY($1::bigint[]) OR revoke_after <= now()
			OR EXISTS (SELECT 1 FROM dir_users u WHERE lower(u.email) = lower(p.login) AND NOT u.active))`, []any{gone}},
	} {
		if err := wgRevoke(ctx, tx, "system", r.why, r.cond, r.args...); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// wgAuditCtx files audit entries under tenant, the tenant of the peer,
// whatever tenant the request views (a super admin in a tenant's view acts
// on a peer of another).
func wgAuditCtx(ctx context.Context, tenant int64) context.Context {
	return withAuditTenant(withTenant(ctx, 0), tenant)
}

// wgRevoke revokes the live peers matching cond (on wg_peers p) and files
// each under the tenant recorded with the peer (rows from before that:
// the tenant of its device, token or account); the hubs resync at the
// commit.
func wgRevoke(ctx context.Context, tx pgx.Tx, actor, why, cond string, args ...any) error {
	rows, err := tx.Query(ctx, `UPDATE wg_peers p SET revoked_at = now() WHERE revoked_at IS NULL AND (`+cond+`)
		RETURNING kind, host(address), coalesce(device_id, login, left(encode(token_hash, 'hex'), 12), ''),
		coalesce(tenant_id, (SELECT tenant_id FROM devices WHERE id = p.device_id), (SELECT tenant_id FROM enroll_tokens WHERE token_hash = p.token_hash),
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
		if err := audit(wgAuditCtx(ctx, p.tenant), tx, actor, "wg.peer.revoke", p.target, p.kind+" "+p.addr+": "+why); err != nil {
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
	tokenHash []byte // a slot's token; a device's enrollment token (wgEnrolledAgain)
	login     string
	note      string
	tenant    int64  // of the device, token or account; 0: an account of the whole installation
	gen       *int64 // the account's session generation: console access ends with its sessions
	cert      string // a device's certificate, for an enrollment answer sent again
	viaSlot   bool   // a device enrolling through a slot of its token: the slot's address counted for the tenant already
}

// errWGKeyInUse: a live peer has the key. Never replaced: anyone with an
// enrollment token could otherwise end another device's tunnel by sending
// its public key, and agents make a fresh key for every enrollment.
var errWGKeyInUse = errors.New("the WireGuard key is already in use by another peer")

// wgQuarantine: a revoked address is not handed out again for this long,
// so a packet or a source map entry of the old peer never meets a new one.
const wgQuarantine = "10 minutes"

// wgMaxAdminPeers bounds the console access peers of one account.
const wgMaxAdminPeers = 5

// wgPoolLock serializes the address allocation across instances until the
// commit. The audit lock comes first, as in an enrollment (audit, then
// allocation): the other order, which token creation had, deadlocks
// against it.
func wgPoolLock(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7363)`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockWGPool)
	return err
}

// wgDefaultQuota is a tenant's share of the pool when LIMDM_WG_TENANT_QUOTA
// is 0 and more than one tenant exists: no tenant drains the pool the
// others need.
const wgDefaultQuota = 1000

// addPeers allocates the lowest free pool addresses and adds the peers of
// one kind and tenant in tx under one audit entry; a device's earlier peer
// is replaced, a key in use refused. A full pool, a tenant over its share
// (LIMDM_WG_TENANT_QUOTA or wgDefaultQuota, counting quarantined addresses
// but those of slots used for an enrollment; an enrollment through its own
// slot takes no share of its own) and an account with wgMaxAdminPeers are
// refused.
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
	if err := wgPoolLock(ctx, tx); err != nil {
		return nil, nil, err
	}
	var inUse bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM wg_peers WHERE public_key = ANY($1) AND revoked_at IS NULL)`, keys).Scan(&inUse); err != nil || inUse {
		return nil, nil, cmp.Or(err, errWGKeyInUse)
	}
	p := ps[0]
	if p.kind == "admin" {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM wg_peers WHERE kind = 'admin' AND login = $1 AND revoked_at IS NULL`, p.login).Scan(&n); err != nil {
			return nil, nil, err
		}
		if n+len(ps) > wgMaxAdminPeers {
			return nil, nil, &userError{http.StatusConflict, "an account holds at most 5 admin peers: revoke one first"}
		}
	}
	// live and quarantined addresses count against the share, except those
	// of slots an enrollment went through (revoke_after, wgSlotUsed): their
	// device counts. Slots of revoked tokens do count, or creating and
	// revoking tokens would hold addresses outside the share.
	if p.tenant != 0 && !p.viaSlot {
		var n, tenants int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM wg_peers WHERE tenant_id = $1 AND NOT (kind = 'bootstrap' AND revoke_after IS NOT NULL)
			AND (revoked_at IS NULL OR revoked_at > now() - interval '`+wgQuarantine+`')), (SELECT count(*) FROM tenants)`, p.tenant).Scan(&n, &tenants); err != nil {
			return nil, nil, err
		}
		if quota := c.quota(tenants); quota > 0 && n+len(ps) > quota {
			return nil, nil, &userError{http.StatusConflict, "the tenant's share of the WireGuard pool (LIMDM_WG_TENANT_QUOTA) is used up: revoke unused enrollment tokens or admin peers"}
		}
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
		return nil, nil, &userError{http.StatusServiceUnavailable, "the WireGuard pool (LIMDM_WG_POOL) has no free address: enlarge the pool or revoke unused peers"}
	}
	ids := make([]int64, len(ps))
	for i, p := range ps {
		err = tx.QueryRow(ctx, `INSERT INTO wg_peers(kind, public_key, address, device_id, token_hash, login, note, tenant_id, session_gen, enroll_cert)
			VALUES ($1, $2, $3, NULLIF($4, ''), $5, NULLIF($6, ''), $7, NULLIF($8, 0), $9, NULLIF($10, '')) RETURNING id`,
			p.kind, keys[i], netip.PrefixFrom(addrs[i], 32), p.device, p.tokenHash, p.login, p.note, p.tenant, p.gen, p.cert).Scan(&ids[i])
		if err != nil {
			return nil, nil, err
		}
	}
	target := cmp.Or(p.device, p.login)
	if target == "" && p.tokenHash != nil {
		target = fmt.Sprintf("%x", p.tokenHash)[:12]
	}
	// a short key fingerprint: enough to match the interface, no key material in the log
	detail := fmt.Sprintf("%s %s key %.8s", p.kind, addrs[0], keys[0])
	if len(ps) > 1 {
		detail = fmt.Sprintf("%s %d slots from %s to %s", p.kind, len(ps), addrs[0], addrs[len(addrs)-1])
	}
	if err := audit(wgAuditCtx(ctx, p.tenant), tx, actor, "wg.peer.add", target, detail); err != nil {
		return nil, nil, err
	}
	_, err = tx.Exec(ctx, `SELECT pg_notify('limdm_wg', '')`)
	return ids, addrs, err
}

// quota is a tenant's share with this many tenants; 0: only the pool.
func (c WGConfig) quota(tenants int) int {
	if c.TenantQuota == 0 && tenants > 1 {
		return wgDefaultQuota
	}
	return c.TenantQuota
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

// wgMaxSlots bounds the bootstrap slots of a tenant, live and quarantined,
// so enrollment tokens cannot drain the pool the devices need.
const wgMaxSlots = 1000

// wgBootstrap adds one bootstrap slot per use of a new token and returns
// the bundle that carries their private keys, the only copy.
func (s *Server) wgBootstrap(ctx context.Context, tx pgx.Tx, actor, token string, uses int, tenant int64) (*api.EnrollBundle, error) {
	n := min(uses, tokenHardUses)
	if err := wgPoolLock(ctx, tx); err != nil {
		return nil, err
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM wg_peers WHERE kind = 'bootstrap' AND tenant_id = $1
		AND (revoked_at IS NULL OR revoked_at > now() - interval '`+wgQuarantine+`')`, tenant).Scan(&open); err != nil {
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
		privs[i], ps[i] = k, wgNewPeer{kind: "bootstrap", key: k.PublicKey(), tokenHash: sha(token), tenant: tenant}
	}
	_, addrs, err := s.wg.cfg.addPeers(ctx, tx, actor, ps)
	if err != nil {
		return nil, err
	}
	b := &api.EnrollBundle{Server: s.wgAgentURL(), Fingerprint: s.tlsCA().Fingerprint(), Token: token, Bootstrap: s.wg.cfg.tunnel(s.wg.key, addrs[0])}
	b.Bootstrap.Address = "" // each slot brings its own
	for i, a := range addrs {
		b.Slots = append(b.Slots, api.BootstrapSlot{Address: netip.PrefixFrom(a, 32).String(), PrivateKey: privs[i].String()})
	}
	return b, nil
}

// wgAgentURL is the agent API inside the tunnel, as bundles name it.
func (s *Server) wgAgentURL() string {
	return "https://" + net.JoinHostPort(s.cfg.WG.Hub.String(), strconv.Itoa(listenPort(s.cfg.AgentListen, 8444)))
}

// wgSlotHeader marks a refusal of a bootstrap slot (used, ending, unknown,
// revoked or bound to another token): only then an installer tries its next
// slot; any other 403 (TPM, a refused token) ends its attempts.
const wgSlotHeader = "X-Limdm-Slot"

func slotRefused(w http.ResponseWriter) {
	w.Header().Set(wgSlotHeader, "refused")
	problem(w, http.StatusForbidden, "this enrollment slot is used, ending or bound to another token: try the next slot")
}

// errSlotUsed: an enrollment went through the slot since the last sync.
var errSlotUsed = errors.New("enrollment slot used")

// wgSlotUsedFor is how long a used slot stays: as long as wgEnrolledAgain
// answers the enrollment made through it again, so an installer whose
// answer got lost can ask through the same slot (a one use token has no
// other).
const wgSlotUsedFor = "10 minutes"

// wgSlotEnding: the request came through a used bootstrap slot, which
// answers only the enrollment made through it.
func (s *Server) wgSlotEnding(r *http.Request) bool {
	if s.wg == nil {
		return false
	}
	p, ok := s.wg.peer(s.wg.from(r))
	return ok && p.kind == "bootstrap" && p.ending
}

// wgSlotUsed: the bootstrap slot an enrollment came through goes
// wgSlotUsedFor after the commit; a slot used already (another enrollment
// since the last sync) is errSlotUsed.
func (s *Server) wgSlotUsed(ctx context.Context, tx pgx.Tx, r *http.Request, tokenHash []byte) error {
	if s.wg == nil {
		return nil
	}
	a := s.wg.from(r)
	if p, ok := s.wg.peer(a); !ok || p.kind != "bootstrap" {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE wg_peers SET revoke_after = now() + interval '`+wgSlotUsedFor+`'
		WHERE kind = 'bootstrap' AND address = $1 AND token_hash = $2 AND revoked_at IS NULL AND revoke_after IS NULL`, netip.PrefixFrom(a, 32), tokenHash)
	if err == nil && tag.RowsAffected() == 0 {
		err = errSlotUsed
	}
	return err
}

// wgSlotMismatch: the request came through a bootstrap slot of another
// token (the slot of one bundle, the token of another), which would use
// a token without ever ending the slot.
func (s *Server) wgSlotMismatch(r *http.Request, tokenHash []byte) bool {
	if s.wg == nil {
		return false
	}
	p, ok := s.wg.peer(s.wg.from(r))
	return ok && p.kind == "bootstrap" && !bytes.Equal(p.token, tokenHash)
}

// wgEnrolledAgain is the answer of an enrollment that already succeeded
// with the same WireGuard key, certificate key and token in the last 10
// minutes: an installer whose answer got lost (network error, a slot
// ending meanwhile) asks again through the same or its next slot and gets the same
// device, certificate and tunnel, without a second token use or a second
// device. Nil when there is none.
func (s *Server) wgEnrolledAgain(ctx context.Context, req api.EnrollRequest, wgKey wgtypes.Key, tokenHash []byte) (*api.EnrollResponse, error) {
	if s.wg == nil {
		return nil, nil
	}
	var resp api.EnrollResponse
	var addr netip.Prefix
	err := s.db.QueryRow(ctx, `SELECT p.device_id, p.enroll_cert, p.address, d.tpm_bound FROM wg_peers p JOIN devices d ON d.id = p.device_id
		WHERE p.kind = 'device' AND p.public_key = $1 AND p.token_hash = $2 AND p.revoked_at IS NULL AND p.enroll_cert IS NOT NULL
		AND p.created_at > now() - interval '10 minutes' AND NOT d.retired`, wgKey.String(), tokenHash).Scan(&resp.DeviceID, &resp.Cert, &addr, &resp.TPMBound)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	csr, err := parseCSR(req.CSR)
	if err != nil {
		return nil, nil // enroll answers the bad request
	}
	blk, _ := pem.Decode([]byte(resp.Cert))
	if blk == nil {
		return nil, errors.New("stored enrollment certificate unreadable")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	if pk, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pk.Equal(cert.PublicKey) {
		return nil, nil // another certificate key: enroll refuses the key in use (409)
	}
	t := s.wg.cfg.tunnel(s.wg.key, addr.Addr())
	resp.WG = &t
	return &resp, nil
}

// rawRemoteKey holds the address a connection really comes from.
type rawRemoteKey struct{}

// ConnContext records the far end of a connection before a PROXY header
// renames it; the WireGuard source checks read only this and the local
// address (main sets it on both listeners). Without it no request counts
// as coming through the tunnel.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	if p, ok := c.(*proxyConn); ok {
		c = p.Conn
	}
	return context.WithValue(ctx, rawRemoteKey{}, c.RemoteAddr())
}

func addrOf(a net.Addr) netip.Addr {
	if a == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// from is the address a request came from through the tunnel: the far end
// of a connection that arrived at the hub address, else the zero address
// (from outside the tunnel). Read from the socket only: X-Forwarded-For and
// PROXY headers never name a peer or the host.
func (h *wgHub) from(r *http.Request) netip.Addr {
	la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if addrOf(la) != h.cfg.Hub {
		return netip.Addr{}
	}
	ra, _ := r.Context().Value(rawRemoteKey{}).(net.Addr)
	return addrOf(ra)
}

// wgAgentFilter applies the tunnel identities on the agent listener: a
// bootstrap address reaches only the enrollment routes, a device address
// only with that device's client certificate (a retired one only the 410
// of deviceAuth), an admin address nothing, and nothing from outside the
// tunnel but the host itself through the hub address (the agent of a
// server that manages itself; mTLS still applies, and TLS ends here, so no
// header can name the host). The host never enrolls that way (its agent
// enrolls through a bundle like any device): a local proxy to the hub
// address would otherwise let anyone with a token in outside the tunnel.
// The first request from the host is logged, so such a proxy shows.
func (s *Server) wgAgentFilter(next http.Handler) http.Handler {
	if s.wg == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.wgStray.Load() {
				problem(w, http.StatusServiceUnavailable, "this server instance runs without the WireGuard hub the installation uses: restart it with the hub settings")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	enrollRoutes := map[string]bool{"GET /api/v1/ca": true, "POST /api/v1/enroll": true, "POST /api/v1/enroll/check": true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := s.wg.from(r)
		p, isPeer := s.wg.peer(a)
		route := enrollRoutes[r.Method+" "+r.URL.Path]
		var ok, slot bool
		switch {
		case isPeer && p.kind == "bootstrap":
			// an ending (used) slot still reaches the enrollment routes until
			// its revoke_after: enroll answers it only with the enrollment it
			// made (wgEnrolledAgain), so a lost answer can be asked again
			ok, slot = route, true
		case isPeer && p.kind == "device":
			leaf, err := s.verifyDevice(r, true)
			ok = err == nil && leaf.Subject.CommonName == p.device && (!p.ending || !route)
		case isPeer:
			ok = false // admin peers reach the console only
		case a == s.wg.cfg.Hub:
			// only the host holds the hub address: peers cannot send from it
			// (WireGuard allows each its /32), other interfaces drop pool
			// sources (the nftables table). A local proxy does count: only
			// enrolled devices with their certificate, no enrollment
			ok = !route
			if s.wg.hostSeen.CompareAndSwap(false, true) {
				s.log.Warn("WireGuard: an agent request from the host itself through the hub address; only the server's own agent should do that, a local proxy to the hub address would bring devices in outside the tunnel", "path", logSafe(r.URL.Path))
			}
		case a.IsValid():
			ok, slot = false, true // through the tunnel, but its peer was revoked a moment ago
		default:
			ok = false // outside the tunnel
		}
		if !ok {
			s.log.Warn("agent request refused by the WireGuard source check", "ip", a.String(), "path", logSafe(r.URL.Path))
			switch {
			case !a.IsValid() && route:
				// an enrollment from outside the tunnel is a request error
				// (400, wg_public_key: the agent points to the bundle)
				problem(w, http.StatusBadRequest, wgBundleHint)
			case slot:
				slotRefused(w)
			default:
				problem(w, http.StatusForbidden, "access from this network is not allowed")
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

// wgConsoleFilter keeps device and bootstrap peers off the console; with
// LIMDM_WG_CONSOLE_ONLY only admin peers reach it (break glass: limdm-server
// wg-admin add on the host). With the opt in admin peers, recognised by the
// socket's far end alone, skip the console's network lists (filtered):
// the tunnel is then the console's only way in and is authenticated by its
// key. Without it the lists apply to them too (an allow list names the pool
// to let them in). The host has no exemption: a reverse proxy on it whose
// upstream is the hub address sends every visitor from there. Health
// checks, SCIM, the install script and the CRL stay open for the machines
// that use them, /metrics only without the opt in. An instance without the
// hub while the installation runs it with the opt in (wgStrayCheck) keeps
// to the same: nothing of the console.
func (s *Server) wgConsoleFilter(filtered, unfiltered http.Handler) http.Handler {
	if s.wg == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p := r.URL.Path; s.wgStrayConsole.Load() && !consoleOpenPath(p) && p != "/network/crl.pem" {
				s.errorPage(w, r, session{}, http.StatusForbidden, "this server instance runs without the WireGuard hub the installation uses: restart it with the hub settings")
				return
			}
			filtered.ServeHTTP(w, r)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; consoleOpenPath(p) || p == "/network/crl.pem" || p == "/metrics" && !s.wg.cfg.ConsoleOnly {
			filtered.ServeHTTP(w, r)
			return
		}
		a := s.wg.from(r)
		if a == s.wg.cfg.Hub {
			a = netip.Addr{} // the host or a proxy on it: outside the tunnel
		}
		if p, isPeer := s.wg.peer(a); isPeer && p.kind == "admin" && !p.ending {
			if s.wg.cfg.ConsoleOnly {
				unfiltered.ServeHTTP(w, r)
			} else {
				filtered.ServeHTTP(w, r)
			}
			return
		}
		// through the tunnel but no admin: a device, a bootstrap slot or a revoked peer
		if a.IsValid() || s.wg.cfg.ConsoleOnly {
			s.log.Warn("console request refused by the WireGuard source check", "ip", a.String())
			s.errorPage(w, r, session{}, http.StatusForbidden, "access from this network is not allowed")
			return
		}
		filtered.ServeHTTP(w, r)
	})
}

// WGAdmin is limdm-server wg-admin: break glass console access when no
// admin can reach the console. add prints a wg-quick configuration with a
// key made here and shown once, list the live peers, revoke ends one
// (never a device's: retire the device instead).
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
		// the audit lock before any peer row, as everywhere (wgPoolLock)
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7363)`); err != nil {
			return "", err
		}
		var kind string
		if err := tx.QueryRow(ctx, `SELECT kind FROM wg_peers WHERE id=$1 AND revoked_at IS NULL`, id).Scan(&kind); err != nil {
			return "", cmp.Or(ignoreNoRows(err), fmt.Errorf("no live peer %d", id))
		}
		if kind == "device" {
			// the agent reaches the server only through it: a revoked device
			// peer strands the device, retiring it lets it release itself
			return "", fmt.Errorf("peer %d is a device's tunnel: retire or delete the device in the console instead", id)
		}
		if err := wgRevoke(ctx, tx, actor, "revoked on the command line", `id = $1`, id); err != nil {
			return "", err
		}
		return fmt.Sprintf("peer %d revoked\n", id), tx.Commit(ctx)
	}
	_, conf, err := c.adminPeer(ctx, tx, hubKey, actor, arg, "", os.Getenv("LIMDM_PUBLIC_URL"))
	if err != nil {
		return "", err
	}
	return conf, tx.Commit(ctx)
}

// ignoreNoRows is nil for pgx.ErrNoRows.
func ignoreNoRows(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}

// adminPeer adds console access for login in tx and returns its id and
// wg-quick configuration; the private key exists only in that text. The
// account must be enabled in an enabled tenant; the peer records its
// tenant and session generation and ends with either (wgReconcile).
func (c WGConfig) adminPeer(ctx context.Context, tx pgx.Tx, hubKey wgtypes.Key, actor, login, note, consoleURL string) (int64, string, error) {
	var tenant *int64
	var gen int64
	err := tx.QueryRow(ctx, `SELECT tenant_id, session_gen FROM (
			SELECT tenant_id, session_gen FROM console_users WHERE email = $1 AND NOT disabled
			UNION ALL SELECT tenant_id, session_gen FROM local_admins WHERE $2 || name = $1 AND NOT disabled) a
		WHERE NOT EXISTS (SELECT 1 FROM tenants t WHERE t.id = a.tenant_id AND t.disabled) LIMIT 1`, login, localPrefix).Scan(&tenant, &gen)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", &userError{http.StatusForbidden, "an admin peer needs an enabled console account in an enabled tenant: its email, or local:NAME for a local admin"}
	}
	if err != nil {
		return 0, "", err
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return 0, "", err
	}
	ids, addrs, err := c.addPeers(ctx, tx, actor, []wgNewPeer{{kind: "admin", key: k.PublicKey(), login: login, note: note, tenant: deref(tenant), gen: &gen}})
	if err != nil {
		return 0, "", err
	}
	host := "<console name>"
	if u, err := url.Parse(consoleURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	id, t := ids[0], c.tunnel(hubKey, addrs[0])
	return id, fmt.Sprintf(`# LiMDM console access for %s (peer %d). The private key is shown only now and
# stored nowhere: save this as /etc/wireguard/limdm.conf (mode 0600) and run
# wg-quick up limdm, or import it into the WireGuard app. Open the console by
# its public name %s and let that name resolve to the hub address %s on this
# machine (split horizon DNS, or the line "%s %s" in /etc/hosts): the hub
# address itself fails the certificate and the sign in.
[Interface]
PrivateKey = %s
Address = %s
MTU = %d

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s
PersistentKeepalive = %d
`, login, id, host, t.ServerAddress, t.ServerAddress, host, k, t.Address, c.MTU, t.ServerPublicKey, t.Endpoint, strings.Join(t.AllowedIPs, ", "), t.Keepalive), nil
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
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
