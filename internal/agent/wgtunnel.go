package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// The management tunnel: when the server runs the WireGuard hub, the agent
// reaches it only through its own interface limdm0, set up with iproute2
// (wgctrl configures keys and peers but cannot create a link) and
// independent of NetworkManager, so servers and minimal installs work too.
//
// Retire (410 from the server), wipe and release remove the tunnel and its
// key: a retired WireGuard device cannot ask the server again, it comes
// back only by enrolling again with a new bundle (un-retire = re-enroll).

const wgIface = "limdm0"

// wgKeyFile holds the device's WireGuard private key, next to the client
// key; a variable so tests write elsewhere. wg.lock beside it serializes
// the tunnel between the service and "enroll --bundle" (wgLock).
var wgKeyFile = configDir + "/wg.key"

// wgStale: without a handshake for this long while keepalives run (every
// 25 s, rekeyed every 2 minutes) the tunnel is dead: the endpoint name
// points elsewhere now or the hub lost its state. ensureTunnel builds it
// again, resolving the endpoint anew.
const wgStale = 3 * time.Minute

// wgUpAt is when tunnelUp last built limdm0, so a fresh tunnel gets
// wgStale for its first handshake; wgSeen is the newest handshake
// ensureTunnel saw. A tunnel built wgStale ago without a handshake since is
// dead, not just gone (ip link del): the next endpoint address, or the
// fallback, is due. Under wgMu.
var wgUpAt, wgSeen time.Time

// wgEgressAt is when the main loop last brought outbound deny in line with
// a changed tunnel (syncTunnelEgress). A tunnel's wait for its first
// handshake starts only then: before, outbound deny may still drop its
// endpoint, and the fallback must not blame the tunnel for that. Under wgMu.
var wgEgressAt time.Time

// wgRetryRefused: a tunnel the server sent that never got a handshake is
// not taken again for this long, so a wrong push does not cut the device
// off every few minutes; the event tells IT.
const wgRetryRefused = time.Hour

// wgFilterTable keeps limdm0 one way: the device talks to the server, the
// server host (and anything running there) cannot open connections to the
// device. LiMDM's own table, independent of the firewall declarations and
// of other tables (a drop here is final, whatever they accept). The chain
// hooks prerouting before DNAT (-100), not input: a port a container or VM
// publishes on the device (Docker, libvirt) is forwarded, never delivered
// to input, and must not be reachable from the tunnel either.
const wgFilterTable = "inet limdm_tunnel"

// wgFilterRules is that table. The hub's answers to the marked UDP of limdm0 get the mark back from
// conntrack before routing, so the reverse path filter checks them against
// the uplink route of wgTable, not another VPN's default (as wg-quick).
var wgFilterRules = "table " + wgFilterTable + " {\n\tchain prerouting {\n\t\ttype filter hook prerouting priority -150; policy accept;\n" +
	"\t\tmeta l4proto udp ct mark " + wgMarkHex + " meta mark set " + wgMarkHex + "\n" +
	"\t\tiifname \"" + wgIface + "\" ct state established,related accept\n\t\tiifname \"" + wgIface + "\" drop\n\t}\n" +
	"\tchain postrouting {\n\t\ttype filter hook postrouting priority -150; policy accept;\n" +
	"\t\tmeta l4proto udp meta mark " + wgMarkHex + " ct mark set " + wgMarkHex + "\n\t}\n}\n"

// wgNft loads an nft script; wgNftHas reports whether the filter table is
// loaded as this agent writes it (an older one with only an input chain, or
// without the mark of 0.45, is replaced). Tests replace them.
var wgNft = func(script string) error {
	if !hasCmd("nft") {
		return errors.New("nft (nftables) is missing")
	}
	out, err := commandWithStdin(script)("nft", "-f", "-")
	if err != nil {
		return fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

var wgNftHas = func() bool {
	out, err := sh("nft", "list", "table", "inet", "limdm_tunnel")
	return err == nil && strings.Contains(out, "hook prerouting") && strings.Contains(out, "ct mark set")
}

// wgNftTable reports whether the filter table exists in any version; tests
// replace it.
var wgNftTable = func() bool {
	_, err := sh("nft", "list", "table", "inet", "limdm_tunnel")
	return err == nil
}

// wgFilter loads (on) or removes the filter table; "table" first makes
// "delete" work when it is absent, the file is applied atomically.
func wgFilter(on bool) error {
	script := "table " + wgFilterTable + "\ndelete table " + wgFilterTable + "\n"
	if on {
		script += wgFilterRules
	}
	return wgNft(script)
}

// wgUnreachable is the route that keeps the server address off the default
// route while limdm0 is down or being rebuilt: requests fail at once
// instead of leaving through the LAN. A high metric, the tunnel's own
// route wins while it exists.
func wgUnreachable(server string) []string {
	return []string{"unreachable", server, "metric", "4242"}
}

// tunnelDirect: this process talks to the server through limdm0, so no
// proxy may carry that traffic (the hub address is unreachable for it, and
// the tunnel is the only path the server accepts).
var tunnelDirect atomic.Bool

// wgIP runs ip(8); tests replace it.
var wgIP = func(args ...string) error {
	_, err := run(30*time.Second, "ip", args...)
	return err
}

// wgConfigure and wgDevice talk to the kernel through wgctrl; tests replace them.
var wgConfigure = func(name string, c wgtypes.Config) error {
	cl, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer func() { _ = cl.Close() }()
	return cl.ConfigureDevice(name, c)
}

var wgDevice = func(name string) (*wgtypes.Device, error) {
	cl, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer func() { _ = cl.Close() }()
	return cl.Device(name)
}

// wgLinkOK reports whether limdm0 is up with the tunnel address and the
// kernel routes the server address through it: a network manager that
// flushes foreign routes leaves the interface up but unused (another VPN's
// policy rules come after the hub rule of wgBypass). Tests replace it.
var wgLinkOK = func(t api.WGTunnel) bool {
	ifc, err := net.InterfaceByName(wgIface)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return false
	}
	as, _ := ifc.Addrs()
	if !slices.ContainsFunc(as, func(a net.Addr) bool { return samePrefix(a.String(), t.Address) }) {
		return false
	}
	return wgRouteOK(t.ServerAddress)
}

// wgRouteOK: the kernel routes the server address through limdm0, or the
// address is local (lo: the agent runs on the hub host, the hub interface
// holds it); the tunnel is rebuilt for neither.
func wgRouteOK(server string) bool {
	dev := wgRouteDev(server)
	return dev == wgIface || dev == "lo"
}

// wgRouteDev is the interface the kernel picks for addr (ip route get, so
// policy routing and IPv6 count). Tests replace it.
var wgRouteDev = func(addr string) string {
	if out, err := run(10*time.Second, "ip", "-j", "route", "get", addr); err == nil {
		var r []struct {
			Dev string `json:"dev"`
		}
		if json.Unmarshal([]byte(out), &r) == nil && len(r) > 0 {
			return r[0].Dev
		}
	}
	// busybox ip knows no -j
	out, _ := run(10*time.Second, "ip", "route", "get", addr)
	return routeDev(out)
}

// routeDev is the dev of plain ip route get output:
// "10.88.0.1 dev limdm0 src 10.88.0.5 uid 0".
func routeDev(out string) string {
	f := strings.Fields(out)
	if i := slices.Index(f, "dev"); i >= 0 && i+1 < len(f) {
		return f[i+1]
	}
	return ""
}

func samePrefix(a, b string) bool {
	pa, err1 := netip.ParsePrefix(a)
	pb, err2 := netip.ParsePrefix(b)
	return err1 == nil && err2 == nil && pa == pb
}

// tunnelAddr checks the server address, a private IPv4 address (the hub's
// pools are IPv4; a public one would be pinned ahead of every VPN by rule
// 43), and the device's tunnel address against it: one private IPv4
// address, not the server's, in the server's /8 (the widest pool the
// server takes). A LAN address (the gateway's, say) on limdm0 would let
// the host answer for it.
func tunnelAddr(t api.WGTunnel) (netip.Addr, error) {
	p, err := netip.ParsePrefix(t.Address)
	if err != nil || !p.IsSingleIP() {
		return netip.Addr{}, fmt.Errorf("tunnel address %q: one address (/32) expected", t.Address)
	}
	srv, err := netip.ParseAddr(t.ServerAddress)
	if err != nil {
		return srv, fmt.Errorf("tunnel server address: %w", err)
	}
	if !srv.Is4() || !srv.IsPrivate() {
		return srv, fmt.Errorf("tunnel server address %s: a private IPv4 address expected", srv)
	}
	near, _ := srv.Prefix(8)
	if a := p.Addr(); !a.Is4() || a == srv || !a.IsPrivate() || !near.Contains(a) {
		return srv, fmt.Errorf("tunnel address %s: a private address near the server address %s expected", t.Address, srv)
	}
	return srv, nil
}

// wgConfig is the wgctrl configuration of a tunnel; it checks what the
// server or the bundle sent before anything reaches ip(8). The tunnel may
// carry only the server address: a wider prefix would take over the
// default route or the LAN, and an endpoint inside it would loop.
func wgConfig(t api.WGTunnel, key wgtypes.Key) (wgtypes.Config, error) {
	pub, err := wgtypes.ParseKey(t.ServerPublicKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel server public key: %w", err)
	}
	srv, err := tunnelAddr(t)
	if err != nil {
		return wgtypes.Config{}, err
	}
	if t.Keepalive < 0 || t.Keepalive > 65535 {
		return wgtypes.Config{}, fmt.Errorf("tunnel keepalive %d: 0 to 65535 seconds", t.Keepalive)
	}
	var allowed []net.IPNet
	for _, c := range t.AllowedIPs {
		p, err := netip.ParsePrefix(c)
		if err != nil || !p.IsSingleIP() || p.Addr() != srv {
			return wgtypes.Config{}, fmt.Errorf("tunnel allowed IP %q: only the server address %s goes through the tunnel", c, srv)
		}
		allowed = append(allowed, net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
	}
	if len(allowed) == 0 {
		return wgtypes.Config{}, errors.New("tunnel without allowed IPs")
	}
	ep, err := wgEndpoint(t.Endpoint)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel endpoint: %w", err)
	}
	if ip, ok := netip.AddrFromSlice(ep.IP); ok && ip.Unmap() == srv {
		return wgtypes.Config{}, fmt.Errorf("tunnel endpoint %s lies inside the tunnel", t.Endpoint)
	}
	ka := time.Duration(t.Keepalive) * time.Second
	mark := wgMark
	return wgtypes.Config{PrivateKey: &key, FirewallMark: &mark, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{
		PublicKey: pub, Endpoint: ep, ReplaceAllowedIPs: true, AllowedIPs: allowed, PersistentKeepaliveInterval: &ka,
	}}}, nil
}

// wgEPTry picks among the addresses of an endpoint name: it moves on
// whenever a tunnel got no handshake (ensureTunnel, EnrollBundle).
var wgEPTry int

// wgResolve and wgHasDefault (a default route of the family) are replaced
// by tests.
var wgResolve = func(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var wgHasDefault = func(v6 bool) bool {
	fam := "-4"
	if v6 {
		fam = "-6"
	}
	out, err := run(10*time.Second, "ip", fam, "route", "show", "default")
	return err == nil && strings.TrimSpace(out) != ""
}

// wgEndpoint resolves the endpoint: a name to all its addresses, those of a
// family with a default route first (an IPv6 only network cannot use the A
// record, an IPv4 only one the AAAA), then wgEPTry picks one.
func wgEndpoint(ep string) (*net.UDPAddr, error) {
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())), nil
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return nil, err
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil || pn == 0 {
		return nil, fmt.Errorf("port %q", port)
	}
	addrs, err := wgResolve(host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no address", host)
	}
	// a fixed order first: DNS answers in rotating order (round robin)
	// would move wgEPTry and the fallback's key (wgBypassFallback)
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Unmap().Compare(b.Unmap()) })
	def := map[bool]bool{false: wgHasDefault(false), true: wgHasDefault(true)}
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		da, db := def[a.Unmap().Is6()], def[b.Unmap().Is6()]
		switch {
		case da == db:
			return 0
		case da:
			return -1
		}
		return 1
	})
	a := addrs[wgEPTry%len(addrs)]
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(a.Unmap(), uint16(pn))), nil
}

// tunnelServer checks that the server URL points into the tunnel: the
// agent talks to the hub address and nothing else.
func tunnelServer(server string, t api.WGTunnel) error {
	u, err := url.Parse(server)
	if err != nil {
		return err
	}
	h, err1 := netip.ParseAddr(u.Hostname())
	s, err2 := netip.ParseAddr(t.ServerAddress)
	if err1 != nil || err2 != nil || h != s {
		return fmt.Errorf("server %s is not the tunnel's server address %s", server, t.ServerAddress)
	}
	return nil
}

// wgOurs: limdm0 is the agent's own link: not configured yet (a crash
// between "ip link add" and the configuration), running with a device key
// of the agent, or with LiMDM's hub hub as its one peer (the bootstrap
// link of an interrupted enrollment). Anything else of that name (the hub
// of a LiMDM server on this host, an admin's own tunnel) is never deleted.
func wgOurs(dev *wgtypes.Device, hub string) bool {
	if dev.PrivateKey == (wgtypes.Key{}) {
		return true
	}
	for _, f := range []string{wgKeyFile, wgKeyFile + ".new"} {
		if k, err := readKeyFile(f); err == nil && k.PublicKey() == dev.PublicKey {
			return true
		}
	}
	h, err := wgtypes.ParseKey(hub)
	return err == nil && len(dev.Peers) == 1 && dev.Peers[0].PublicKey == h
}

// wgDropLink deletes limdm0 when it is the agent's (wgOurs, hub: the
// tunnel's server key); another interface of that name is an error.
func wgDropLink(hub string) error {
	dev, err := wgDevice(wgIface)
	if err != nil {
		if _, ierr := net.InterfaceByName(wgIface); ierr == nil {
			return fmt.Errorf("%s exists and is no WireGuard interface of the agent: rename or remove that interface", wgIface)
		}
		return nil // absent
	}
	if !wgOurs(dev, hub) {
		return fmt.Errorf("%s exists and is not the agent's tunnel (another WireGuard interface of that name): rename or remove it", wgIface)
	}
	return wgIP("link", "del", "dev", wgIface)
}

// tunnelDown takes the agent's limdm0 of t down with its unreachable route
// and, with coexist, the NetworkManager drop in and the bypass of other
// VPNs (a failed or interrupted enrollment, removeTunnel).
func tunnelDown(t api.WGTunnel, coexist bool) {
	_ = wgDropLink(t.ServerPublicKey)
	if coexist {
		wgKnowHub(t.ServerAddress)
		wgCoexistDown(true)
	}
	if _, err := netip.ParseAddr(t.ServerAddress); err == nil {
		_ = wgIP(append([]string{"route", "del"}, wgUnreachable(t.ServerAddress)...)...)
	}
}

// tunnelUp (re)creates limdm0 for t with key. It starts from a fresh link,
// so no address or route of an older configuration (the bootstrap) stays.
func tunnelUp(t api.WGTunnel, key wgtypes.Key) error {
	cfg, err := wgConfig(t, key)
	if err != nil {
		return err
	}
	addr, _ := netip.ParsePrefix(t.Address)
	if err := wgIP(append([]string{"route", "replace"}, wgUnreachable(t.ServerAddress)...)...); err != nil {
		return err
	}
	_, _ = wgNM(true) // before the link appears; ensureCoexist reports a failure
	if err := wgDropLink(t.ServerPublicKey); err != nil {
		return err
	}
	if err := wgIP("link", "add", "dev", wgIface, "type", "wireguard"); err != nil {
		return fmt.Errorf("creating %s failed, is the wireguard kernel module available (modprobe wireguard)? %w", wgIface, err)
	}
	if err := wgConfigure(wgIface, cfg); err != nil {
		return fmt.Errorf("configuring %s: %w", wgIface, err)
	}
	if err := wgIP("address", "add", addr.String(), "dev", wgIface); err != nil {
		return err
	}
	// before the link is up, so the first handshake initiation takes the
	// path past another VPN already; the hub's answers there need the mark
	// the filter table restores when the reverse path filter is strict:
	// the service (ensureFilter) and EnrollBundle load it first, without it
	// wgBypass leaves the UDP to the VPN. ensureCoexist reports a failure.
	ep, _ := netip.AddrFromSlice(cfg.Peers[0].Endpoint.IP)
	if st, _ := wgBypass(t.ServerAddress, ep); st.changed {
		_ = wgRelearn(wgtypes.Peer{PublicKey: cfg.Peers[0].PublicKey, Endpoint: cfg.Peers[0].Endpoint})
	}
	if err := wgIP("link", "set", "up", "dev", wgIface); err != nil {
		return err
	}
	for _, n := range cfg.Peers[0].AllowedIPs {
		if err := wgIP("route", "replace", n.String(), "dev", wgIface); err != nil {
			return err
		}
	}
	wgUpAt = time.Now()
	return nil
}

// wgPeer is the one server peer of limdm0 running with key; nil otherwise.
func wgPeer(key wgtypes.Key) *wgtypes.Peer {
	dev, err := wgDevice(wgIface)
	if err != nil || dev.PrivateKey != key || len(dev.Peers) != 1 {
		return nil
	}
	return &dev.Peers[0]
}

// tunnelCurrent: limdm0 runs with key, the one server peer of t at its
// endpoint with its allowed IPs and keepalive, has had a handshake within
// wgStale, and has its address and route; the cheap check before each
// check in and poll.
func tunnelCurrent(t api.WGTunnel, key wgtypes.Key) bool {
	p := wgPeer(key)
	pub, err := wgtypes.ParseKey(t.ServerPublicKey)
	if p == nil || err != nil || p.PublicKey != pub || p.PersistentKeepaliveInterval != time.Duration(t.Keepalive)*time.Second {
		return false
	}
	var got, want []string
	for _, n := range p.AllowedIPs {
		got = append(got, n.String())
	}
	for _, c := range t.AllowedIPs {
		if pp, err := netip.ParsePrefix(c); err == nil {
			want = append(want, pp.Masked().String())
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return false
	}
	// a literal endpoint must match; a name is resolved again on rebuild
	if want, err := netip.ParseAddrPort(t.Endpoint); err == nil {
		if p.Endpoint == nil {
			return false
		}
		got := p.Endpoint.AddrPort()
		if got.Addr().Unmap() != want.Addr().Unmap() || got.Port() != want.Port() {
			return false
		}
	}
	last := p.LastHandshakeTime
	if wgUpAt.After(last) {
		last = wgUpAt
	}
	return time.Since(last) < wgStale && wgLinkOK(t)
}

// removeTunnel takes the agent's limdm0 down with its route and filter and
// deletes the device key (retire, wipe, release, a plain enrollment): a
// device that left management keeps no way into the hub. The tunnel comes
// from agent.json; another interface named limdm0 stays. Without one there
// (a plain enrollment) table 4242 is emptied only when limdm0 was the
// agent's.
func removeTunnel() error {
	wgMu.Lock()
	defer wgMu.Unlock()
	var c Config
	if b, err := os.ReadFile(configFile); err == nil && json.Unmarshal(b, &c) == nil && c.WG != nil {
		wgFromConfig(&c)
		tunnelDown(*c.WG, true)
	} else {
		dev, derr := wgDevice(wgIface)
		_ = wgDropLink("")
		wgCoexistDown(derr == nil && wgOurs(dev, ""))
	}
	var err error
	if hasCmd("nft") || wgNftHas() { // also an older table, which wgNftHas does not count
		err = wgFilter(false)
	}
	if rerr := os.Remove(wgKeyFile); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		err = errors.Join(err, rerr)
	}
	return err
}

func readKeyFile(path string) (wgtypes.Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(strings.TrimSpace(string(b)))
}

// loadWGKey reads the device key and checks it against the public key in
// agent.json (pub; empty before that field existed). Enrollment writes
// agent.json first and renames wg.key.new after it: a crash in between
// leaves the new key in wg.key.new, which is taken up here, so a new key
// never runs with an old tunnel or the other way round.
func loadWGKey(pub string) (wgtypes.Key, error) {
	k, err := readKeyFile(wgKeyFile)
	if pub == "" || (err == nil && k.PublicKey().String() == pub) {
		return k, err
	}
	if n, nerr := readKeyFile(wgKeyFile + ".new"); nerr == nil && n.PublicKey().String() == pub {
		return n, os.Rename(wgKeyFile+".new", wgKeyFile)
	}
	if err == nil {
		err = fmt.Errorf("%s does not belong to the tunnel in agent.json: enroll again with a new bundle", wgKeyFile)
	}
	return wgtypes.Key{}, err
}

// wgMu: the check in and the poll loop both ensure the tunnel.
var wgMu sync.Mutex

// wgLock takes /etc/limdm/wg.lock (flock, how: LOCK_EX, with LOCK_NB not
// waiting): wgMu covers one process, this also the service against a
// running "enroll --bundle", whose bootstrap tunnel the service would
// otherwise replace. Without a lock file (read only /etc) it runs unlocked.
func wgLock(how int) (func(), error) {
	f, err := os.OpenFile(filepath.Join(filepath.Dir(wgKeyFile), "wg.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, nil //nolint:nilerr // see above
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil // closing releases the lock
}

// tunnel is the current tunnel: the one the server sent last (setTunnel),
// else the one of agent.json; nil without one.
func (a *Agent) tunnel() *api.WGTunnel {
	if t := a.wg.Load(); t != nil {
		return t
	}
	return a.cfg.WG
}

// ensureTunnel brings limdm0 back when it is missing, stale or differs from
// agent.json (a reboot, ip link del, a network manager, a moved endpoint):
// on every start and before each check in and poll. A missing kernel
// module is an event, the agent keeps running and tries again.
func (a *Agent) ensureTunnel() {
	if a.tunnel() == nil || a.retired.Load() {
		return
	}
	wgMu.Lock()
	defer wgMu.Unlock()
	unlock, err := wgLock(syscall.LOCK_EX | syscall.LOCK_NB)
	if err != nil {
		return // "enroll --bundle" runs: its tunnel stays, the restart after it brings the new one
	}
	defer unlock()
	a.ensureTunnelLocked()
}

// ensureTunnelLocked is ensureTunnel under wgMu and wg.lock. A tunnel from
// the server (a.wgPrev set) is kept after its first handshake; without one
// within wgStale the agent goes back to the last working tunnel. When that
// one dies too, the refused one gets another chance (the hub really moved).
func (a *Agent) ensureTunnelLocked() {
	t := a.tunnel()
	if lan := lanCollision(t.ServerAddress); lan != "" {
		a.event("management tunnel: the server address %s lies in the network %s: that address of the local network is reached through %s instead (a gateway or DNS server there stops working); IT should choose a WireGuard pool no device network uses",
			t.ServerAddress, lan, wgIface)
	}
	// the device's own address in a LAN: its hosts reach the device there
	// through limdm0's address (ARP answers on every interface), an event,
	// the tunnel still works
	if p, err := netip.ParsePrefix(t.Address); err == nil {
		if lan := lanCollision(p.Addr().String()); lan != "" {
			a.event("management tunnel: the device's tunnel address %s lies in the network %s: hosts there may reach the device at that address; IT should choose a WireGuard pool no device network uses",
				p.Addr(), lan)
		}
	}
	key, err := loadWGKey(a.cfg.WGPublicKey)
	if err != nil {
		a.event("management tunnel %s not up: %v", wgIface, err)
		return
	}
	peer := wgPeer(key)
	if peer != nil && peer.LastHandshakeTime.After(wgSeen) {
		wgSeen = peer.LastHandshakeTime
	}
	if tunnelCurrent(*t, key) {
		if a.wgPrev != nil && !wgSeen.IsZero() && !wgSeen.Before(wgUpAt) {
			if err := storeTunnel(configFile, *t, nil, a.wgRefused, a.wgRefusedAt); err != nil {
				a.log.Warn("management tunnel", "err", err)
			} else {
				a.wgPrev = nil
				a.egressChanged() // the old endpoint is not needed any more
				a.log.Info("management tunnel from the server works", "endpoint", t.Endpoint)
			}
		}
		a.ensureFilter()
		a.ensureCoexist(*t)
		return
	}
	start := wgStaleFrom()
	since := start
	if wgEgressAt.After(since) {
		since = wgEgressAt
	}
	// built (or the bypass came), never answered since, and outbound deny
	// let it through all along
	if !start.IsZero() && !a.egressWait && time.Since(since) >= wgStale && wgSeen.Before(start) {
		key, fallback := wgBypassFallback()
		if fallback {
			a.event("management tunnel %s got no handshake within %v with its UDP routed past the other VPN (%s): trying again through the other VPN; kept while it works, until the endpoint or uplink changes, for at most %v",
				wgIface, wgStale, key, wgBypassRetry)
		} else {
			wgEPTry++ // an endpoint name: its next address
		}
		switch {
		case fallback: // the same tunnel and address without the bypass
		case a.wgPrev != nil:
			a.event("management tunnel from the server (endpoint %s) got no handshake within %v: back to the last working tunnel (endpoint %s)",
				t.Endpoint, wgStale, a.wgPrev.Endpoint)
			a.wgRefused, a.wgRefusedAt = t, time.Now()
			t, a.wgPrev = a.wgPrev, nil
			a.useTunnel(t, nil)
		case a.wgRefused != nil:
			a.event("management tunnel %s got no handshake within %v: trying the tunnel the server sent last (endpoint %s)",
				wgIface, wgStale, a.wgRefused.Endpoint)
			a.wgPrev, t, a.wgRefused = t, a.wgRefused, nil
			a.useTunnel(t, a.wgPrev)
		}
	}
	if peer == nil { // limdm0 gone or not the device's (enroll --bundle ran): what was in place went with it
		wgForget()
	}
	a.ensureFilter() // before the bypass of tunnelUp, which needs it with a strict reverse path filter
	if err := tunnelUp(*t, key); err != nil {
		a.event("management tunnel %s not up: %v", wgIface, err)
		return
	}
	a.log.Info("management tunnel up", "interface", wgIface, "address", t.Address, "endpoint", t.Endpoint)
	a.ensureCoexist(*t)
}

// wgStaleFrom is when the wait for a handshake started: the build of
// limdm0, or rule 42 coming later (a VPN came up under a working tunnel,
// the agent restarted after an update). Under wgMu.
func wgStaleFrom() time.Time {
	if wgBy.on && wgBy.onAt.After(wgUpAt) {
		return wgBy.onAt
	}
	return wgUpAt
}

// wgWaitCheck: while limdm0 waits for its first handshake past another VPN
// the poll loop, which ensures the tunnel, runs at least this often
// whatever its backoff, so the fallback follows wgStale.
const wgWaitCheck = time.Minute

// tunnelPollWait is the poll wait w, at most wgWaitCheck during that wait.
func tunnelPollWait(w time.Duration) time.Duration {
	wgMu.Lock()
	defer wgMu.Unlock()
	if wgBy.on && wgSeen.Before(wgStaleFrom()) {
		return min(w, wgWaitCheck)
	}
	return w
}

// useTunnel makes t the tunnel (prev: the one to fall back to) in memory
// and in agent.json; a failed write is an event, the tunnel is used anyway.
func (a *Agent) useTunnel(t, prev *api.WGTunnel) {
	a.wg.Store(t)
	a.wgPrev = prev
	a.egressChanged()
	if err := storeTunnel(configFile, *t, prev, a.wgRefused, a.wgRefusedAt); err != nil {
		a.event("management tunnel not stored in agent.json: %v", err)
	}
}

// egressChanged: outbound deny lets the device reach only the tunnel
// endpoints of the last firewall sync (serverEgress: the current tunnel and
// the one it falls back to). A changed tunnel must not wait for the next
// full cycle, its first handshake has only wgStale: the main loop, woken
// now, updates the rules first thing (syncTunnelEgress).
func (a *Agent) egressChanged() { // under wgMu
	a.egressWait = true
	a.egressDirty.Store(true)
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// syncTunnelEgress brings the outbound rules in line with the tunnel
// endpoints after egressChanged; main loop only (it owns the policy and
// the firewall state, setTunnel runs in the poll loop and must not sync
// itself). The fallback of a tunnel without handshake waits for this
// (egressWait, wgEgressAt) unless a newer change came in meanwhile.
func (a *Agent) syncTunnelEgress() {
	if !a.egressDirty.Swap(false) {
		return
	}
	deny := a.pol.Firewall.Enforce && egressDeny(a.pol.Firewall)
	if deny {
		if err := a.syncFirewallRules(); err != nil {
			a.log.Warn("outbound rules for the management tunnel", "err", err)
		}
	}
	wgMu.Lock()
	defer wgMu.Unlock()
	if !a.egressDirty.Load() {
		a.egressWait = false
		if deny { // the endpoint may have been dropped until now
			wgEgressAt = time.Now()
		}
	}
}

// lanCollision names the network on another interface that holds the
// server's tunnel address (interface and prefix), "" for none: the /32 route
// through limdm0 takes that address away from the local network.
func lanCollision(server string) string {
	srv, err := netip.ParseAddr(server)
	if err != nil {
		return ""
	}
	nets := wgLANNets()
	names := slices.Sorted(maps.Keys(nets))
	for _, n := range names {
		for _, p := range nets[n] {
			if p.Contains(srv) {
				return p.String() + " on " + n
			}
		}
	}
	return ""
}

// wgHubIface is the hub interface of a LiMDM server (its default name): on
// the hub host it holds the pool, which is no LAN collision.
const wgHubIface = "limdmhub0"

// wgLANNets are the networks of the device's other interfaces that are up;
// tests replace it.
var wgLANNets = func() map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Name == wgIface || ifc.Name == wgHubIface || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := ifc.Addrs()
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out[ifc.Name] = append(out[ifc.Name], p.Masked())
			}
		}
	}
	return out
}

// ensureNft installs nftables for the tunnel's inbound filter where it is
// missing, as the firewall does for its own table; at most hourly, from a
// full cycle (an install must not hold wgMu). A failed install leaves the
// event of ensureFilter.
func (a *Agent) ensureNft() {
	if a.tunnel() == nil || hasCmd("nft") || time.Since(a.wgNftTried) < time.Hour {
		return
	}
	a.wgNftTried = time.Now()
	if err := a.host.install("nftables"); err != nil {
		a.log.Warn("installing nftables for the management tunnel filter", "err", err)
		return
	}
	a.ensureTunnel() // loads the filter now
}

// ensureFilter loads the inbound filter of limdm0 when it is missing (a
// flushed ruleset, an nftables restart). Without nft it is an event: the
// tunnel stays, it is the device's only way to the server; the next full
// cycle installs nftables (ensureNft).
func (a *Agent) ensureFilter() {
	if wgNftHas() {
		return
	}
	if err := wgFilter(true); err != nil {
		a.event("management tunnel %s: inbound filter not loaded: %v", wgIface, err)
	}
}

// setTunnel takes the tunnel the server sent with a poll or check in (a new
// endpoint or hub key): checked like the bundle's, stored in agent.json and
// applied at once. The current tunnel carried this answer, it works: it
// stays in agent.json as wg_prev until the new one has its first handshake
// (ensureTunnelLocked). A device without a tunnel ignores it: the server
// knows no key of it, it enrolls again with a bundle. A new tunnel or
// server address needs a new enrollment too.
func (a *Agent) setTunnel(t *api.WGTunnel) {
	cur := a.tunnel()
	if t == nil || cur == nil || tunnelEqual(*t, *cur) {
		return
	}
	wgMu.Lock()
	defer wgMu.Unlock()
	if a.wgRefused != nil && tunnelEqual(*t, *a.wgRefused) && time.Since(a.wgRefusedAt) < wgRetryRefused {
		return // got no handshake a moment ago, the event told IT
	}
	unlock, err := wgLock(syscall.LOCK_EX | syscall.LOCK_NB)
	if err != nil {
		return // "enroll --bundle" runs; the next answer brings the tunnel again
	}
	defer unlock()
	err = tunnelServer(a.cfg.Server, *t)
	if err == nil && t.Address != cur.Address {
		err = fmt.Errorf("tunnel address %s instead of %s: a new address needs a new enrollment", t.Address, cur.Address)
	}
	var key wgtypes.Key
	if err == nil {
		if key, err = loadWGKey(a.cfg.WGPublicKey); err == nil {
			_, err = wgConfig(*t, key)
		}
	}
	prev := a.wgPrev
	if prev == nil {
		prev = cur
	}
	if err == nil {
		err = storeTunnel(configFile, *t, prev, a.wgRefused, a.wgRefusedAt)
	}
	if err != nil {
		a.event("management tunnel from the server refused: %v", err)
		return
	}
	a.wg.Store(t)
	a.wgPrev = prev
	a.egressChanged()
	a.log.Info("management tunnel changed by the server", "endpoint", t.Endpoint, "address", t.Address)
	// built anew even when limdm0 looks current: a new endpoint name or
	// keepalive is not visible there
	a.ensureFilter()
	if err := tunnelUp(*t, key); err != nil {
		a.event("management tunnel %s not up: %v", wgIface, err)
		return
	}
	a.ensureCoexist(*t)
}

func tunnelEqual(a, b api.WGTunnel) bool {
	return a.Address == b.Address && a.ServerPublicKey == b.ServerPublicKey && a.Endpoint == b.Endpoint &&
		a.ServerAddress == b.ServerAddress && a.Keepalive == b.Keepalive && slices.Equal(a.AllowedIPs, b.AllowedIPs)
}

// storeTunnel replaces the tunnel, the fallback (wg_prev, nil: none) and the
// refused tunnel with its time (wg_refused, nil: none) in agent.json (path)
// and keeps every other key as it is.
func storeTunnel(path string, t api.WGTunnel, prev, refused *api.WGTunnel, refusedAt time.Time) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	m["wg"], _ = json.Marshal(t)
	delete(m, "wg_prev")
	if prev != nil {
		m["wg_prev"], _ = json.Marshal(prev)
	}
	delete(m, "wg_refused")
	delete(m, "wg_refused_at")
	if refused != nil {
		m["wg_refused"], _ = json.Marshal(refused)
		m["wg_refused_at"], _ = json.Marshal(refusedAt)
	}
	out, _ := json.MarshalIndent(m, "", "  ")
	_, err = writeIfChanged(path, string(out)+"\n", 0o600)
	return err
}

// DesktopTunnel is the management tunnel for limdm status.
type DesktopTunnel struct {
	Up        bool       `json:"up"`
	Handshake *time.Time `json:"last_handshake,omitempty"`
}

// tunnelStatus is the live tunnel state; nil without a tunnel.
func (a *Agent) tunnelStatus() *DesktopTunnel {
	if a == nil || a.tunnel() == nil {
		return nil
	}
	st := &DesktopTunnel{Up: wgLinkOK(*a.tunnel())}
	if dev, err := wgDevice(wgIface); err == nil && len(dev.Peers) > 0 && !dev.Peers[0].LastHandshakeTime.IsZero() {
		h := dev.Peers[0].LastHandshakeTime
		st.Handshake = &h
	}
	return st
}

// wgHandshakeWait is how long a bootstrap slot gets for its first
// handshake on one endpoint address: the first packet starts it at once,
// WireGuard sends a lost initiation again after 5 s, so one lost packet
// does not cost the slot. A used slot never answers, so every slot of a
// large, nearly used bundle costs this much (on the endpoint address that
// answered before, see EnrollBundle).
var wgHandshakeWait = 6 * time.Second

// wgHandshake waits for the first handshake on limdm0. A revoked or used
// slot gets none: the hub answers no unknown key. One UDP packet to the
// server starts the handshake, also without a keepalive. Tests replace it.
var wgHandshake = func(t api.WGTunnel) bool {
	if c, err := net.Dial("udp", net.JoinHostPort(t.ServerAddress, "9")); err == nil { // discard
		_, _ = c.Write([]byte{0})
		_ = c.Close()
	}
	for end := time.Now().Add(wgHandshakeWait); ; time.Sleep(100 * time.Millisecond) {
		if dev, err := wgDevice(wgIface); err == nil && len(dev.Peers) == 1 && !dev.Peers[0].LastHandshakeTime.IsZero() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// removeOnSignal runs down (the bootstrap limdm0 and the outbound rules
// opened for it go) when enrollment is interrupted (Ctrl-C, systemctl stop,
// a closed terminal), so the bundle's peer does not stay configured. The
// returned func ends the watch; it is called once enrolled, when limdm0 is
// the device's real tunnel.
func removeOnSignal(down func()) func() {
	sig, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		select {
		case <-sig:
			down()
			os.Exit(1)
		case <-done:
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { signal.Stop(sig); close(done) }) }
}

// EnrollBundle enrolls through a bootstrap tunnel of an enrollment bundle
// (path, or "-" for in): limdm0 comes up with the key of a slot, the device
// sends its own WireGuard key with the enrollment and the tunnel is set up
// again with it. The slots are tried in random order, each gets
// wgHandshakeWait for its first handshake on every address of the endpoint
// (once one answered, only on that one); a slot without one, refused by
// the server's slot check (X-Limdm-Slot: refused) or lost on the network
// gives way to the next, with the same device key, CSR and WireGuard key,
// so the server can repeat an answer that got lost; a request lost on the
// network is first sent once more through the same slot (a one use token
// has no other). Outbound deny lets the bootstrap tunnel and the hub
// through meanwhile (openEnrollEgress). A failed enrollment takes limdm0
// down. The bundle file
// holds the token and the bootstrap keys: it must be root's like
// enroll.conf and is deleted after success unless keep. An enrolled device
// needs the release or force (checkBundleReenroll).
func EnrollBundle(path string, in io.Reader, allowScripts, allowShell, keep, force bool) error {
	var b []byte
	var err error
	if path == "-" {
		if in == nil {
			return errors.New("enrollment bundle: no standard input, name the bundle file")
		}
		b, err = io.ReadAll(io.LimitReader(in, 1<<20)) // 500 slots
	} else {
		b, err = readRootFile(path, enrollOwner, 1<<20)
	}
	if err != nil {
		return err
	}
	var bundle api.EnrollBundle
	err = json.Unmarshal(b, &bundle)
	clear(b) // the bootstrap keys
	if err != nil {
		return fmt.Errorf("enrollment bundle: %w", err)
	}
	if bundle.Server == "" || bundle.Fingerprint == "" || bundle.Token == "" || len(bundle.Slots) == 0 {
		return errors.New("enrollment bundle: server, fingerprint, token or bootstrap slots missing")
	}
	if err := tunnelServer(bundle.Server, bundle.Bootstrap); err != nil {
		return fmt.Errorf("enrollment bundle: %w", err)
	}
	if err := checkBundleReenroll(bundle.Fingerprint, force); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(wgKeyFile), 0o700); err != nil {
		return err
	}
	unlock, err := wgLock(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	// wg_bypass and the hub addresses of the tunnel enrolled before
	var old Config
	if b, err := os.ReadFile(configFile); err == nil && json.Unmarshal(b, &old) == nil {
		wgFromConfig(&old)
	}
	wgKnowHub(bundle.Bootstrap.ServerAddress)
	// the service's rules and drop in (a device enrolling again) stay when
	// this fails; the service builds its tunnel again
	hadCoexist := exists(wgNMConf) || wgHasRules()
	closeEgress := openEnrollEgress(bundle.Server, bundle.Bootstrap.Endpoint)
	// the filter table restores the mark on the hub's answers, which a
	// strict reverse path filter needs past another VPN (wgBypass); it goes
	// again with a failed enrollment when this loaded it, one there before
	// (an older one is replaced) stays
	existed := wgNftTable()
	if existed && !wgNftHas() {
		_ = wgFilter(true)
	}
	filterAdded := !existed && wgFilter(true) == nil
	dropFilter := func() {
		if filterAdded {
			_ = wgFilter(false)
		}
	}
	down := func() {
		wgMu.Lock()
		defer wgMu.Unlock()
		tunnelDown(bundle.Bootstrap, !hadCoexist)
	}
	stop := removeOnSignal(func() { down(); closeEgress(); dropFilter() })
	defer stop()
	tunnelDirect.Store(true)
	defer tunnelDirect.Store(false)
	dev, ik, err := bundleKeys(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		return err
	}
	defer clear(dev[:])
	order := mrand.Perm(len(bundle.Slots)) //nolint:gosec // spreads installers over slots, not a secret
	// every address of an endpoint name (a broken IPv6 path beside a working
	// IPv4 one) until one answered; later slots use that one only
	eps, good := wgEPCount(bundle.Bootstrap.Endpoint), -1
	answered := false // a slot had a handshake: the path (past another VPN or through it) works
	for n, i := range order {
		t := bundle.Bootstrap
		t.Address = bundle.Slots[i].Address
		boot, kerr := wgtypes.ParseKey(bundle.Slots[i].PrivateKey)
		if kerr != nil {
			err = fmt.Errorf("enrollment bundle: bootstrap key: %w", kerr)
			break
		}
		tries := []int{good}
		if good < 0 {
			tries = tries[:0]
			for k := range eps {
				tries = append(tries, k)
			}
		}
		up := false
		for _, k := range tries {
			wgEPTry = k
			if up, err = bundleUp(t, boot, !answered); err != nil {
				break
			}
			if up {
				good, answered = k, true
				break
			}
		}
		clear(boot[:])
		if err != nil {
			break // a bad tunnel or no kernel module: no other slot helps
		}
		if !up {
			err = fmt.Errorf("no bootstrap slot of the bundle answered (%d tried): the bundle is used up, expired or revoked, or UDP to %s is blocked", n+1, t.Endpoint)
			if n+1 == 10 && len(order) > 10 {
				fmt.Fprintf(os.Stderr, "no answer from 10 bootstrap slots yet (used, or UDP to %s blocked): trying the other %d, %v each\n",
					t.Endpoint, len(order)-10, wgHandshakeWait)
			}
			continue
		}
		touchPending() // the 10 minutes a lost answer is repeated start now
		err = enroll(bundle.Server, bundle.Token, bundle.Fingerprint, allowScripts, allowShell, &dev, ik)
		if netLost(err) { // the same slot once more: the server repeats a lost answer
			touchPending()
			err = enroll(bundle.Server, bundle.Token, bundle.Fingerprint, allowScripts, allowShell, &dev, ik)
		}
		if !slotRefused(err) {
			break
		}
	}
	if err != nil {
		down()
		closeEgress()
		dropFilter()
		return err
	}
	// limdm0 is the device's own tunnel now: a signal must not take it down;
	// the outbound rules stay until the service's next firewall sync
	// carries the tunnel (clearEnrollEgress)
	stop()
	_ = os.Remove(pendingKeyFile())
	if !keep && path != "-" {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("enrolled, but the bundle with its token stays on disk: %w", err)
		}
	}
	return nil
}

// bundleUp builds the bootstrap tunnel t with the slot key boot and waits
// for its first handshake, under wgMu (the signal handler takes the tunnel
// down). With retry (no slot answered yet) a tunnel without a handshake
// whose UDP went past another VPN is tried once more through the VPN
// (wgBypassFallback: a hub that accepts only the VPN's addresses), which
// then stays for the other slots and the device's tunnel; no answer either
// way brings the bypass back.
func bundleUp(t api.WGTunnel, boot wgtypes.Key, retry bool) (bool, error) {
	wgMu.Lock()
	defer wgMu.Unlock()
	if err := tunnelUp(t, boot); err != nil || wgHandshake(t) {
		return err == nil, err
	}
	if !retry || !wgBy.on {
		return false, nil
	}
	wgBypassFallback()
	if err := tunnelUp(t, boot); err != nil || wgHandshake(t) {
		return err == nil, err
	}
	wgBypassFallback() // wgBy.on is false: clears the fallback
	return false, nil
}

// slotHeader marks the server's refusal of a bootstrap slot (used,
// ending, revoked, unknown, bound to another token); only that refusal,
// or a request lost on the network, moves on to the next slot. Other 403
// and 409 (TPM, a key in use) would fail on every slot.
const slotHeader = "X-Limdm-Slot"

// slotRefused: another slot may work.
func slotRefused(err error) bool {
	var he *enrollHTTPError
	if errors.As(err, &he) {
		return he.slot
	}
	return netLost(err)
}

// netLost: the request or its answer got lost on the network.
func netLost(err error) bool {
	var ne *net.OpError
	return errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
}

// enrollHTTPError is an enrollment request the server answered with an error.
type enrollHTTPError struct {
	code   int
	status string
	msg    string
	slot   bool // the slot check refused it (slotHeader)
}

func newEnrollHTTPError(resp *http.Response) *enrollHTTPError {
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return &enrollHTTPError{code: resp.StatusCode, status: resp.Status, msg: strings.TrimSpace(string(msg)),
		slot: resp.Header.Get(slotHeader) == "refused"}
}

func (e *enrollHTTPError) Error() string {
	return fmt.Sprintf("enroll failed: %s: %s", e.status, e.msg)
}

// pendingMaxAge: the server answers a repeated enrollment with the same
// WireGuard and CSR key with the same device for 10 minutes (the used
// bootstrap slot stays reachable that long). Within it a retry (the next
// slot, the enroll.conf service retrying, a rerun after a lost answer)
// sends the keys of the last try again; later ones are new, the server
// would refuse the old WireGuard key as in use.
const pendingMaxAge = 10 * time.Minute

// pendingKeyFile holds the identity key of the bundle enrollment under way
// (0600, next to wg.key.new with its WireGuard key); gone once enrolled.
func pendingKeyFile() string { return filepath.Join(filepath.Dir(wgKeyFile), "device.key.pending") }

// bundleKeys are the WireGuard key and identity key (with CSR) of a bundle
// enrollment: those of the last try while it is younger than pendingMaxAge,
// else new ones, stored before the first request.
func bundleKeys(log *slog.Logger) (wgtypes.Key, *enrollKeys, error) {
	if k, ik, err := pendingKeys(log); err == nil {
		return k, ik, nil
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return k, nil, err
	}
	ik, err := newEnrollKeys(log)
	if err != nil {
		return k, nil, err
	}
	if _, err := writeIfChanged(pendingKeyFile(), string(ik.keyPEM), 0o600); err != nil {
		return k, nil, err
	}
	_, err = writeIfChanged(wgKeyFile+".new", k.String()+"\n", 0o600)
	return k, ik, err
}

// touchPending dates the pending keys to now: the server repeats its answer
// for 10 minutes after the request that got it, so their age counts from
// the last request, not from their creation (a long walk over used slots).
func touchPending() {
	now := time.Now()
	for _, p := range []string{wgKeyFile + ".new", pendingKeyFile()} {
		_ = os.Chtimes(p, now, now)
	}
}

// wgEPCount is the number of addresses wgEndpoint picks from (1 for a
// literal address or a name that does not resolve now).
func wgEPCount(ep string) int {
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		return 1
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return 1
	}
	if addrs, err := wgResolve(host); err == nil && len(addrs) > 0 {
		return len(addrs)
	}
	return 1
}

// pendingKeys reads the keys of the last try (bundleKeys). A wg.key.new of
// a completed enrollment (agent.json names it, loadWGKey takes it up) is
// not one.
func pendingKeys(log *slog.Logger) (wgtypes.Key, *enrollKeys, error) {
	for _, p := range []string{wgKeyFile + ".new", pendingKeyFile()} {
		st, err := os.Stat(p)
		if err != nil {
			return wgtypes.Key{}, nil, err
		}
		if age := time.Since(st.ModTime()); age < 0 || age > pendingMaxAge {
			return wgtypes.Key{}, nil, errors.New("pending enrollment keys expired")
		}
	}
	k, err := readKeyFile(wgKeyFile + ".new")
	if err != nil {
		return k, nil, err
	}
	var c Config
	if b, err := os.ReadFile(configFile); err == nil && json.Unmarshal(b, &c) == nil && c.WGPublicKey == k.PublicKey().String() {
		return k, nil, errors.New("wg.key.new belongs to agent.json")
	}
	b, err := os.ReadFile(pendingKeyFile())
	if err != nil {
		return k, nil, err
	}
	ik, err := enrollKeysFrom(b, log)
	return k, ik, err
}

// enrollKeysFrom rebuilds the enrollment keys of a stored identity key: a
// file key or a TPM key (tpmKeyBlock), with a new CSR and TPM evidence for
// the same public key.
func enrollKeysFrom(keyPEM []byte, log *slog.Logger) (*enrollKeys, error) {
	blk, _ := pem.Decode(keyPEM)
	if blk == nil {
		return nil, errors.New("pending identity key unreadable")
	}
	if blk.Type == tpmKeyBlock {
		ts, err := tpmSignerFor(blk.Bytes)
		if err != nil {
			return nil, err
		}
		csr, err := csrFor(ts)
		if err != nil {
			return nil, err
		}
		ev, err := tpmEvidence(ts, true)
		if err != nil {
			log.Warn("TPM key without attestation", "err", err)
			ev = nil
		}
		return &enrollKeys{keyPEM: keyPEM, csr: csr, ev: ev, ts: ts}, nil
	}
	key, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	csr, err := csrFor(key)
	return &enrollKeys{keyPEM: keyPEM, csr: csr}, err
}
