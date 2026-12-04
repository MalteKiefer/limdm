package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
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
// wgStale for its first handshake.
var wgUpAt time.Time

// maxSlotTries bounds the bootstrap slots one enrollment tries: each
// unanswered slot costs wgHandshakeWait, and an expired bundle has none
// left at all.
// ponytail: 10 random slots, a nearly used up large token may need a retry.
const maxSlotTries = 10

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
// flushes foreign routes, or another VPN's policy rules (Tailscale's table
// 52), leave the interface up but unused. Tests replace it.
var wgLinkOK = func(t api.WGTunnel) bool {
	ifc, err := net.InterfaceByName(wgIface)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return false
	}
	as, _ := ifc.Addrs()
	if !slices.ContainsFunc(as, func(a net.Addr) bool { return samePrefix(a.String(), t.Address) }) {
		return false
	}
	return wgRouteDev(t.ServerAddress) == wgIface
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

// wgConfig is the wgctrl configuration of a tunnel; it checks what the
// server or the bundle sent before anything reaches ip(8). The tunnel may
// carry only the server address: a wider prefix would take over the
// default route or the LAN, and an endpoint inside it would loop.
func wgConfig(t api.WGTunnel, key wgtypes.Key) (wgtypes.Config, error) {
	pub, err := wgtypes.ParseKey(t.ServerPublicKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel server public key: %w", err)
	}
	if p, err := netip.ParsePrefix(t.Address); err != nil || !p.IsSingleIP() {
		return wgtypes.Config{}, fmt.Errorf("tunnel address %q: one address (/32 or /128) expected", t.Address)
	}
	srv, err := netip.ParseAddr(t.ServerAddress)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel server address: %w", err)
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
	ep, err := net.ResolveUDPAddr("udp", t.Endpoint)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel endpoint: %w", err)
	}
	if ip, ok := netip.AddrFromSlice(ep.IP); ok && ip.Unmap() == srv {
		return wgtypes.Config{}, fmt.Errorf("tunnel endpoint %s lies inside the tunnel", t.Endpoint)
	}
	ka := time.Duration(t.Keepalive) * time.Second
	return wgtypes.Config{PrivateKey: &key, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{
		PublicKey: pub, Endpoint: ep, ReplaceAllowedIPs: true, AllowedIPs: allowed, PersistentKeepaliveInterval: &ka,
	}}}, nil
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

// tunnelUp (re)creates limdm0 for t with key. It starts from a fresh link,
// so no address or route of an older configuration (the bootstrap) stays.
func tunnelUp(t api.WGTunnel, key wgtypes.Key) error {
	cfg, err := wgConfig(t, key)
	if err != nil {
		return err
	}
	addr, _ := netip.ParsePrefix(t.Address)
	_ = wgIP("link", "del", "dev", wgIface) // usually absent
	if err := wgIP("link", "add", "dev", wgIface, "type", "wireguard"); err != nil {
		return fmt.Errorf("creating %s failed, is the wireguard kernel module available (modprobe wireguard)? %w", wgIface, err)
	}
	if err := wgConfigure(wgIface, cfg); err != nil {
		return fmt.Errorf("configuring %s: %w", wgIface, err)
	}
	if err := wgIP("address", "add", addr.String(), "dev", wgIface); err != nil {
		return err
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

// tunnelCurrent: limdm0 runs with key, the one server peer of t at its
// endpoint, has had a handshake within wgStale, and has its address and
// route; the cheap check before each check in and poll.
func tunnelCurrent(t api.WGTunnel, key wgtypes.Key) bool {
	dev, err := wgDevice(wgIface)
	if err != nil || dev.PrivateKey != key || len(dev.Peers) != 1 {
		return false
	}
	p := dev.Peers[0]
	pub, err := wgtypes.ParseKey(t.ServerPublicKey)
	if err != nil || p.PublicKey != pub {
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

// removeTunnel takes limdm0 down and deletes the device key (retire,
// wipe, release): a device that left management keeps no way into the hub.
func removeTunnel() error {
	var err error
	if _, derr := wgDevice(wgIface); derr == nil {
		err = wgIP("link", "del", "dev", wgIface)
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
	t := a.tunnel()
	if t == nil || a.retired.Load() {
		return
	}
	wgMu.Lock()
	defer wgMu.Unlock()
	unlock, err := wgLock(syscall.LOCK_EX | syscall.LOCK_NB)
	if err != nil {
		return // "enroll --bundle" runs: its tunnel stays, the restart after it brings the new one
	}
	defer unlock()
	key, err := loadWGKey(a.cfg.WGPublicKey)
	if err == nil && tunnelCurrent(*t, key) {
		return
	}
	if err == nil {
		err = tunnelUp(*t, key)
	}
	if err != nil {
		a.event("%s", fmt.Sprintf("management tunnel %s not up: %v", wgIface, err))
		return
	}
	a.log.Info("management tunnel up", "interface", wgIface, "address", t.Address, "endpoint", t.Endpoint)
}

// setTunnel takes the tunnel the server sent with a poll or check in (a new
// endpoint or hub key): checked like the bundle's, stored in agent.json and
// applied at once. A device without a tunnel ignores it: the server knows
// no key of it, it enrolls again with a bundle. A new server address would
// move the server URL as well, which needs a new enrollment too.
func (a *Agent) setTunnel(t *api.WGTunnel) {
	cur := a.tunnel()
	if t == nil || cur == nil || tunnelEqual(*t, *cur) {
		return
	}
	wgMu.Lock()
	err := tunnelServer(a.cfg.Server, *t)
	if err == nil {
		var key wgtypes.Key
		if key, err = loadWGKey(a.cfg.WGPublicKey); err == nil {
			_, err = wgConfig(*t, key)
			clear(key[:])
		}
	}
	if err == nil {
		err = storeTunnel(configFile, *t)
	}
	wgMu.Unlock()
	if err != nil {
		a.event("%s", fmt.Sprintf("management tunnel from the server refused: %v", err))
		return
	}
	a.wg.Store(t)
	a.log.Info("management tunnel changed by the server", "endpoint", t.Endpoint, "address", t.Address)
	a.ensureTunnel()
}

func tunnelEqual(a, b api.WGTunnel) bool {
	return a.Address == b.Address && a.ServerPublicKey == b.ServerPublicKey && a.Endpoint == b.Endpoint &&
		a.ServerAddress == b.ServerAddress && a.Keepalive == b.Keepalive && slices.Equal(a.AllowedIPs, b.AllowedIPs)
}

// storeTunnel replaces the tunnel in agent.json (path) and keeps every
// other key as it is.
func storeTunnel(path string, t api.WGTunnel) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	m["wg"], _ = json.Marshal(t)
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
// handshake; one round trip is enough, WireGuard retries every 5 s.
var wgHandshakeWait = 6 * time.Second

// wgHandshake waits for the first handshake on limdm0. A revoked or used
// slot gets none: the hub answers no unknown key. One UDP packet to the
// server starts the handshake, also without a keepalive. Tests replace it.
var wgHandshake = func(t api.WGTunnel) bool {
	if c, err := net.Dial("udp", net.JoinHostPort(t.ServerAddress, "9")); err == nil { // discard
		_, _ = c.Write([]byte{0})
		_ = c.Close()
	}
	for end := time.Now().Add(wgHandshakeWait); ; time.Sleep(200 * time.Millisecond) {
		if dev, err := wgDevice(wgIface); err == nil && len(dev.Peers) == 1 && !dev.Peers[0].LastHandshakeTime.IsZero() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

// removeOnSignal takes the bootstrap limdm0 down when enrollment is
// interrupted (Ctrl-C, systemctl stop), so the bundle's peer does not stay
// configured; the returned func ends the watch.
func removeOnSignal() func() {
	sig, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sig:
			_ = wgIP("link", "del", "dev", wgIface)
			os.Exit(1)
		case <-done:
		}
	}()
	return func() { signal.Stop(sig); close(done) }
}

// EnrollBundle enrolls through a bootstrap tunnel of an enrollment bundle
// (path, or "-" for in): limdm0 comes up with the key of a random slot, the
// device sends its own WireGuard key with the enrollment and the tunnel is
// set up again with it. A slot without a handshake or refused by the
// server (used by another installer) gives way to the next. A failed
// enrollment takes limdm0 down. The bundle file holds the token and the
// bootstrap keys: it must be root's like enroll.conf and is deleted after
// success unless keep.
func EnrollBundle(path string, in io.Reader, allowScripts, allowShell, keep bool) error {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(in, 1<<20)) // 500 slots
	} else if err = secureEnrollFile(path, enrollOwner); err == nil {
		b, err = os.ReadFile(path)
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
	if err := os.MkdirAll(filepath.Dir(wgKeyFile), 0o700); err != nil {
		return err
	}
	unlock, err := wgLock(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	defer removeOnSignal()()
	tunnelDirect.Store(true)
	defer tunnelDirect.Store(false)
	dev, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	defer clear(dev[:])
	order := mrand.Perm(len(bundle.Slots)) //nolint:gosec // spreads installers over slots, not a secret
	order = order[:min(len(order), maxSlotTries)]
	for _, i := range order {
		t := bundle.Bootstrap
		t.Address = bundle.Slots[i].Address
		boot, kerr := wgtypes.ParseKey(bundle.Slots[i].PrivateKey)
		if kerr != nil {
			err = fmt.Errorf("enrollment bundle: bootstrap key: %w", kerr)
			break
		}
		err = tunnelUp(t, boot)
		clear(boot[:])
		if err != nil {
			break // a bad tunnel or no kernel module: no other slot helps
		}
		if !wgHandshake(t) {
			err = fmt.Errorf("no bootstrap slot of the bundle answered (%d tried): the bundle is used up, expired or revoked, or UDP to %s is blocked", len(order), t.Endpoint)
			continue
		}
		err = enroll(bundle.Server, bundle.Token, bundle.Fingerprint, allowScripts, allowShell, &dev)
		if !slotRefused(err) {
			break
		}
	}
	if err != nil {
		_ = wgIP("link", "del", "dev", wgIface)
		return err
	}
	if !keep && path != "-" {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("enrolled, but the bundle with its token stays on disk: %w", err)
		}
	}
	return nil
}

// slotRefused: the server turned the slot away (used by another installer
// in the meantime), another slot may work.
func slotRefused(err error) bool {
	var he *enrollHTTPError
	return errors.As(err, &he) && (he.code == http.StatusForbidden || he.code == http.StatusConflict)
}

// enrollHTTPError is an enrollment the server answered with an error.
type enrollHTTPError struct {
	code   int
	status string
	msg    string
}

func (e *enrollHTTPError) Error() string {
	return fmt.Sprintf("enroll failed: %s: %s", e.status, e.msg)
}
