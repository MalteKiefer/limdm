package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// The management tunnel: when the server runs the WireGuard hub, the agent
// reaches it only through its own interface limdm0, set up with iproute2
// (wgctrl configures keys and peers but cannot create a link) and
// independent of NetworkManager, so servers and minimal installs work too.

const wgIface = "limdm0"

// wgKeyFile holds the device's WireGuard private key, next to the client
// key; a variable so tests write elsewhere.
var wgKeyFile = configDir + "/wg.key"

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
// IPv4 routes of the allowed IPs: a network manager that flushes foreign
// routes leaves the interface up but unused. Tests replace it.
var wgLinkOK = func(t api.WGTunnel) bool {
	ifc, err := net.InterfaceByName(wgIface)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return false
	}
	as, _ := ifc.Addrs()
	if !slices.ContainsFunc(as, func(a net.Addr) bool { return samePrefix(a.String(), t.Address) }) {
		return false
	}
	routes := readFile("/proc/net/route")
	for _, c := range t.AllowedIPs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Addr().Is4() && !strings.Contains(routes, procRoute(p)) {
			return false
		}
	}
	return true
}

func samePrefix(a, b string) bool {
	pa, err1 := netip.ParsePrefix(a)
	pb, err2 := netip.ParsePrefix(b)
	return err1 == nil && err2 == nil && pa == pb
}

// procRoute is the start of the /proc/net/route line of an IPv4 route on
// limdm0: the destination in hex, in the kernel's (little endian) order.
func procRoute(p netip.Prefix) string {
	a := p.Masked().Addr().As4()
	return fmt.Sprintf("%s\t%02X%02X%02X%02X\t", wgIface, a[3], a[2], a[1], a[0])
}

// wgConfig is the wgctrl configuration of a tunnel; it checks what the
// server or the bundle sent before anything reaches ip(8).
func wgConfig(t api.WGTunnel, key wgtypes.Key) (wgtypes.Config, error) {
	pub, err := wgtypes.ParseKey(t.ServerPublicKey)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel server public key: %w", err)
	}
	if _, err := netip.ParsePrefix(t.Address); err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel address: %w", err)
	}
	ep, err := net.ResolveUDPAddr("udp", t.Endpoint)
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("tunnel endpoint: %w", err)
	}
	var allowed []net.IPNet
	for _, c := range t.AllowedIPs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return wgtypes.Config{}, fmt.Errorf("tunnel allowed IPs: %w", err)
		}
		allowed = append(allowed, *n)
	}
	if len(allowed) == 0 {
		return wgtypes.Config{}, errors.New("tunnel without allowed IPs")
	}
	ka := time.Duration(t.Keepalive) * time.Second
	return wgtypes.Config{PrivateKey: &key, ReplacePeers: true, Peers: []wgtypes.PeerConfig{{
		PublicKey: pub, Endpoint: ep, ReplaceAllowedIPs: true, AllowedIPs: allowed, PersistentKeepaliveInterval: &ka,
	}}}, nil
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
	return nil
}

// tunnelCurrent: limdm0 runs with key, the one server peer of t, its
// address and routes; the cheap check before each check in and poll.
func tunnelCurrent(t api.WGTunnel, key wgtypes.Key) bool {
	dev, err := wgDevice(wgIface)
	if err != nil || dev.PrivateKey != key || len(dev.Peers) != 1 {
		return false
	}
	pub, err := wgtypes.ParseKey(t.ServerPublicKey)
	return err == nil && dev.Peers[0].PublicKey == pub && wgLinkOK(t)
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

func readWGKey() (wgtypes.Key, error) {
	b, err := os.ReadFile(wgKeyFile)
	if err != nil {
		return wgtypes.Key{}, err
	}
	return wgtypes.ParseKey(strings.TrimSpace(string(b)))
}

// wgMu: the check in and the poll loop both ensure the tunnel.
var wgMu sync.Mutex

// ensureTunnel brings limdm0 back when it is missing or differs from
// agent.json (a reboot, ip link del, a network manager): on every start
// and before each check in and poll. A missing kernel module is an event,
// the agent keeps running and tries again.
func (a *Agent) ensureTunnel() {
	t := a.cfg.WG
	if t == nil || a.retired.Load() {
		return
	}
	wgMu.Lock()
	defer wgMu.Unlock()
	key, err := readWGKey()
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

// DesktopTunnel is the management tunnel for limdm status.
type DesktopTunnel struct {
	Up        bool       `json:"up"`
	Handshake *time.Time `json:"last_handshake,omitempty"`
}

// tunnelStatus is the live tunnel state; nil without a tunnel.
func (a *Agent) tunnelStatus() *DesktopTunnel {
	if a == nil || a.cfg.WG == nil {
		return nil
	}
	st := &DesktopTunnel{Up: wgLinkOK(*a.cfg.WG)}
	if dev, err := wgDevice(wgIface); err == nil && len(dev.Peers) > 0 && !dev.Peers[0].LastHandshakeTime.IsZero() {
		h := dev.Peers[0].LastHandshakeTime
		st.Handshake = &h
	}
	return st
}

// EnrollBundle enrolls through the bootstrap tunnel of an enrollment
// bundle (path, or "-" for in): limdm0 comes up with the bootstrap key,
// the device sends its own WireGuard key with the enrollment and the
// tunnel is set up again with it. A failed enrollment takes limdm0 down.
func EnrollBundle(path string, in io.Reader, allowScripts, allowShell bool) error {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(in, 64<<10))
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return err
	}
	var bundle api.EnrollBundle
	err = json.Unmarshal(b, &bundle)
	clear(b) // the bootstrap key
	if err != nil {
		return fmt.Errorf("enrollment bundle: %w", err)
	}
	if bundle.Server == "" || bundle.Fingerprint == "" || bundle.Token == "" || bundle.BootstrapKey == "" {
		return errors.New("enrollment bundle: server, fingerprint, token or bootstrap key missing")
	}
	boot, err := wgtypes.ParseKey(bundle.BootstrapKey)
	bundle.BootstrapKey = ""
	if err != nil {
		return fmt.Errorf("enrollment bundle: bootstrap key: %w", err)
	}
	err = tunnelUp(bundle.Bootstrap, boot)
	clear(boot[:])
	if err == nil {
		var dev wgtypes.Key
		if dev, err = wgtypes.GeneratePrivateKey(); err == nil {
			err = enroll(bundle.Server, bundle.Token, bundle.Fingerprint, allowScripts, allowShell, &dev)
			clear(dev[:])
		}
	}
	if err != nil {
		_ = wgIP("link", "del", "dev", wgIface)
	}
	return err
}
