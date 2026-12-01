package agent

import (
	"context"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Connectivity: reacting to resume and network changes, a declared proxy
// that is unreachable outside the office, and a certificate the server
// rejects.

const (
	netWatchEvery = 10 * time.Second
	// suspendGap is how far the wall clock may run ahead of the monotonic
	// clock between two ticks before it counts as a resume from suspend
	// (CLOCK_MONOTONIC stands still while suspended)
	suspendGap = 30 * time.Second
	// netKickGap bounds the check ins netWatch starts: a flapping link
	// must not turn into a check in every tick
	netKickGap = 20 * time.Second
)

// netWatch notices a resume from suspend and a change of the default route
// (another Wi-Fi, a new address, a VPN taking over). It drops the pooled
// connections, which point into the old network, and checks in and polls at
// once: a lock or wipe waiting on the server must not wait for the remaining
// interval or a backoff built up while the laptop was offline, and the
// loops' timers do not advance during suspend.
func (a *Agent) netWatch(ctx context.Context) {
	t := time.NewTicker(netWatchEvery)
	defer t.Stop()
	prevKey, prevAt := netKey(), time.Now()
	var lastKick time.Time
	pending := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now, key := time.Now(), netKey()
		resumed, changed := suspended(prevAt, now), key != prevKey
		prevKey, prevAt = key, now
		if resumed || changed {
			a.client.CloseIdleConnections()
			a.log.Info("network changed or resumed from suspend", "resumed", resumed, "route", key)
		}
		// a lost network (no default route) waits for the next one
		pending = pending || resumed || (changed && key != "")
		if !pending || now.Sub(lastKick) < netKickGap {
			continue
		}
		pending, lastKick = false, now
		// a few seconds for DHCP and DNS, and the fleet does not wake in step
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second + time.Duration(mrand.Int64N(int64(4*time.Second)))): //nolint:gosec // jitter
		}
		a.kickCheckin()
		select {
		case a.pollNow <- struct{}{}:
		default:
		}
	}
}

// suspended reports whether the wall clock advanced more than suspendGap
// beyond the monotonic clock between prev and now.
func suspended(prev, now time.Time) bool {
	return slept(now.Round(0).Sub(prev.Round(0)), now.Sub(prev))
}

// slept: the wall clock advanced more than suspendGap beyond the monotonic one.
func slept(wall, mono time.Duration) bool { return wall-mono > suspendGap }

// netKey identifies the current network path: the IPv4 default routes with
// their gateways and the addresses of their interfaces, or, without an IPv4
// default route, the global addresses of all interfaces (IPv6 only
// networks). Bridges and veth pairs of containers and VMs do not carry the
// default route, so starting a container changes nothing.
func netKey() string {
	b, _ := os.ReadFile("/proc/net/route")
	routes := defaultRoutes(string(b))
	var parts []string
	var ifs []net.Interface
	if len(routes) == 0 {
		ifs, _ = net.Interfaces()
	}
	for _, r := range routes {
		parts = append(parts, r)
		name, _, _ := strings.Cut(r, " ")
		if ifc, err := net.InterfaceByName(name); err == nil {
			ifs = append(ifs, *ifc)
		}
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.IsGlobalUnicast() {
				parts = append(parts, ipn.IP.String())
			}
		}
	}
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), ",")
}

// defaultRoutes returns "interface gateway" of the usable default routes in
// /proc/net/route (hex fields: Iface Destination Gateway Flags RefCnt Use
// Metric Mask ...).
func defaultRoutes(table string) []string {
	var out []string
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		if flags, err := strconv.ParseUint(f[3], 16, 32); err != nil || flags&1 == 0 { // RTF_UP
			continue
		}
		out = append(out, f[0]+" "+f[2])
	}
	return out
}

// proxyRetry is how long requests go direct first after the proxy failed;
// proxyDialTimeout bounds the connection to the proxy itself, so an office
// proxy that silently drops packets elsewhere costs seconds, not the full
// dial timeout.
const (
	proxyRetry       = 5 * time.Minute
	proxyDialTimeout = 5 * time.Second
)

// proxySkipped reports whether a proxy failure at failed (unix nanos, 0 for
// none) still sends requests direct first.
func proxySkipped(failed int64, now time.Time) bool {
	return failed != 0 && now.Sub(time.Unix(0, failed)) < proxyRetry
}

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// proxyDial gives connections to the proxy proxyDialTimeout; connections to
// the server keep the dialer's own timeout.
func proxyDial(next dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if isProxyAddr(addr) {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, proxyDialTimeout)
			defer cancel() // ends the dial only, not the established connection
		}
		return next(ctx, network, addr)
	}
}

// isProxyAddr reports whether addr (host:port) is the proxy the agent uses
// for its HTTPS requests.
func isProxyAddr(addr string) bool {
	u, err := agentProxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "limdm.invalid"}})
	if err != nil || u == nil {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port) == addr
}

// errRejected: the server answered 401, it does not accept the client
// certificate (expired by its clock, or revoked).
var errRejected = errors.New("the server rejected the client certificate")

// rejectedRenewEvery bounds renewals after a rejection: a revoked device
// would otherwise ask for a new certificate on every attempt.
const rejectedRenewEvery = time.Hour

// renewRejected renews the identity once after the server rejected the
// certificate: a device clock far behind never reaches the renewal window
// on its own, while /renew still accepts the certificate within its grace.
func (a *Agent) renewRejected(ctx context.Context) {
	if !a.renewTried.IsZero() && time.Since(a.renewTried) < rejectedRenewEvery {
		return
	}
	a.renewTried = time.Now()
	a.log.Warn("the server rejected the client certificate, renewing it")
	prev := a.renewNow
	a.renewNow = true
	a.renewIdentity(ctx)
	if a.renewNow { // failed: the next attempt waits for rejectedRenewEvery
		a.renewNow = prev
		return
	}
	a.kickCheckin() // renewed: check in with it now, not after the backoff
}
