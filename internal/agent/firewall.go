package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// fwRule is one rule LiMDM manages on the host firewall. The state keeps
// the applied ones so rules no longer declared can be deleted. Entries of
// agents before zones (port and from only) read as inbound rules of the
// default zone.
type fwRule struct {
	Port  string `json:"port,omitempty"`
	From  string `json:"from,omitempty"`
	Zone  string `json:"zone,omitempty"`  // firewalld zone, empty is the default zone
	Iface string `json:"iface,omitempty"` // ufw: inbound interface; firewalld: interface bound to Zone (no port)
	To    string `json:"to,omitempty"`    // outbound destination
	Out   bool   `json:"out,omitempty"`
}

// errUnrendered: a firewall template the server could not render for this
// device reaches the agent still marked; the firewall stays as it is.
var errUnrendered = errors.New("template could not be rendered on the server (see the preview in the console); firewall left as it is")

// egressPolicy is the name of the firewalld policy for outbound filtering.
const egressPolicy = "limdm-egress"

// egressBase is what outbound deny always allows besides the LiMDM server:
// DNS, DHCP (v4 and v6) and NTP (certificates need the right time), with
// the key exchange of NTS (4460/tcp) that Ubuntu's chrony pools use.
var egressBase = []fwRule{{Out: true, Port: "53/udp"}, {Out: true, Port: "53/tcp"}, {Out: true, Port: "67/udp"}, {Out: true, Port: "547/udp"},
	{Out: true, Port: "123/udp"}, {Out: true, Port: "4460/tcp"}}

func or1(l []string) []string {
	if len(l) == 0 {
		return []string{""}
	}
	return l
}

// wantRules expands the declaration into the rules of one backend: ufw and
// nftables match interface and source per rule, firewalld binds them to the
// zone. server are the outbound rules that keep the LiMDM server reachable.
func wantRules(f api.Firewall, firewalld bool, server []fwRule) []fwRule {
	var out []fwRule
	add := func(r fwRule) {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	for _, r := range f.FirewallRules() {
		add(fwRule{Port: r.Port, From: r.From})
	}
	for _, z := range f.Zones {
		if firewalld {
			for _, i := range z.Interfaces {
				add(fwRule{Zone: z.Name, Iface: i})
			}
			for _, s := range z.Sources {
				add(fwRule{Zone: z.Name, From: s})
			}
			for _, p := range z.Allow {
				add(fwRule{Zone: z.Name, Port: p})
			}
			continue
		}
		for _, p := range z.Allow {
			for _, i := range or1(z.Interfaces) {
				for _, s := range or1(z.Sources) {
					add(fwRule{Port: p, From: s, Iface: i})
				}
			}
		}
	}
	if egressDeny(f) {
		for _, e := range f.Outbound.Allow {
			add(fwRule{Out: true, To: e.To, Port: e.Port})
		}
		for _, r := range slices.Concat(egressBase, server) {
			add(r)
		}
	}
	return out
}

func egressDeny(f api.Firewall) bool { return f.Outbound != nil && f.Outbound.Policy == "deny" }

// serverEgress are the outbound rules to the LiMDM server, or to the proxy
// the agent reaches it through.
func (a *Agent) serverEgress() ([]fwRule, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.Server, nil)
	if err != nil {
		return nil, err
	}
	u := req.URL
	if p, err := agentProxy(req); !tunnelDirect.Load() && err == nil && p != nil { // tunnel traffic goes direct
		u = p
	}
	port := u.Port()
	if port == "" {
		port = map[bool]string{true: "443", false: "80"}[u.Scheme == "https"]
	}
	ips, err := net.DefaultResolver.LookupHost(ctx, u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("outbound deny needs the server address: %w", err)
	}
	var out []fwRule
	for _, ip := range ips {
		out = append(out, fwRule{Out: true, To: ip, Port: port + "/tcp"})
	}
	// the server URL lies inside the management tunnel: its UDP endpoint
	// too, and that of the tunnel it falls back to while a new one from the
	// server waits for its first handshake (setTunnel); that one is best
	// effort, the current one is needed
	wgMu.Lock()
	tunnels := []*api.WGTunnel{a.tunnel(), a.wgPrev}
	wgMu.Unlock()
	for i, t := range tunnels {
		if t == nil {
			continue
		}
		host, wport, err := net.SplitHostPort(t.Endpoint)
		if err == nil {
			ips, err = net.DefaultResolver.LookupHost(ctx, host)
		}
		if err != nil {
			if i > 0 {
				continue
			}
			return nil, fmt.Errorf("outbound deny needs the tunnel endpoint: %w", err)
		}
		for _, ip := range ips {
			out = append(out, fwRule{Out: true, To: ip, Port: wport + "/udp"})
		}
	}
	return out, nil
}

// ufwArgs are the ufw arguments that add (or, with del, delete) a rule.
func ufwArgs(r fwRule, del bool) []string {
	var args []string
	if del {
		args = []string{"delete"}
	}
	port, proto, _ := strings.Cut(r.Port, "/")
	switch {
	case r.Out && r.To == "":
		return append(args, "allow", "out", r.Port)
	case r.Out:
		args = append(args, "allow", "out", "to", r.To)
		if r.Port != "" {
			args = append(args, "port", port, "proto", proto)
		}
		return args
	case r.Iface != "":
		args = append(args, "allow", "in", "on", r.Iface)
		if r.From != "" {
			args = append(args, "from", r.From)
		}
		return append(args, "to", "any", "port", port, "proto", proto)
	case r.From == "":
		return append(args, "allow", r.Port)
	}
	return append(args, "allow", "from", r.From, "to", "any", "port", port, "proto", proto)
}

// family is the rich rule address family of an address or network.
func family(addr string) string {
	if strings.Contains(addr, ":") {
		return "ipv6"
	}
	return "ipv4"
}

// richPort is the port part of a rich rule ("" without a port).
func richPort(p string) string {
	if p == "" {
		return ""
	}
	port, proto, _ := strings.Cut(strings.Replace(p, ":", "-", 1), "/")
	return ` port port="` + port + `" protocol="` + proto + `"`
}

// firewalldArgs are the firewall-cmd options (after --permanent) that add
// or remove a rule: a port, a rich rule for a source network, a zone
// binding or an outbound rule of the LiMDM policy.
func firewalldArgs(r fwRule, del bool) []string {
	verb := "--add-"
	if del {
		verb = "--remove-"
	}
	if r.Out {
		rule := "rule"
		if r.To != "" {
			rule += ` family="` + family(r.To) + `" destination address="` + r.To + `"`
		}
		return []string{"--policy=" + egressPolicy, verb + "rich-rule=" + rule + richPort(r.Port) + " accept"}
	}
	var args []string
	if r.Zone != "" {
		args = []string{"--zone=" + r.Zone}
	}
	switch {
	case r.Iface != "" && del:
		return append(args, "--remove-interface="+r.Iface)
	case r.Iface != "":
		return append(args, "--change-interface="+r.Iface) // moves it from the zone it is in
	case r.Port == "":
		return append(args, verb+"source="+r.From)
	case r.From == "":
		port, proto, _ := strings.Cut(strings.Replace(r.Port, ":", "-", 1), "/")
		return append(args, verb+"port="+port+"/"+proto)
	}
	return append(args, verb+`rich-rule=rule family="`+family(r.From)+`" source address="`+r.From+`"`+richPort(r.Port)+" accept")
}

// firewalldPrepare creates the zones the rules name and the outbound policy
// (deny), or deletes the policy when outbound deny is no longer declared.
// It returns the applied rules without those the deleted policy took along.
func firewalldPrepare(want, applied []fwRule, deny bool) ([]fwRule, bool, error) {
	changed := false
	zones, _ := sh("firewall-cmd", "--permanent", "--get-zones")
	have := strings.Fields(zones)
	var errs []error
	for _, r := range want {
		if r.Zone != "" && !slices.Contains(have, r.Zone) {
			_, err := sh("firewall-cmd", "--permanent", "--new-zone="+r.Zone)
			errs = append(errs, err)
			have = append(have, r.Zone)
			changed = true
		}
	}
	_, infoErr := sh("firewall-cmd", "--permanent", "--info-policy="+egressPolicy)
	switch {
	case deny && infoErr != nil:
		for _, args := range [][]string{{"--new-policy=" + egressPolicy}, {"--policy=" + egressPolicy, "--add-ingress-zone=HOST"},
			{"--policy=" + egressPolicy, "--add-egress-zone=ANY"}} { // REJECT only once its allow rules are in
			if _, err := sh("firewall-cmd", append([]string{"--permanent"}, args...)...); err != nil {
				return applied, changed, fmt.Errorf("outbound policy (firewalld 0.9 or newer): %w", err)
			}
		}
		changed = true
	case !deny && infoErr == nil:
		if _, err := sh("firewall-cmd", "--permanent", "--delete-policy="+egressPolicy); err != nil {
			return applied, changed, err
		}
		changed = true
		fallthrough
	case !deny:
		applied = slices.DeleteFunc(slices.Clone(applied), func(r fwRule) bool { return r.Out })
	}
	return applied, changed, errors.Join(errs...)
}

// syncFirewallRules adds the declared rules and deletes the ones LiMDM
// added before that are no longer declared. Rules added by hand or by
// agents before this version are never deleted. Outbound deny is switched
// on after its allow rules and off before they go.
func (a *Agent) syncFirewallRules() (err error) {
	defer func() {
		if err == nil {
			a.clearEnrollEgress() // the rules now carry the tunnel itself
		}
	}()
	if a.pol.Firewall.Template {
		return errUnrendered
	}
	if onPVE() {
		return errPVEFirewall
	}
	if a.host.family == "alpine" || a.host.family == "void" {
		return a.syncNftables()
	}
	// the backend is the firewall that runs; applyFirewall names the one it
	// installs and enables instead
	ufw := false
	switch {
	case unitActive("firewalld"):
	case hasCmd("ufw") && ufwActive():
		ufw = true
	default: // only a local nftables ruleset filters
		if len(wantRules(a.pol.Firewall, true, nil)) == 0 && len(a.state.FirewallRules) == 0 && a.state.FirewallEgress != "deny" {
			return nil
		}
		// LiMDM's own nftables table cannot help here: nftables runs every
		// base chain, so the drop policy of the local ruleset still drops
		// what a LiMDM table accepts
		return errors.New("neither firewalld nor ufw is active: a local nftables ruleset filters and LiMDM does not edit it; add the declared rules to it, or disable nftables.service so the agent sets up firewalld or ufw")
	}
	return a.syncFirewallBackend(ufw)
}

func ufwActive() bool {
	out, _ := sh("ufw", "status")
	return strings.Contains(out, "Status: active")
}

// syncFirewallBackend is syncFirewallRules for ufw or (ufw false) firewalld.
func (a *Agent) syncFirewallBackend(ufw bool) error {
	f := a.pol.Firewall
	deny := egressDeny(f)
	var server []fwRule
	if deny {
		var err error
		if server, err = a.serverEgress(); err != nil {
			return err // nothing changed: never deny outbound without a way back
		}
	}
	want := wantRules(f, !ufw, server)
	applied := slices.Clone(a.state.FirewallRules)
	var errs []error
	changed := false
	if ufw {
		if !deny && a.state.FirewallEgress == "deny" || f.Outbound != nil && f.Outbound.Policy == "allow" && a.state.FirewallEgress != "allow" {
			if _, err := sh("ufw", "default", "allow", "outgoing"); err != nil {
				return err
			}
			a.state.FirewallEgress = "allow"
		}
	} else if deny || len(f.Zones) > 0 || slices.ContainsFunc(applied, func(r fwRule) bool { return r.Out || r.Zone != "" }) {
		// only with zones or outbound filtering, now or before: a plain
		// declaration runs exactly the firewall-cmd calls it did before zones
		var err error
		if applied, changed, err = firewalldPrepare(want, applied, deny); err != nil {
			return err
		}
	}
	apply := func(r fwRule, del bool) error {
		if ufw {
			_, err := sh("ufw", ufwArgs(r, del)...)
			return err
		}
		_, err := sh("firewall-cmd", append([]string{"--permanent"}, firewalldArgs(r, del)...)...)
		changed = changed || err == nil
		return err
	}
	// what the firewall holds: a rule removed by hand or by a package hook
	// since LiMDM added it is added again
	added := ""
	if ufw {
		added, _ = sh("ufw", "show", "added")
	}
	// add first: never close a port before its replacement is open
	for _, r := range want {
		known := slices.Contains(applied, r)
		if known {
			present, reload := fwRuleLive(r, ufw, added)
			changed = changed || reload
			if present {
				continue
			}
			a.event("firewall rule missing, added again: %s", ruleText(r))
		}
		if err := apply(r, false); err != nil {
			errs = append(errs, err)
		} else if !known {
			applied = append(applied, r)
		}
	}
	addFailed := len(errs) > 0
	for _, r := range slices.Clone(applied) {
		if slices.Contains(want, r) || addFailed && r.Out {
			continue // an outbound rule (the old server address) stays until its replacement is in
		}
		if err := apply(r, true); err != nil {
			errs = append(errs, err)
			continue
		}
		applied = slices.DeleteFunc(applied, func(e fwRule) bool { return e == r })
		a.event("firewall rule removed: %s", ruleText(r))
	}
	if ufw && deny && a.state.FirewallEgress != "deny" && len(errs) == 0 {
		if _, err := sh("ufw", "default", "deny", "outgoing"); err != nil {
			errs = append(errs, err)
		} else {
			a.state.FirewallEgress = "deny"
		}
	}
	if !ufw && deny && !addFailed {
		if out, err := sh("firewall-cmd", "--permanent", "--info-policy="+egressPolicy); err == nil && !strings.Contains(out, "target: REJECT") {
			if _, err := sh("firewall-cmd", "--permanent", "--policy="+egressPolicy, "--set-target=REJECT"); err != nil {
				errs = append(errs, err)
			} else {
				changed = true
			}
		}
	}
	if changed {
		if _, err := sh("firewall-cmd", "--reload"); err != nil {
			errs = append(errs, err)
		}
	}
	a.state.FirewallRules = applied
	return errors.Join(errs...)
}

// fwRuleLive reports whether a rule LiMDM applied before is still in the
// firewall, and for firewalld whether only the runtime lost it (the
// permanent configuration has it, a reload brings it back). added is the
// output of `ufw show added`; unreadable, the state is trusted.
func fwRuleLive(r fwRule, ufw bool, added string) (present, reload bool) {
	if ufw {
		if strings.TrimSpace(added) == "" {
			return true, false
		}
		want := strings.Join(ufwArgs(r, false), " ")
		for _, l := range strings.Split(added, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "ufw ") && strings.Join(ufwWords(strings.TrimSpace(l)), " ") == want {
				return true, false
			}
		}
		return false, false
	}
	q := firewalldArgs(r, false)
	last := q[len(q)-1]
	last = strings.Replace(last, "--change-interface=", "--add-interface=", 1)
	q[len(q)-1] = "--query-" + strings.TrimPrefix(last, "--add-")
	if _, err := sh("firewall-cmd", append([]string{"--permanent"}, q...)...); err != nil {
		return false, false
	}
	_, err := sh("firewall-cmd", q...)
	return true, err != nil
}

// ruleText describes a rule for events.
func ruleText(r fwRule) string {
	if r.Out {
		return "outbound " + strings.TrimSpace(firstNonEmpty(r.To, "any")+" "+r.Port)
	}
	s := firstNonEmpty(r.Port, "binding")
	if r.Zone != "" {
		s += " zone " + r.Zone
	}
	if r.Iface != "" {
		s += " on " + r.Iface
	}
	return s + " " + firstNonEmpty(r.From, "from anywhere")
}

// Outbound deny during a bundle enrollment: the firewall lets out only the
// server of the device's current enrollment, so the bootstrap tunnel (UDP to
// the bundle's endpoint) and the hub behind it (TCP through limdm0) would be
// dropped, and a device enrolled before the hub could never move to it.
// "enroll --bundle" opens both in the firewall that drops (LiMDM's nft
// table, its firewalld policy or ufw's outgoing default; an accept in a
// table of its own would not help, every table's drop is final) and records
// them in enrollEgressFile. A failed enrollment closes them again; after a
// successful one they stay until the service's next firewall sync carries
// the tunnel (clearEnrollEgress).

// enrollEgressComment marks the nft rules, deleted by it (handles change
// when the service reloads the table).
const enrollEgressComment = "limdm-enroll"

func enrollEgressFile() string { return filepath.Join(filepath.Dir(wgKeyFile), "enroll-egress.json") }

// enrollEgress is what openEnrollEgress opened: the backend and, for ufw and
// firewalld, the rules (nft finds its own by enrollEgressComment).
type enrollEgress struct {
	Backend string   `json:"backend"`
	Rules   []fwRule `json:"rules,omitempty"`
}

// egressBackend names the firewall whose LiMDM outbound deny is live: nft
// (LiMDM's table on Alpine and Void), firewalld, ufw, "" for none. Tests
// replace it.
var egressBackend = func() string {
	if out, err := sh("nft", "list", "chain", "inet", "limdm", "output"); err == nil && strings.Contains(out, "policy drop") {
		return "nft"
	}
	if hasCmd("firewall-cmd") && unitActive("firewalld") {
		if out, err := sh("firewall-cmd", "--info-policy="+egressPolicy); err == nil && strings.Contains(out, "target: REJECT") {
			return "firewalld"
		}
	}
	if hasCmd("ufw") {
		out, _ := sh("ufw", "status", "verbose")
		if strings.Contains(out, "Status: active") && (strings.Contains(out, "deny (outgoing)") || strings.Contains(out, "reject (outgoing)")) {
			return "ufw"
		}
	}
	return ""
}

// enrollEgressRules: TCP to the hub (the bundle's server URL, an address in
// the tunnel) and UDP to every address of the bundle's endpoint.
func enrollEgressRules(server, endpoint string) ([]fwRule, error) {
	u, err := url.Parse(server)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = map[bool]string{true: "443", false: "80"}[u.Scheme == "https"]
	}
	out := []fwRule{{Out: true, To: u.Hostname(), Port: port + "/tcp"}}
	host, wport, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	if a, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = wgResolve(host); err != nil {
		return nil, err
	}
	for _, a := range addrs {
		out = append(out, fwRule{Out: true, To: a.Unmap().String(), Port: wport + "/udp"})
	}
	return out, nil
}

// openEnrollEgress opens the way to the hub of a bundle for an enrollment
// (see above) and returns the func that closes it again. Failures are
// warnings: the enrollment then fails on its own with its own message.
func openEnrollEgress(server, endpoint string) func() {
	backend := egressBackend()
	if backend == "" {
		return func() {}
	}
	rules, err := enrollEgressRules(server, endpoint)
	if err != nil {
		fmt.Fprintln(os.Stderr, "outbound deny: the way to the hub stays closed:", err)
		return func() {}
	}
	if backend == "ufw" { // only what ufw lacks: closing must not take a rule of the policy along
		if added, _ := sh("ufw", "show", "added"); strings.TrimSpace(added) != "" {
			rules = slices.DeleteFunc(rules, func(r fwRule) bool { p, _ := fwRuleLive(r, true, added); return p })
		}
	}
	e := enrollEgress{Backend: backend, Rules: rules}
	b, _ := json.Marshal(e)
	// recorded first: should this process die, the service closes them
	if _, err := writeIfChanged(enrollEgressFile(), string(b)+"\n", 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "outbound deny:", err)
	}
	var errs []error
	for _, r := range rules {
		switch backend {
		case "nft":
			err = wgNft("insert rule inet limdm output " + nftAddr("daddr", r.To) + nftPort(r.Port) + `accept comment "` + enrollEgressComment + "\"\n")
		case "firewalld": // runtime only: a reload or reboot drops it
			_, err = sh("firewall-cmd", firewalldArgs(r, false)...)
		default:
			_, err = sh("ufw", ufwArgs(r, false)...)
		}
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		fmt.Fprintln(os.Stderr, "outbound deny: opening the way to the hub:", err)
	}
	return func() { closeEnrollEgress(e, nil) }
}

// closeEnrollEgress closes what openEnrollEgress opened, except rules in
// keep (the service's own, ufw holds each rule once) and firewalld rules
// its permanent policy holds too.
func closeEnrollEgress(e enrollEgress, keep []fwRule) {
	switch e.Backend {
	case "nft":
		out, _ := sh("nft", "-a", "list", "chain", "inet", "limdm", "output")
		var script strings.Builder
		for _, l := range strings.Split(out, "\n") {
			if _, h, ok := strings.Cut(l, "# handle "); ok && strings.Contains(l, `comment "`+enrollEgressComment+`"`) {
				fmt.Fprintf(&script, "delete rule inet limdm output handle %s\n", strings.TrimSpace(h))
			}
		}
		if script.Len() > 0 {
			_ = wgNft(script.String())
		}
	case "firewalld":
		for _, r := range e.Rules {
			q := firewalldArgs(r, false)
			q[len(q)-1] = "--query-" + strings.TrimPrefix(q[len(q)-1], "--add-")
			if _, err := sh("firewall-cmd", append([]string{"--permanent"}, q...)...); err == nil {
				continue
			}
			_, _ = sh("firewall-cmd", firewalldArgs(r, true)...)
		}
	case "ufw":
		for _, r := range e.Rules {
			if !slices.Contains(keep, r) {
				_, _ = sh("ufw", ufwArgs(r, true)...)
			}
		}
	}
	_ = os.Remove(enrollEgressFile())
}

// clearEnrollEgress closes the rules a bundle enrollment left open after
// the service's firewall sync: its own rules carry the tunnel now. Not
// while an enrollment runs (wg.lock), and without a tunnel only after an
// hour (an enrollment that died, or the old service before the restart).
func (a *Agent) clearEnrollEgress() {
	p := enrollEgressFile()
	st, err := os.Stat(p)
	if err != nil || a.tunnel() == nil && time.Since(st.ModTime()) < time.Hour {
		return
	}
	unlock, err := wgLock(syscall.LOCK_EX | syscall.LOCK_NB)
	if err != nil {
		return
	}
	defer unlock()
	var e enrollEgress
	if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &e) == nil {
		closeEnrollEgress(e, a.state.FirewallRules)
		a.log.Info("outbound rules of the bundle enrollment closed", "backend", e.Backend)
		return
	}
	_ = os.Remove(p)
}
