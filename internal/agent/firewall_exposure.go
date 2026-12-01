package agent

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// wideRange is the largest port range the firewall check accepts as one
// opening (mosh uses 1001 ports); Fedora Workstation opens 1025-65535.
const wideRange = 1024

// portSpan is the number of ports of "22", "1025-65535" or "60000-61000/udp".
func portSpan(p string) int {
	p, _, _ = strings.Cut(p, "/")
	lo, hi, isRange := strings.Cut(p, "-")
	a, err := strconv.Atoi(lo)
	if err != nil {
		return 0
	}
	if !isRange {
		return 1
	}
	b, err := strconv.Atoi(hi)
	if err != nil || b < a {
		return 0
	}
	return b - a + 1
}

var (
	richPortRe   = regexp.MustCompile(`port port="([^"]+)"`)
	richProto    = regexp.MustCompile(`protocol value="(tcp|udp|sctp|dccp)"`)
	richAccept   = regexp.MustCompile(`\baccept\b`)
	richSource   = regexp.MustCompile(`source (address|ipset|mac)=`)
	richLimitsTo = regexp.MustCompile(`(service name|icmp-type name|icmp-block name|protocol value)=`)
)

// firewalldZoneExposure lists why a zone (firewall-cmd --info-zone output)
// lets unsolicited inbound traffic in: target ACCEPT, wide port ranges,
// whole transport protocols, or rich rules accepting from anywhere without
// a narrow port. Single ports and services are the admin's deliberate
// openings and pass.
func firewalldZoneExposure(info string) []string {
	var why []string
	wide := func(kind, list string) {
		for _, p := range strings.Fields(list) {
			if portSpan(p) > wideRange {
				why = append(why, kind+" "+p)
			}
		}
	}
	for _, l := range strings.Split(info, "\n") {
		t := strings.TrimSpace(l)
		k, v, _ := strings.Cut(t, ":")
		switch k {
		case "target":
			if strings.TrimSpace(v) == "ACCEPT" {
				why = append(why, "target ACCEPT")
			}
		case "ports":
			wide("ports", v)
		case "source-ports":
			wide("source ports", v)
		case "protocols":
			for _, p := range strings.Fields(v) {
				if richProto.MatchString(`protocol value="` + p + `"`) {
					why = append(why, "protocol "+p)
				}
			}
		}
		if !strings.HasPrefix(t, "rule ") || !richAccept.MatchString(t) || richSource.MatchString(t) {
			continue
		}
		switch m := richPortRe.FindStringSubmatch(t); {
		case m != nil:
			if portSpan(m[1]) > wideRange {
				why = append(why, fmt.Sprintf("rich rule %q", t))
			}
		case richProto.MatchString(t), !richLimitsTo.MatchString(t):
			why = append(why, fmt.Sprintf("rich rule %q", t))
		}
	}
	return why
}

// unitOffAtBoot is "disabled" or "masked" when a running unit will not
// start at the next boot, "" otherwise (OpenRC runlevels and runit links
// are not judged).
func unitOffAtBoot(name string) string {
	if !systemd() {
		return ""
	}
	switch f := unitStatus(name).file; f {
	case "disabled", "masked", "masked-runtime":
		return f
	}
	return ""
}

// enableAtBoot enables a disabled unit without restarting it. A masked unit
// is the admin's decision and stays reported.
func enableAtBoot(name string) error {
	if unitOffAtBoot(name) != "disabled" {
		return nil
	}
	_, err := sh("systemctl", "enable", name)
	return err
}

var (
	ufwDefaults = "/etc/default/ufw"
	ifInet6     = "/proc/net/if_inet6"
)

// ufwSkipsIPv6: ufw with IPV6=no leaves ip6tables at ACCEPT, which matters
// once the host has a global IPv6 address (scope 00 in if_inet6).
func ufwSkipsIPv6(defaults, inet6 string) bool {
	v, set := "", false
	for _, l := range strings.Split(defaults, "\n") {
		if x, ok := strings.CutPrefix(strings.TrimSpace(l), "IPV6="); ok {
			v, set = strings.Trim(x, `"' `), true
		}
	}
	if !set || v == "yes" { // no setting: ufw filters IPv6 by default
		return false
	}
	for _, a := range strings.Split(inet6, "\n") {
		if f := strings.Fields(a); len(f) == 6 && f[3] == "00" {
			return true
		}
	}
	return false
}

var (
	nftTable     = regexp.MustCompile(`^table (\w+) `)
	nftInputDrop = regexp.MustCompile(`type filter hook input priority [^;]+; policy drop;`)
)

// nftDropsInput: a base chain on the input hook with policy drop covers
// IPv4 and IPv6 in an inet table, or needs one in an ip and an ip6 table.
// A chain with policy accept filters nothing by default, however many
// rules it has.
func nftDropsInput(ruleset string) bool {
	family, drops := "", map[string]bool{}
	for _, l := range strings.Split(ruleset, "\n") {
		if m := nftTable.FindStringSubmatch(l); m != nil {
			family = m[1]
		} else if nftInputDrop.MatchString(l) {
			drops[family] = true
		}
	}
	return drops["inet"] || drops["ip"] && drops["ip6"]
}

// ufwExposure lists the rules of `ufw show added` that let inbound traffic
// in from anywhere on every port, a whole protocol or a wide port range.
// Rules bound to an interface (Docker, VPN tunnels), a source network or
// an application profile are the admin's deliberate openings.
func ufwExposure(added string) []string {
	var why []string
	for _, r := range parseUFWAdded(added, nil) {
		anywhere := r.From == "" || r.From == "0.0.0.0/0" || r.From == "::/0"
		if r.Direction != "in" || r.Action != "allow" && r.Action != "limit" || !anywhere || r.Iface != "" || r.Service != "" {
			continue
		}
		span := 0
		for _, p := range strings.Split(r.Port, ",") { // "80,443" or "60000:61000"
			span += portSpan(strings.ReplaceAll(p, ":", "-"))
		}
		if r.Port == "" || span > wideRange {
			why = append(why, strings.TrimPrefix(r.Raw, "ufw "))
		}
	}
	return why
}

// firewalldPolicyExposure applies firewalldZoneExposure to the active
// policies (firewall-cmd --list-all-policies) that take traffic to the
// host (egress zone HOST) from anywhere (ingress ANY) or from a zone that
// faces the network (physical).
func firewalldPolicyExposure(out string, physical map[string]bool) []string {
	var why []string
	flush := func(name string, block []string) {
		if name == "" {
			return
		}
		var ingress, egress []string
		for _, l := range block {
			k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
			switch k {
			case "ingress-zones":
				ingress = strings.Fields(v)
			case "egress-zones":
				egress = strings.Fields(v)
			}
		}
		toHost, fromNet := false, false
		for _, z := range egress {
			toHost = toHost || z == "HOST"
		}
		for _, z := range ingress {
			fromNet = fromNet || z == "ANY" || physical[z]
		}
		if !toHost || !fromNet {
			return
		}
		for _, w := range firewalldZoneExposure(strings.Join(block, "\n")) {
			why = append(why, "policy "+name+" "+w)
		}
	}
	name, active := "", false
	var block []string
	for _, l := range strings.Split(out, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			if active {
				flush(name, block)
			}
			f := strings.Fields(t)
			name, active, block = f[0], strings.Contains(t, "(active)"), nil
			continue
		}
		block = append(block, l)
	}
	if active {
		flush(name, block)
	}
	return why
}
