package agent

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// firewall.active asks what the running firewall does with unsolicited
// traffic, not only whether it runs.
func TestRunFirewallZonesAndDefaults(t *testing.T) {
	saved := netClassDir
	t.Cleanup(func() { netClassDir = saved })
	netClassDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(netClassDir, "eth0", "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	fwd := `"systemctl is-active --quiet firewalld") exit 0;;
"firewall-cmd --info-zone=trusted"|"firewall-cmd --info-zone=docker") printf 'x\n  target: ACCEPT\n';;
"firewall-cmd --info-zone=public") printf 'public (default, active)\n  target: default\n';;
`
	ufw := `"systemctl is-active --quiet firewalld") exit 1;;
"ufw status") echo 'Status: active';;
`
	for _, c := range []struct {
		name, body, want string
	}{
		{"public default", fwd + `"firewall-cmd --get-default-zone") echo public;;
"firewall-cmd --get-active-zones") printf 'public (default)\n  interfaces: eth0\n';;`, pass},
		{"trusted default", fwd + `"firewall-cmd --get-default-zone") echo trusted;;
"firewall-cmd --get-active-zones") printf 'trusted (default)\n  interfaces: wlan0\n';;`, fail},
		{"trusted on a physical interface", fwd + `"firewall-cmd --get-default-zone") echo public;;
"firewall-cmd --get-active-zones") printf 'public (default)\n  interfaces: wlan0\ntrusted\n  interfaces: eth0\n';;`, fail},
		{"docker bridge zone", fwd + `"firewall-cmd --get-default-zone") echo public;;
"firewall-cmd --get-active-zones") printf 'docker\n  interfaces: docker0\npublic\n  interfaces: eth0\ntrusted\n  sources: 10.0.0.0/8\n';;`, pass},
		{"ufw deny", ufw + `"ufw status verbose") printf 'Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n';;`, pass},
		{"ufw allow", ufw + `"ufw status verbose") printf 'Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n';;`, fail},
	} {
		t.Run(c.name, func(t *testing.T) {
			fwStubs(t, c.body, "systemctl", "firewall-cmd", "ufw")
			if got, detail := runFirewall(&Agent{}); got != c.want {
				t.Fatalf("got %s (%s), want %s", got, detail, c.want)
			}
		})
	}
}

// A rule LiMDM applied and someone removed comes back: firewalld re-adds a
// rule gone from the permanent configuration and reloads one gone from the
// runtime only; ufw re-adds a rule `ufw show added` lacks.
func TestFirewallSyncRepairsDrift(t *testing.T) {
	fwd := `"systemctl is-active --quiet firewalld") exit 0;;
`
	ufw := `"systemctl is-active --quiet firewalld") exit 1;;
"ufw status") echo 'Status: active';;
`
	for _, c := range []struct {
		name, body string
		want, not  []string
	}{
		{"in place", fwd, nil, []string{"--add-port", "--reload"}},
		{"permanent gone", fwd + `"firewall-cmd --permanent --query-port=22/tcp") exit 1;;`, []string{"firewall-cmd --permanent --add-port=22/tcp", "firewall-cmd --reload"}, nil},
		{"runtime gone", fwd + `"firewall-cmd --query-port=22/tcp") exit 1;;`, []string{"firewall-cmd --reload"}, []string{"--add-port"}},
		{"ufw in place", ufw + `"ufw show added") printf 'Added user rules:\nufw allow 22/tcp\n';;`, nil, []string{"ufw allow 22/tcp"}},
		{"ufw gone", ufw + `"ufw show added") printf 'Added user rules:\n(None)\n';;`, []string{"ufw allow 22/tcp"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := fwStubs(t, c.body, "systemctl", "firewall-cmd", "ufw")
			a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "redhat"},
				state: State{FirewallRules: []fwRule{{Port: "22/tcp"}}},
				pol:   api.Policy{Firewall: api.Firewall{Enforce: true, Allow: []string{"22/tcp"}}}}
			if err := a.syncFirewallRules(); err != nil {
				t.Fatal(err)
			}
			got := calls()
			for _, w := range c.want {
				if !strings.Contains(got, w+"\n") {
					t.Errorf("missing %q:\n%s", w, got)
				}
			}
			for _, n := range c.not {
				if strings.Contains(got, n+" ") || strings.Contains(got, n+"\n") || strings.Contains(got, n+"=") {
					t.Errorf("unexpected %q:\n%s", n, got)
				}
			}
			if len(a.state.FirewallRules) != 1 {
				t.Errorf("state: %+v", a.state.FirewallRules)
			}
		})
	}
}

// Rules only in the runtime configuration are reported and removed
// without --permanent; the NetworkManager binding to the default zone is not
// a rule.
func TestFirewalldRuntimeOnly(t *testing.T) {
	perm := "public (default)\n  target: default\n  ports: 22/tcp\n"
	rt := "public (default, active)\n  target: default\n  interfaces: wlan0\n  ports: 22/tcp 4444/tcp\ntrusted\n  interfaces: eth1\n"
	permRules, _ := parseFirewalld(perm, "", "public", nil)
	got := firewalldRuntimeOnly(permRules, rt, "", "public", nil)
	if len(got) != 2 || got[0].Port != "4444" || got[0].Chain != fwRuntime || got[1].Iface != "eth1" || got[1].Zone != "trusted" {
		t.Fatalf("runtime only: %+v", got)
	}
	name, args, err := removeArgs(got[0])
	if err != nil || name != "firewall-cmd" || strings.Join(args, " ") != "--zone=public --remove-port=4444/tcp" {
		t.Fatalf("removal: %s %v %v", name, args, err)
	}
	got[0].Finish()
	if !strings.HasPrefix(got[0].Match, "firewalld runtime public: ") {
		t.Fatalf("match: %s", got[0].Match)
	}
}

// DNS goes to systemd-resolved only where resolv.conf uses its stub, else to
// NetworkManager's global DNS.
func TestDNSBackend(t *testing.T) {
	saved := resolvConf
	t.Cleanup(func() { resolvConf = saved })
	resolvConf = filepath.Join(t.TempDir(), "resolv.conf")
	fwStubs(t, `"systemctl is-active --quiet systemd-resolved") exit 0;;`, "systemctl")
	for content, want := range map[string]bool{
		"# Generated by NetworkManager\nnameserver 192.168.0.1\n": false,
		"nameserver 127.0.0.53\noptions edns0 trust-ad\n":         true,
	} {
		if err := os.WriteFile(resolvConf, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := resolvedInUse(); got != want {
			t.Errorf("%q: resolved in use %v", content, got)
		}
	}
	r, nm := dnsFiles(&api.DNS{Servers: []string{"10.0.0.53", "2001:db8::53"}, Domains: []string{"corp.example.com"}})
	if !strings.Contains(r, "DNS=10.0.0.53 2001:db8::53\n") || !strings.Contains(r, "DNSSEC=allow-downgrade\n") || !strings.Contains(r, "Domains=~. corp.example.com\n") {
		t.Errorf("resolved: %s", r)
	}
	if !strings.Contains(nm, "[global-dns]\nsearches=corp.example.com\n") || !strings.Contains(nm, "[global-dns-domain-*]\nservers=10.0.0.53,2001:db8::53\n") {
		t.Errorf("NetworkManager: %s", nm)
	}
}

func TestProxyDconfFiles(t *testing.T) {
	s, l := proxyDconfFiles(&api.Proxy{HTTP: "http://proxy.example.com:3128", HTTPS: "http://[2001:db8::1]", NoProxy: "localhost,.example.com"})
	for _, w := range []string{"[system/proxy]\nmode='manual'\nignore-hosts=['localhost', '.example.com']\n",
		"[system/proxy/http]\nhost='proxy.example.com'\nport=3128\n", "[system/proxy/https]\nhost='2001:db8::1'\nport=80\n"} {
		if !strings.Contains(s, w) {
			t.Errorf("settings lack %q:\n%s", w, s)
		}
	}
	if !strings.Contains(l, "/system/proxy/mode\n") || !strings.Contains(l, "/system/proxy/https/port\n") {
		t.Errorf("locks: %s", l)
	}
	if s, l := proxyDconfFiles(&api.Proxy{NoProxy: "localhost"}); s != "" || l != "" {
		t.Errorf("no proxy, still settings: %q %q", s, l)
	}
}

// Inline keys of imported OpenVPN profiles go once no connection uses them.
func TestCleanOVPNCerts(t *testing.T) {
	certs, conns := t.TempDir(), t.TempDir()
	used, stale, foreign := filepath.Join(certs, "limdm-a.ovpn-key.pem"), filepath.Join(certs, "limdm-b.ovpn-key.pem"), filepath.Join(certs, "work-key.pem")
	for _, f := range []string{used, stale, foreign} {
		if err := os.WriteFile(f, []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(conns, "limdm-a.nmconnection"), []byte("[vpn]\nkey="+used+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cleanOVPNCerts(certs, filepath.Join(t.TempDir(), "*.yaml"), filepath.Join(conns, "*.nmconnection")); err != nil {
		t.Fatal(err)
	}
	if !exists(used) || exists(stale) || !exists(foreign) {
		t.Fatalf("used %v, stale %v, foreign %v", exists(used), exists(stale), exists(foreign))
	}
}
