package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestSSHMainFileFallsBackToUsrEtc(t *testing.T) {
	dir := t.TempDir()
	etc, usr := filepath.Join(dir, "etc"), filepath.Join(dir, "usr")
	if got := sshMainFile([]string{etc, usr}); got != etc {
		t.Fatalf("none exists: %s", got)
	}
	if err := os.WriteFile(usr, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := sshMainFile([]string{etc, usr}); got != usr {
		t.Fatalf("openSUSE: %s", got)
	}
	if err := os.WriteFile(etc, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := sshMainFile([]string{etc, usr}); got != etc {
		t.Fatalf("local file wins: %s", got)
	}
}

func TestIncludesDropins(t *testing.T) {
	for _, tc := range []struct {
		conf string
		want bool
	}{
		{"Include /etc/ssh/sshd_config.d/*.conf\n", true},
		{"include sshd_config.d/*.conf\n", true},
		// openSUSE vendor file: local drop ins first, then the vendor ones
		{"Include /etc/ssh/sshd_config.d/*.conf\nInclude /usr/etc/ssh/sshd_config.d/*.conf\n", true},
		{"Include /usr/etc/ssh/sshd_config.d/*.conf\n", false},
		{"#Include /etc/ssh/sshd_config.d/*.conf\n", false},
		{"# Include /etc/ssh/sshd_config.d/*.conf\n", false},
		{"", false},
	} {
		if got := includesDropins(tc.conf, "sshd_config.d"); got != tc.want {
			t.Errorf("%q: %v", tc.conf, got)
		}
	}
	if !includesDropins("Include /etc/ssh/ssh_config.d/*.conf\n", "ssh_config.d") {
		t.Error("client include")
	}
}

func TestSSHConfPorts(t *testing.T) {
	for _, tc := range []struct {
		conf string
		want []int
	}{
		{"port 22\nlistenaddress 0.0.0.0:22\nlistenaddress [::]:22\n", []int{22}},
		{"Port 2222\n", []int{2222}},
		{"port 2222\nport 22\nlistenaddress 10.0.0.1:2200\n", []int{2222, 22, 2200}},
		{"ListenAddress 10.0.0.1\nPort 0\nPort 70000\n", nil},
		{"", nil},
	} {
		if got := sshConfPorts(tc.conf); !slices.Equal(got, tc.want) {
			t.Errorf("%q: %v, want %v", tc.conf, got, tc.want)
		}
	}
}

func TestSSListens(t *testing.T) {
	out := "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:2222 [::]:*\nLISTEN 0 4096 127.0.0.1:22220 0.0.0.0:*\n"
	for port, want := range map[int]bool{22: true, 2222: true, 222: false, 2220: false, 22220: true} {
		if got := ssListens(out, port); got != want {
			t.Errorf("%d: %v", port, got)
		}
	}
}

func TestFirewalldPolicyExposure(t *testing.T) {
	// the stock policies of openSUSE: ICMPv6 rich rules without a source
	// are narrow, the gateway policies are inactive
	stock := "allow-host-ipv6 (active)\n  priority: -15000\n  target: CONTINUE\n  ingress-zones: ANY\n  egress-zones: HOST\n  services: \n  ports: \n  protocols: \n  rich rules: \n\trule family=\"ipv6\" icmp-type name=\"neighbour-advertisement\" accept\n\trule family=\"ipv6\" icmp-type name=\"router-advertisement\" accept\n" +
		"gateway-world-to-HOST\n  priority: -1\n  target: ACCEPT\n  ingress-zones: ANY\n  egress-zones: HOST\n"
	if got := firewalldPolicyExposure(stock, nil); len(got) != 0 {
		t.Fatalf("stock: %v", got)
	}
	wide := strings.Replace(stock, "  ports: \n", "  ports: 1-65535/tcp\n", 1)
	if got := firewalldPolicyExposure(wide, nil); len(got) != 1 || !strings.Contains(got[0], "allow-host-ipv6 ports 1-65535/tcp") {
		t.Fatalf("wide: %v", got)
	}
	accept := "open (active)\n  target: ACCEPT\n  ingress-zones: public\n  egress-zones: HOST\n" +
		"egress (active)\n  target: ACCEPT\n  ingress-zones: HOST\n  egress-zones: ANY\n" +
		"lab (active)\n  target: ACCEPT\n  ingress-zones: libvirt\n  egress-zones: HOST\n"
	got := firewalldPolicyExposure(accept, map[string]bool{"public": true})
	if !slices.Equal(got, []string{"policy open target ACCEPT"}) {
		t.Fatalf("accept: %v", got)
	}
}

func TestConfdirHasChronyD(t *testing.T) {
	for _, tc := range []struct {
		conf string
		want bool
	}{
		{"confdir /etc/chrony.d /usr/etc/chrony.d\n", true},
		{"include /etc/chrony.d/*.conf\n", true},
		{"#confdir /etc/chrony.d\n", false},
		{"sourcedir /etc/chrony/sources.d\n", false},
		{"", false},
	} {
		if got := confdirHasChronyD(tc.conf); got != tc.want {
			t.Errorf("%q: %v", tc.conf, got)
		}
	}
	// the Void stock chrony.conf gets the include once
	void := "pool pool.ntp.org iburst\ndriftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync"
	inc := withChronyInclude(void)
	if inc != void+"\n"+chronyInclude || !confdirHasChronyD(inc) || withChronyInclude(inc) != "" {
		t.Fatalf("include: %q", inc)
	}
	got := chronyServers(&api.NTP{Servers: []string{"ntp1.example.com", "ntp2.example.com"}, NTS: true})
	if !strings.Contains(got, "server ntp1.example.com iburst nts prefer\nserver ntp2.example.com iburst nts prefer\n") {
		t.Fatalf("servers: %q", got)
	}
}

func TestNetconfigDNSRoundTrip(t *testing.T) {
	orig := "NETCONFIG_DNS_POLICY=\"auto\"\nNETCONFIG_DNS_STATIC_SERVERS=\"\"\n"
	want := netconfigDNSValues(&api.DNS{Servers: []string{"9.9.9.9", "149.112.112.112"}, Domains: []string{"corp.example"}})
	s, owned := syncSysconfig(orig, want, nil)
	for _, l := range []string{`NETCONFIG_DNS_POLICY="STATIC"`, `NETCONFIG_DNS_STATIC_SERVERS="9.9.9.9 149.112.112.112"`, `NETCONFIG_DNS_STATIC_SEARCHLIST="corp.example"`} {
		if !strings.Contains(s, l+"\n") {
			t.Fatalf("missing %s in %q", l, s)
		}
	}
	back, owned := syncSysconfig(s, nil, owned)
	if owned != nil || !strings.Contains(back, `NETCONFIG_DNS_POLICY="auto"`) || !strings.Contains(back, `NETCONFIG_DNS_STATIC_SERVERS=""`) {
		t.Fatalf("restore: %q", back)
	}
}

func TestSUSENSSTrustArgs(t *testing.T) {
	if got := suseNSSTrustArgs(true); !slices.Equal(got, []string{"p11-kit-nss-trust", "!mozilla-nss-certs"}) {
		t.Fatal(got)
	}
	if got := suseNSSTrustArgs(false); !slices.Equal(got, []string{"p11-kit-nss-trust"}) {
		t.Fatal(got)
	}
}
