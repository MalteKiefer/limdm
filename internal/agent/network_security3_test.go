package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// Connections NetworkManager moved to netplan are found by UUID: only the
// ones LiMDM wrote (UUID derived from the name) count.
func TestNetplanCopies(t *testing.T) {
	ours := nmUUID("Corp WiFi")
	out := ours + ":802-11-wireless:Corp WiFi:/run/NetworkManager/system-connections/netplan-NM-" + ours + "-Corp\\:WiFi.nmconnection\n" +
		"f7cdfa17-e37a-4920-8c89-0fe9e3a83016:802-11-wireless:Home:/run/NetworkManager/system-connections/netplan-NM-f7cdfa17-Home.nmconnection\n" +
		nmUUID("lab") + ":wireguard:lab:/etc/NetworkManager/system-connections/limdm-lab.nmconnection\n" +
		"90e28a82-0000-4000-8000-000000000000:vpn:limdm-a\\:b:/run/NetworkManager/system-connections/netplan-NM-90e28a82.nmconnection\n"
	conns := parseNMConns(out)
	if len(conns) != 4 || conns[3].Name != "limdm-a:b" || !strings.HasSuffix(conns[0].File, "Corp:WiFi.nmconnection") {
		t.Fatalf("%+v", conns)
	}
	if got := netplanCopies(conns); !slices.Equal(got, []string{ours}) {
		t.Fatalf("%v", got)
	}
}

// ufw rules opening every port or a wide range from anywhere fail
// firewall.active; narrow, source bound and interface bound rules pass.
func TestUFWExposure(t *testing.T) {
	added := "Added user rules (see 'ufw status' for running firewall):\n" +
		"ufw allow 22/tcp\n" +
		"ufw allow 1024:65535/tcp\n" +
		"ufw allow 60000:61000/udp\n" +
		"ufw allow from any\n" +
		"ufw allow proto tcp to any\n" +
		"ufw allow from 10.0.0.0/8\n" +
		"ufw allow in on docker0\n" +
		"ufw allow OpenSSH\n" +
		"ufw allow out 1:65535/tcp\n" +
		"ufw deny 1:65535/tcp\n" +
		"ufw limit 80,443,1:2000/tcp\n"
	want := []string{"allow 1024:65535/tcp", "allow from any", "allow proto tcp to any", "limit 80,443,1:2000/tcp"}
	if got := ufwExposure(added); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// snapd gets the declared proxy and loses only what LiMDM set.
func TestSnapProxyArgs(t *testing.T) {
	both := &api.Proxy{HTTP: "http://p:3128", HTTPS: "http://p:3129"}
	mark := "http=http://p:3128\nhttps=http://p:3129\n"
	for _, c := range []struct {
		p          *api.Proxy
		mark, args string
	}{
		{nil, "", ""},
		{&api.Proxy{NoProxy: "x"}, "", ""},
		{both, "", "set system proxy.http=http://p:3128 proxy.https=http://p:3129"},
		{both, mark, ""},
		{&api.Proxy{HTTPS: "http://p:3129"}, mark, "set system proxy.http! proxy.https=http://p:3129"},
		{nil, mark, "unset system proxy.http proxy.https"},
	} {
		if args, _ := snapProxyArgs(c.p, c.mark); strings.Join(args, " ") != c.args {
			t.Errorf("%+v %q: %q", c.p, c.mark, args)
		}
	}
}

// Package transactions in systemd-run units carry the agent's proxy.
func TestTxUnitProxy(t *testing.T) {
	t.Setenv("https_proxy", "http://proxy:3128")
	t.Setenv("HTTP_PROXY", "")
	a := txUnitArgs("u", "/l", nil, "flatpak", []string{"update"})
	if !slices.Contains(a, "--setenv=https_proxy=http://proxy:3128") || slices.ContainsFunc(a, func(s string) bool { return strings.HasPrefix(s, "--setenv=HTTP_PROXY") }) {
		t.Fatal(a)
	}
}

// Declared time servers switch Ubuntu's NTS pools off; removing the
// declaration brings them back, a recreated pool file wins.
func TestChronyPools(t *testing.T) {
	f := filepath.Join(t.TempDir(), "ubuntu-ntp-pools.sources")
	if err := os.WriteFile(f, []byte("pool x nts prefer\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if moved, err := chronyPools(f, false); !moved || err != nil || exists(f) {
		t.Fatalf("off: %v %v", moved, err)
	}
	if moved, _ := chronyPools(f, false); moved {
		t.Fatal("off twice moved")
	}
	if moved, err := chronyPools(f, true); !moved || err != nil || !exists(f) || exists(f+".limdm-off") {
		t.Fatalf("on: %v %v", moved, err)
	}
	if !sshListenChanged("# x\nPort 22\n", "# y\nPort 2222\n") || sshListenChanged("MaxAuthTries 3\n", "MaxAuthTries 4\n") ||
		!sshListenChanged("", "listenaddress 10.0.0.1\n") {
		t.Fatal("sshListenChanged")
	}
}

// Inline OpenVPN keys referenced only by a netplan connection stay.
func TestCleanOVPNCertsNetplan(t *testing.T) {
	certs, plan := t.TempDir(), t.TempDir()
	key := filepath.Join(certs, "limdm-a.ovpn-key.pem")
	if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plan, "90-NM-x.yaml"), []byte("key: \""+key+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cleanOVPNCerts(certs, filepath.Join(t.TempDir(), "*.nmconnection"), filepath.Join(plan, "*.yaml")); err != nil || !exists(key) {
		t.Fatalf("err %v, key kept %v", err, exists(key))
	}
}
