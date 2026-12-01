package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestFirewalldZoneExposure(t *testing.T) {
	zone := func(lines ...string) string {
		return "public (active)\n  target: default\n  services: dhcpv6-client ssh\n" + strings.Join(lines, "\n") + "\n"
	}
	for _, c := range []struct {
		info string
		want int
	}{
		{zone("  ports: 22/tcp 60000-61000/udp", "  protocols: icmp"), 0},
		{zone("  ports: 1025-65535/tcp 1025-65535/udp"), 2}, // Fedora Workstation
		{zone("  ports: 1-65535/tcp"), 1},
		{zone("  source-ports: 1-65535/udp"), 1},
		{zone("  protocols: tcp"), 1},
		{strings.Replace(zone(), "target: default", "target: ACCEPT", 1), 1},
		{zone("  rich rules: ", `	rule family="ipv4" source address="10.0.0.0/8" accept`), 0},
		{zone("  rich rules: ", `	rule family="ipv4" service name="http" accept`), 0},
		{zone("  rich rules: ", `	rule family="ipv4" port port="8080" protocol="tcp" accept`), 0},
		{zone("  rich rules: ", `	rule family="ipv4" port port="1-65535" protocol="tcp" accept`), 1},
		{zone("  rich rules: ", `	rule family="ipv4" accept`), 1},
		{zone("  rich rules: ", `	rule family="ipv4" source not address="10.0.0.1" accept`), 1},
		{zone("  rich rules: ", `	rule protocol value="udp" accept`), 1},
		{zone("  rich rules: ", `	rule family="ipv4" drop`), 0},
	} {
		if got := firewalldZoneExposure(c.info); len(got) != c.want {
			t.Errorf("%q: %v, want %d findings", c.info, got, c.want)
		}
	}
}

func TestUfwSkipsIPv6(t *testing.T) {
	global := "fe800000000000000000000000000001 02 40 20 80 eth0\n20010db8000000000000000000000001 02 40 00 00 eth0\n"
	linkOnly := "fe800000000000000000000000000001 02 40 20 80 eth0\n"
	for _, c := range []struct {
		defaults, inet6 string
		want            bool
	}{
		{"IPV6=yes\n", global, false},
		{"IPV6=no\n", global, true},
		{`IPV6="no"`, global, true},
		{"IPV6=no\n", linkOnly, false},
		{"#IPV6=no\n", global, false},
		{"", global, false},
	} {
		if got := ufwSkipsIPv6(c.defaults, c.inet6); got != c.want {
			t.Errorf("%q: %v, want %v", c.defaults, got, c.want)
		}
	}
}

func TestNftDropsInputFamilies(t *testing.T) {
	chain := func(family string) string {
		return "table " + family + " filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
	}
	for ruleset, want := range map[string]bool{
		chain("inet"):               true,
		chain("ip"):                 false, // IPv6 stays open
		chain("ip6"):                false,
		chain("ip") + chain("ip6"):  true,
		chain("bridge"):             false,
		chain("ip") + chain("inet"): true,
	} {
		if got := nftDropsInput(ruleset); got != want {
			t.Errorf("%q: %v, want %v", ruleset, got, want)
		}
	}
}

func TestSSHPermTargetVendorSymlink(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	saved := sshDir
	t.Cleanup(func() { sshDir = saved })
	sshDir = filepath.Join(root, "etc", "ssh") + "/"
	vendor := filepath.Join(root, "usr", "lib", "20-userdb.conf")
	local := filepath.Join(sshDir, "local.conf")
	for _, d := range []string{filepath.Dir(vendor), filepath.Join(sshDir, "sshd_config.d")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{vendor, local} {
		if err := os.WriteFile(f, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"20-userdb.conf": vendor, "30-local.conf": local} {
		if err := os.Symlink(target, filepath.Join(sshDir, "sshd_config.d", link)); err != nil {
			t.Fatal(err)
		}
	}
	if got, _, v, err := sshPermTarget(filepath.Join(sshDir, "sshd_config.d", "20-userdb.conf")); err != nil || got != vendor || !v {
		t.Errorf("vendor link: %s %v %v", got, v, err)
	}
	if got, _, v, err := sshPermTarget(filepath.Join(sshDir, "sshd_config.d", "30-local.conf")); err != nil || got != local || v {
		t.Errorf("local link: %s %v %v", got, v, err)
	}
	if got, _, v, err := sshPermTarget(local); err != nil || got != local || v {
		t.Errorf("regular file: %s %v %v", got, v, err)
	}
}

func TestSSHCheckKV(t *testing.T) {
	var base, strict check
	for _, c := range catalog {
		switch c.ID {
		case "ssh.baseline":
			base = c
		case "ssh.strict":
			strict = c
		}
	}
	for _, k := range []string{"loglevel", "usepam"} {
		if base.KV[k] == "" {
			t.Errorf("ssh.baseline lacks %s", k)
		}
	}
	for _, k := range []string{"allowagentforwarding", "allowstreamlocalforwarding", "gssapiauthentication"} {
		if strict.KV[k] != "no" {
			t.Errorf("ssh.strict lacks %s", k)
		}
	}
	if !sshValueOK("verbose", base.KV["loglevel"]) || sshValueOK("quiet", base.KV["loglevel"]) {
		t.Error("loglevel comparison")
	}
	a := &Agent{}
	if _, ok := a.sshCheckKV(base)["banner"]; ok {
		t.Error("banner without a declaration")
	}
	a.pol.Extra.Banner = &api.Banner{Issue: "Authorized use only."}
	if got := a.sshCheckKV(base)["banner"]; got != "/etc/issue.net" {
		t.Errorf("banner %q", got)
	}
	if _, ok := a.sshCheckKV(strict)["banner"]; ok {
		t.Error("banner on ssh.strict")
	}
	a.pol.Extra.SSH = map[string]string{"Banner": "/etc/ssh/banner"}
	if _, ok := a.sshCheckKV(base)["banner"]; ok {
		t.Error("custom banner overridden")
	}
	if _, ok := base.KV["banner"]; ok {
		t.Error("catalog mutated")
	}
}

func TestSSHAccessAndClient(t *testing.T) {
	if got := sshAccessList(parseSSHConfigDump("port 22\nallowgroups wheel ssh-users\n")); !slices.Equal(got, []string{"allowgroups"}) {
		t.Errorf("access list %v", got)
	}
	if got := sshAccessList(parseSSHConfigDump("port 22\n")); len(got) != 0 {
		t.Errorf("no access list %v", got)
	}
	weak := parseSSHConfigDump("ciphers aes256-gcm@openssh.com\nmacs hmac-sha2-256-etm@openssh.com,hmac-sha1\nkexalgorithms curve25519-sha256\nhashknownhosts no\nhostkeyalgorithms ssh-rsa\n")
	if got := weakSSHClient(weak); !slices.Equal(got, []string{"macs: hmac-sha1", "hashknownhosts=no (want yes)"}) {
		t.Errorf("weak client %v", got)
	}
	strong := parseSSHConfigDump("ciphers aes256-gcm@openssh.com\nmacs hmac-sha2-256-etm@openssh.com\nkexalgorithms curve25519-sha256\nhashknownhosts yes\n")
	if got := weakSSHClient(strong); len(got) != 0 {
		t.Errorf("strong client %v", got)
	}
}

func TestCertInfoP11KitStore(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Rogue CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	p := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	store := t.TempDir()
	anchors := filepath.Join(store, "anchors")
	if err := os.Mkdir(anchors, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"Rogue_CA.p11-kit": "[p11-kit-object-v1]\nlabel: \"Rogue CA\"\ntrusted: true\n" + p,
		"Blocked.p11-kit":  "[p11-kit-object-v1]\nlabel: \"Blocked\"\nx-distrusted: true\n" + p,
		"README":           "This directory holds trust policy.\n",
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(store, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	info := certInfoIn(nil, anchors, ".crt", store)
	if len(info) != 1 || info[0].Name != filepath.Join(store, "Rogue_CA.p11-kit") || info[0].Status != "unmanaged" {
		t.Fatalf("store anchors: %+v", info)
	}
	if got := p11kitStore("/etc/ca-certificates/trust-source/anchors"); !slices.Equal(got, []string{"/etc/ca-certificates/trust-source"}) {
		t.Errorf("arch store %v", got)
	}
}
