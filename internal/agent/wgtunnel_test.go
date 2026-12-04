package agent

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// fakeWG replaces ip(8), wgctrl and the link check; it returns the ip calls
// and the configurations written. dev is what wgDevice reports (nil: absent).
func fakeWG(t *testing.T, dev **wgtypes.Device, linkOK bool, ipErr map[string]error) (*[]string, *[]wgtypes.Config) {
	t.Helper()
	var calls []string
	var cfgs []wgtypes.Config
	oldIP, oldConf, oldDev, oldLink, oldKey, oldHS := wgIP, wgConfigure, wgDevice, wgLinkOK, wgKeyFile, wgHandshake
	oldNft, oldNftHas, oldCfg, oldUp, oldSeen, oldTry, oldTable := wgNft, wgNftHas, configFile, wgUpAt, wgSeen, wgEPTry, wgNftTable
	t.Cleanup(func() {
		wgIP, wgConfigure, wgDevice, wgLinkOK, wgKeyFile, wgHandshake = oldIP, oldConf, oldDev, oldLink, oldKey, oldHS
		wgNft, wgNftHas, configFile, wgUpAt, wgSeen, wgEPTry, wgNftTable = oldNft, oldNftHas, oldCfg, oldUp, oldSeen, oldTry, oldTable
	})
	wgNftTable = func() bool { return wgNftHas() } // no older table
	wgHandshake = func(api.WGTunnel) bool { return true }
	dir := t.TempDir()
	wgKeyFile, configFile = filepath.Join(dir, "wg.key"), filepath.Join(dir, "agent.json")
	wgUpAt, wgSeen, wgEPTry = time.Time{}, time.Time{}, 0
	fakeCoexist(t, dir)
	wgNft = func(string) error { return nil }
	wgNftHas = func() bool { return true }
	wgIP = func(args ...string) error {
		c := strings.Join(args, " ")
		calls = append(calls, c)
		switch err := ipErr[c]; {
		case err != nil:
			return err
		case c == "link add dev limdm0 type wireguard":
			*dev = &wgtypes.Device{}
		case c == "link del dev limdm0":
			*dev = nil
		}
		return nil
	}
	wgConfigure = func(name string, c wgtypes.Config) error {
		cfgs = append(cfgs, c)
		if *dev != nil && c.PrivateKey == nil { // the mark or the endpoint alone (ensureCoexist)
			if c.FirewallMark != nil {
				(*dev).FirewallMark = *c.FirewallMark
			}
			return nil
		}
		if *dev != nil { // the link as the kernel shows it, without a handshake yet
			d := &wgtypes.Device{PrivateKey: *c.PrivateKey, PublicKey: c.PrivateKey.PublicKey()}
			if c.FirewallMark != nil {
				d.FirewallMark = *c.FirewallMark
			}
			for _, p := range c.Peers {
				d.Peers = append(d.Peers, wgtypes.Peer{PublicKey: p.PublicKey, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs,
					PersistentKeepaliveInterval: *p.PersistentKeepaliveInterval})
			}
			*dev = d
		}
		return nil
	}
	wgDevice = func(string) (*wgtypes.Device, error) {
		if *dev == nil {
			return nil, os.ErrNotExist
		}
		return *dev, nil
	}
	wgLinkOK = func(api.WGTunnel) bool { return linkOK }
	return &calls, &cfgs
}

func testTunnel(t *testing.T) (api.WGTunnel, wgtypes.Key) {
	t.Helper()
	srv, _ := wgtypes.GeneratePrivateKey()
	key, _ := wgtypes.GeneratePrivateKey()
	return api.WGTunnel{Address: "10.88.0.5/32", ServerPublicKey: srv.PublicKey().String(), Endpoint: "192.0.2.1:51820",
		ServerAddress: "10.88.0.1", AllowedIPs: []string{"10.88.0.1/32"}, Keepalive: 25}, key
}

func TestTunnelUp(t *testing.T) {
	var dev *wgtypes.Device
	calls, cfgs := fakeWG(t, &dev, false, nil)
	tn, key := testTunnel(t)
	if err := tunnelUp(tn, key); err != nil {
		t.Fatal(err)
	}
	want := []string{"route replace unreachable 10.88.0.1 metric 4242", "link add dev limdm0 type wireguard", "address add 10.88.0.5/32 dev limdm0",
		"link set up dev limdm0", "route replace 10.88.0.1/32 dev limdm0"}
	if !slices.Equal(*calls, want) {
		t.Fatalf("ip calls %q, want %q", *calls, want)
	}
	c := (*cfgs)[0]
	if *c.PrivateKey != key || !c.ReplacePeers || len(c.Peers) != 1 || c.Peers[0].PublicKey.String() != tn.ServerPublicKey ||
		c.Peers[0].Endpoint.String() != tn.Endpoint || c.Peers[0].PersistentKeepaliveInterval.Seconds() != 25 {
		t.Fatalf("config %+v", c)
	}
	// what the server sends never reaches ip(8) unchecked
	bad := tn
	bad.Address = "-x"
	if err := tunnelUp(bad, key); err == nil || len(*calls) != len(want) {
		t.Fatalf("bad address: %v, calls %q", err, *calls)
	}
}

func TestEnsureTunnel(t *testing.T) {
	var dev *wgtypes.Device
	calls, _ := fakeWG(t, &dev, true, map[string]error{"link add dev limdm0 type wireguard": errors.New("Error: Unknown device type.")})
	tn, key := testTunnel(t)
	a := &Agent{cfg: Config{WG: &tn}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	// no key: an event, no setup, no panic
	a.ensureTunnel()
	if len(*calls) != 0 || !strings.Contains(strings.Join(a.pendingEvents(), "\n"), "management tunnel limdm0 not up") {
		t.Fatalf("calls %q, events %q", *calls, a.pendingEvents())
	}
	if err := os.WriteFile(wgKeyFile, []byte(key.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// missing kernel module: a clear event, the agent keeps running
	a.ensureTunnel()
	if ev := strings.Join(a.pendingEvents(), "\n"); !strings.Contains(ev, "modprobe wireguard") {
		t.Fatalf("events %q", ev)
	}
	// running as stored: nothing to do
	pub, _ := wgtypes.ParseKey(tn.ServerPublicKey)
	dev = &wgtypes.Device{PrivateKey: key, Peers: []wgtypes.Peer{{PublicKey: pub, Endpoint: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 51820},
		LastHandshakeTime: time.Now(), AllowedIPs: []net.IPNet{{IP: net.IPv4(10, 88, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}},
		PersistentKeepaliveInterval: 25 * time.Second}}}
	n := len(*calls)
	a.ensureTunnel()
	if len(*calls) != n {
		t.Fatalf("current tunnel set up again: %q", (*calls)[n:])
	}
	// another key (the bootstrap one) on the interface: set up again
	other, _ := wgtypes.GeneratePrivateKey()
	dev.PrivateKey = other
	a.ensureTunnel()
	if len(*calls) == n {
		t.Fatal("tunnel with another key kept")
	}
	// retired, or no tunnel in agent.json: untouched
	n = len(*calls)
	a.retired.Store(true)
	a.ensureTunnel()
	(&Agent{log: a.log}).ensureTunnel()
	if len(*calls) != n {
		t.Fatalf("calls %q", (*calls)[n:])
	}
}

func TestRemoveTunnel(t *testing.T) {
	dev := &wgtypes.Device{}
	calls, _ := fakeWG(t, &dev, true, nil)
	_ = os.WriteFile(wgKeyFile, []byte("k\n"), 0o600)
	if err := removeTunnel(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wgKeyFile); !errors.Is(err, os.ErrNotExist) || !slices.Equal(*calls, []string{"link del dev limdm0"}) {
		t.Fatalf("key %v, calls %q", err, *calls)
	}
	// nothing there: nothing to do
	dev = nil
	if err := removeTunnel(); err != nil || len(*calls) != 1 {
		t.Fatalf("%v %q", err, *calls)
	}
}

// A failed enrollment takes the bootstrap interface down again.
func TestEnrollBundleFailureRemovesTunnel(t *testing.T) {
	var dev *wgtypes.Device
	calls, cfgs := fakeWG(t, &dev, false, nil)
	tn, boot := testTunnel(t)
	b := `{"server":"https://10.88.0.1:1","fingerprint":"ab","token":"t","slots":[{"address":"10.88.255.2/32","private_key":"` + boot.String() + `"}],"bootstrap":{"server_public_key":"` +
		tn.ServerPublicKey + `","endpoint":"192.0.2.1:51820","server_address":"10.88.0.1","allowed_ips":["10.88.0.1/32"],"keepalive":25}}`
	loopbackTunnel(t)
	if err := EnrollBundle("-", strings.NewReader(b), false, false, false, false); err == nil {
		t.Fatal("enrolled against nothing")
	}
	if len(*cfgs) != 1 || *(*cfgs)[0].PrivateKey != boot {
		t.Fatal("bootstrap key not configured")
	}
	if got := *calls; !slices.Contains(got, "link del dev limdm0") || got[len(got)-1] != "route del unreachable 10.88.0.1 metric 4242" ||
		!slices.Contains(got, "address add 10.88.255.2/32 dev limdm0") {
		t.Fatalf("calls %q", got)
	}
	if _, err := os.Stat(wgKeyFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("device key stored for a failed enrollment")
	}
	for _, bad := range []string{`{"server":"https://x"}`, `{"server":"https://x","fingerprint":"a","token":"t","slots":[{"private_key":"short"}]}`, "no json"} {
		if err := EnrollBundle("-", strings.NewReader(bad), false, false, false, false); err == nil {
			t.Errorf("bundle %q accepted", bad)
		}
	}
}

// LiMDM's tunnel is no VPN of the user.
func TestTunnelNotUserVPN(t *testing.T) {
	got := nmVPNs([]nmConn{{UUID: "1", Type: "wireguard", Name: "limdm0", File: "activated"}, {UUID: "2", Type: "wireguard", Name: "office", File: "activated"}},
		func(uuid string) (string, string) {
			return map[string]string{"1": "limdm0", "2": "wg-office"}[uuid], ""
		})
	if len(got) != 1 || got[0].Interface != "wg-office" {
		t.Fatalf("%+v", got)
	}
	if (&Agent{}).tunnelStatus() != nil || (*Agent)(nil).tunnelStatus() != nil {
		t.Fatal("tunnel status without a tunnel")
	}
}
