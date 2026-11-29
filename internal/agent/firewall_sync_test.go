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

// fwStubs puts tools on PATH that run body (a sh case on "$tool $*") and
// log every call.
func fwStubs(t *testing.T, body string, names ...string) func() string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"${0##*/} $*\" >> " + log + "\ncase \"${0##*/} $*\" in\n" + body + "\nesac\nexit 0\n"
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	return func() string { b, _ := os.ReadFile(log); return string(b) }
}

// Rules go to the firewall that runs: an inactive ufw beside an nftables
// drop ruleset gets nothing, and the declaration reports the gap.
func TestFirewallSyncInactiveUFW(t *testing.T) {
	calls := fwStubs(t, `"ufw status") echo 'Status: inactive';;
"nft list ruleset") printf 'table inet f {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}\n';;`, "ufw", "nft")
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian"},
		pol: api.Policy{Firewall: api.Firewall{Enforce: true, Allow: []string{"8443/tcp"}}}}
	if err := a.syncFirewallRules(); err == nil {
		t.Fatal("rules reported applied to an inactive ufw")
	}
	if c := calls(); strings.Contains(c, "ufw allow") {
		t.Fatalf("rule written to the inactive ufw:\n%s", c)
	}
}

// firewalld: when the server rule cannot be added, the old server rule stays
// and the outbound policy never gets its REJECT target.
func TestFirewallSyncDenyWaitsForServerRule(t *testing.T) {
	calls := fwStubs(t, `"systemctl is-active --quiet firewalld") exit 0;;
"firewall-cmd --permanent --info-policy=limdm-egress") exit 1;;
*'destination address="127.0.0.1"'*) exit 1;;`, "systemctl", "firewall-cmd")
	old := fwRule{Out: true, To: "10.9.9.9", Port: "8443/tcp"}
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "redhat"},
		cfg:   Config{Server: "https://127.0.0.1:8443"},
		state: State{FirewallRules: []fwRule{old}},
		pol:   api.Policy{Firewall: api.Firewall{Enforce: true, Outbound: &api.FirewallOutbound{Policy: "deny"}}}}
	if err := a.syncFirewallRules(); err == nil {
		t.Fatal("failed server rule not reported")
	}
	c := calls()
	if strings.Contains(c, "--set-target=REJECT") || strings.Contains(c, "--remove-rich-rule") {
		t.Fatalf("deny without the server rule:\n%s", c)
	}
	if len(a.state.FirewallRules) == 0 || a.state.FirewallRules[0] != old {
		t.Fatalf("old server rule dropped: %+v", a.state.FirewallRules)
	}
}

// A failed nft load leaves the loaded file as it was, so the next cycle
// loads again instead of trusting the old table.
func TestNftFailedLoadRetried(t *testing.T) {
	calls := fwStubs(t, `"nft -f "*) exit 1;;`, "nft")
	saved := nftFile
	t.Cleanup(func() { nftFile = saved })
	nftFile = filepath.Join(t.TempDir(), "limdm.nft")
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "alpine"},
		pol: api.Policy{Firewall: api.Firewall{Enforce: true, Allow: []string{"22/tcp"}}}}
	for cycle := 0; cycle < 2; cycle++ {
		if err := a.syncNftables(); err == nil {
			t.Fatalf("cycle %d: failed load not reported", cycle)
		}
	}
	if n := strings.Count(calls(), "nft -f "); n != 2 || exists(nftFile) {
		t.Fatalf("loads %d, file written %v", n, exists(nftFile))
	}
}
