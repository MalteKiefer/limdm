package agent

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// A user flooding logger neither starves other sources nor security lines;
// the burst is one pass at the declared rate.
func TestLogRateLimitPerSource(t *testing.T) {
	c := newLogCollector(t.TempDir())
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	if err := c.configure(api.Logging{LinesPerSecond: 2, MinPriority: "info"}); err != nil {
		t.Fatal(err)
	}
	c.startPass()
	line := func(uid, ident string, prio int) *api.LogLine {
		return &api.LogLine{Source: api.LogSourceJournald, Unit: "session-1.scope", Priority: prio, Message: "m",
			Fields: map[string]string{"_UID": uid, "SYSLOG_IDENTIFIER": ident}}
	}
	kept := 0
	for range 200 {
		if c.keep(line("1000", "flood", 6)) {
			kept++
		}
	}
	if kept != 60 { // 2 lines per second, a pass of 30 s
		t.Errorf("flood kept %d", kept)
	}
	if !c.keep(line("0", "sshd", 6)) || !c.keep(line("0", "cron", 6)) || !c.keep(&api.LogLine{Source: api.LogSourceFile, Unit: "/var/log/x.log", Priority: 6, Message: "m"}) {
		t.Error("other sources starved")
	}
	// forged: a user's logger -t sshd -p err is no security line
	if bucketKey(line("1000", "sshd", 3)) != "journald uid 1000" || bucketKey(line("0", "sudo", 6)) != reservedBucket || bucketKey(line("0", "x", 4)) != reservedBucket {
		t.Error("bucket keys")
	}
	// setuid tools log with the caller's uid: trusted by the kernel set _EXE
	exe := func(uid, ident, exe string) *api.LogLine {
		l := line(uid, ident, 6)
		l.Fields["_EXE"] = exe
		return l
	}
	for _, tc := range []struct {
		l    *api.LogLine
		want string
	}{
		{exe("1000", "sudo", "/usr/lib/cargo/bin/sudo"), "security lines uid 1000"}, // sudo-rs on Ubuntu
		{exe("1000", "sudo", "/usr/bin/sudo"), "security lines uid 1000"},
		{exe("1000", "pkexec", "/usr/bin/pkexec"), "security lines uid 1000"},
		{exe("1000", "sudo", "/usr/bin/logger"), "journald uid 1000"}, // logger -t sudo
		{exe("1000", "sudo", "/home/u/sudo"), "journald uid 1000"},    // an own binary named sudo
		{exe("1000", "sudo", "/usr/bin/../../home/u/sudo"), "journald uid 1000"},
		{exe("1000", "gnome-shell", "/usr/bin/gnome-shell"), "journald uid 1000"},
	} {
		if got := bucketKey(tc.l); got != tc.want {
			t.Errorf("bucketKey(%v) = %q", tc.l.Fields, got)
		}
	}
	if r := c.dropReport(); r != "journald uid 1000: 140" || c.dropReport() != "" {
		t.Errorf("report %q", r)
	}
	now = now.Add(10 * time.Second) // refill at rate
	kept = 0
	for range 50 {
		if c.keep(line("1000", "flood", 6)) {
			kept++
		}
	}
	if kept != 20 {
		t.Errorf("after 10 s kept %d", kept)
	}
	// a user's sudo loop spends that user's security bucket, not root's
	for range 200 {
		c.keep(exe("1000", "sudo", "/usr/bin/sudo"))
	}
	if !c.keep(line("0", "sshd", 6)) {
		t.Error("user sudo lines crowded out root sshd lines")
	}
}

// Repeats of drift events are counted and reported once an hour, other
// repeats stay dropped.
func TestDriftEventsAggregated(t *testing.T) {
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for range 3 {
		a.event("remediated %s", "net.tcp")
		a.event("declarations updated (token %d)", 1)
	}
	if ev := a.pendingEvents(); len(ev) != 2 {
		t.Fatalf("events %q", ev)
	}
	a.evMu.Lock()
	a.drift["remediated net.tcp"] = driftCount{n: 2, since: time.Now().Add(-2 * time.Hour)}
	a.evMu.Unlock()
	ev := a.pendingEvents()
	if len(ev) != 3 || !strings.Contains(ev[2], " repeated 2 times since ") || !strings.HasSuffix(ev[2], ": remediated net.tcp") {
		t.Fatalf("events %q", ev)
	}
	if k, p := api.ParseEvent(ev[2][strings.IndexByte(ev[2], ' ')+1:]); k != "repeated_times_since" || p[0] != "2" || p[2] != "remediated net.tcp" {
		t.Errorf("parsed %s %q", k, p)
	}
}

func TestDiagnosticsCycleState(t *testing.T) {
	a := &Agent{lastChecks: []api.CheckResult{{ID: "net.tcp", Status: "fail", Detail: "syncookies 0"}, {ID: "ok", Status: "pass"}},
		declStatus: []api.DeclarationStatus{{Identifier: "fw", Type: api.TypeFirewall, Valid: true, Active: true}}}
	if got := a.cycleState(); got != "check net.tcp failed: syncookies 0\n" {
		t.Errorf("%q", got)
	}
	if got := (&Agent{}).cycleState(); got != "all declarations active, no failing checks" {
		t.Errorf("%q", got)
	}
}

func TestAccountAuditParsers(t *testing.T) {
	sh := parseShadow("root:$y$j9T$abc:20423:0:99999:7:::\np37:!$y$x:20000::::::\nnopw::0::::::\nsvc:*:19000::::::\n"+
		"gone:$y$x:20000:0:99999:7::1:\nleft:$y$x:20000:0:99999:7::20500:\nold:$y$x:20000:0:90:7:::\nidle:$y$x:20000:0:90:7:30::\nnew:$y$x:0:0:99999:7:::\n", 20500)
	if sh["root"] != [2]string{"usable", "2025-12-01"} || sh["p37"][0] != "locked" || sh["nopw"] != [2]string{"none", ""} || sh["svc"][0] != "locked" {
		t.Errorf("shadow %v", sh)
	}
	// usermod --expiredate 1, an expiry reached today, an aged password,
	// one past its inactive days and one that must change at the next login
	for user, want := range map[string]string{"gone": "expired", "left": "expired", "old": "password_expired", "idle": "expired", "new": "password_expired"} {
		if sh[user][0] != want {
			t.Errorf("%s: %q, want %q", user, sh[user][0], want)
		}
	}
	ll := parseLastlog("Username         Port     From                                       Latest \n" +
		"limdm-support    ssh      192.168.0.91                               Tue Dec  1 07:07:02 +0100 2026\n" +
		"root                                                                 Tue Dec  1 09:25:26 +0100 2026\n" +
		"bin                                                                  **Never logged in**\n")
	if l := ll["limdm-support"]; l.from != "192.168.0.91" || !l.at.Equal(time.Date(2026, 12, 1, 6, 7, 2, 0, time.UTC)) {
		t.Errorf("support %+v", l)
	}
	if l, ok := ll["root"]; !ok || l.from != "" || len(ll) != 2 {
		t.Errorf("logins %+v", ll)
	}
}

func TestHardwareHealth(t *testing.T) {
	dir := t.TempDir()
	write := func(dev string, kv map[string]string) {
		os.MkdirAll(filepath.Join(dir, dev), 0o755)
		for k, v := range kv {
			os.WriteFile(filepath.Join(dir, dev, k), []byte(v+"\n"), 0o644)
		}
	}
	write("BAT0", map[string]string{"type": "Battery", "energy_full": "56420000", "energy_full_design": "57000000", "cycle_count": "101", "model_name": "5B10W"})
	write("BAT1", map[string]string{"type": "Battery", "charge_full": "4000", "charge_full_design": "5000"})
	write("AC", map[string]string{"type": "Mains"})
	write("hidpp_battery_0", map[string]string{"type": "Battery", "scope": "Device"})
	got := batteries(dir)
	if len(got) != 2 || got[0] != (api.Battery{Name: "BAT0", Model: "5B10W", HealthPct: 98, CycleCount: 101}) || got[1].HealthPct != 80 {
		t.Errorf("batteries %+v", got)
	}
	h := parseNVMeSmart([]byte("Warning: smart-log is deprecated\n{\"critical_warning\":0,\"temperature\":313,\"avail_spare\":100,\"percent_used\":3,\"media_errors\":0}"))
	if h == nil || *h != (api.DiskHealth{AvailSpare: 100, PercentUsed: 3}) {
		t.Errorf("nvme %+v", h)
	}
	if parseNVMeSmart([]byte("error")) != nil {
		t.Error("no json")
	}
}

func TestVPNActiveNeedsTunnel(t *testing.T) {
	nics := []api.NIC{{Name: "wg0-mullvad", VPN: "Mullvad", State: "down"}, {Name: "tailscale0", VPN: "Tailscale", State: "up"}}
	if i, up := tunnelOf(nics, "Mullvad"); i != "wg0-mullvad" || up {
		t.Errorf("mullvad %s %v", i, up)
	}
	if i, up := tunnelOf(nics, "Tailscale"); i != "tailscale0" || !up {
		t.Errorf("tailscale %s %v", i, up)
	}
	if i, up := tunnelOf(nil, "NordVPN"); i != "" || up {
		t.Error("no interface")
	}
}
