package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// A user flooding logger fills at most half of the daily quota: file,
// container and root lines keep the other half. The size counts after
// truncation.
func TestLogUserQuotaShare(t *testing.T) {
	c := newLogCollector(t.TempDir())
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	if err := c.configure(api.Logging{LinesPerSecond: 1000, MBPerDay: 1}); err != nil {
		t.Fatal(err)
	}
	c.startPass()
	big := strings.Repeat("x", 64<<10)
	user := 0
	for range 200 {
		l := api.LogLine{Source: api.LogSourceJournald, Unit: "session-1.scope", Priority: 6, Message: big, Fields: map[string]string{"_UID": "1000"}}
		if c.keep(&l) {
			user++
		}
	}
	if c.st.UserBytes > 1<<19 || user < 50 || user > 64 { // 8 KiB lines after truncation, half of 1 MB
		t.Fatalf("user lines kept %d, %d bytes", user, c.st.UserBytes)
	}
	if !c.keep(&api.LogLine{Source: api.LogSourceFile, Unit: "/var/log/nginx/error.log", Priority: 6, Message: "m"}) ||
		!c.keep(&api.LogLine{Source: api.LogSourceJournald, Unit: "cron.service", Priority: 6, Message: "m", Fields: map[string]string{"_UID": "0"}}) {
		t.Error("other lines starved by the user flood")
	}
}

func TestJournalCopiesAndPersonalLines(t *testing.T) {
	for p, want := range map[string]bool{"/var/log/auth.log": true, "/var/log/kern.log": true, "/var/log/ufw.log": true, "/var/log/syslog": true,
		"/var/log/secure": true, "/var/log/sudo.log": true, "/var/log/nginx/error.log": false, "/var/log/dpkg.log": false, "/srv/app/log/auth.log": false} {
		if journalCopy(p) != want {
			t.Errorf("journalCopy(%s) = %v", p, !want)
		}
	}
	j := func(uid, ident, exe string) *api.LogLine {
		return &api.LogLine{Source: api.LogSourceJournald, Unit: "user@1000.service", Priority: 6,
			Fields: map[string]string{"_UID": uid, "SYSLOG_IDENTIFIER": ident, "_EXE": exe}}
	}
	for _, tc := range []struct {
		l    *api.LogLine
		want bool
	}{
		{j("1000", "gnome-shell", "/usr/bin/gnome-shell"), true},
		{j("1000", "sudo", "/usr/lib/cargo/bin/sudo"), false}, // security line of a user ships
		{j("0", "cron", "/usr/sbin/cron"), false},
		{j("998", "systemd-resolved", "/usr/lib/systemd/systemd-resolved"), false}, // a service user
		{j("65534", "x", "/usr/bin/x"), false},
		{&api.LogLine{Source: api.LogSourceFile, Unit: "/var/log/x.log"}, false},
	} {
		if got := personalLine(tc.l); got != tc.want {
			t.Errorf("personalLine(%v) = %v", tc.l.Fields, got)
		}
	}
}

func TestMergeDisksAndModel(t *testing.T) {
	health := &api.DiskHealth{PercentUsed: 3}
	native := []api.Disk{{Name: "/dev/nvme0n1", SizeGB: 476, Type: "nvme", Health: health}, {Name: "/dev/sda", Type: "usb"}}
	got := mergeDisks(native, []api.Disk{{Name: "/dev/sda", Model: "scsi_debug", SizeGB: 1}})
	if len(got) != 2 || got[0].Health != health || got[0].SizeGB != 476 || got[1].Model != "scsi_debug" || got[1].SizeGB != 1 || got[1].Type != "usb" {
		t.Fatalf("%+v", got)
	}
	if got := mergeDisks(nil, []api.Disk{{Name: "/dev/vda"}}); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	for _, tc := range [][4]string{
		{"LENOVO", "21E30065GE", "ThinkPad E14 Gen 4", "ThinkPad E14 Gen 4"},
		{"LENOVO", "21E30065GE", "", "21E30065GE"},
		{"Dell Inc.", "Latitude 7440", "1.0", "Latitude 7440"},
	} {
		if got := dmiModel(tc[0], tc[1], tc[2]); got != tc[3] {
			t.Errorf("dmiModel(%q) = %q", tc[:3], got)
		}
	}
}

func TestParseJournalLogins(t *testing.T) {
	out := `{"__REALTIME_TIMESTAMP":"1796122053282497","MESSAGE":"Accepted publickey for p37 from 10.1.35.140 port 63624 ssh2: ED25519 SHA256:x"}
{"__REALTIME_TIMESTAMP":"1796122053371711","MESSAGE":"New session '415' of user 'p37' with class 'user' and type 'tty'."}
{"__REALTIME_TIMESTAMP":"1796000000000000","MESSAGE":"New session 5 of user anna."}
{"__REALTIME_TIMESTAMP":"1796100000000000","MESSAGE":"New session c1 of user gdm."}
{"__REALTIME_TIMESTAMP":"1796200000000000","MESSAGE":"Removed session 414."}
not json
`
	got := parseJournalLogins(out)
	if l := got["p37"]; l.from != "10.1.35.140" || l.at != time.UnixMicro(1796122053371711).UTC() {
		t.Errorf("p37 %+v", l)
	}
	if l := got["anna"]; l.from != "" || l.at.IsZero() {
		t.Errorf("anna %+v", l)
	}
	if len(got) != 3 {
		t.Errorf("%+v", got)
	}
}

func TestParseProStatus(t *testing.T) {
	if p := parseProStatus(`{"attached": false, "services": []}`); p == nil || p.Attached || p.Services != nil {
		t.Errorf("%+v", p)
	}
	p := parseProStatus(`{"attached": true, "services": [{"name":"esm-infra","status":"enabled"},{"name":"livepatch","status":"disabled"},{"name":"esm-apps","status":"enabled"}]}`)
	if p == nil || !p.Attached || strings.Join(p.Services, ",") != "esm-infra,esm-apps" {
		t.Errorf("%+v", p)
	}
	if parseProStatus("Traceback") != nil {
		t.Error("garbage parsed")
	}
}
