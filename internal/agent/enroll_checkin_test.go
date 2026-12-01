package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestRemoteFilter(t *testing.T) {
	cfg := `[core]
repo_version=1

[remote "flathub"]
url=https://dl.flathub.org/repo/
xa.filter=/etc/flatpak/limdm-flathub.filter

[remote "other"]
url=https://example.org/repo/
`
	for _, c := range []struct{ config, name, want string }{
		{cfg, "flathub", "/etc/flatpak/limdm-flathub.filter"},
		{cfg, "other", ""},   // remote without filter
		{cfg, "missing", ""}, // no such remote
		{"", "flathub", ""},  // unreadable config
		{"[remote \"other\"]\nxa.filter=/x\n[remote \"flathub\"]\nurl=u\n", "flathub", ""}, // the filter of another remote
	} {
		if got := remoteFilter(c.config, c.name); got != c.want {
			t.Errorf("remoteFilter(%q) = %q, want %q", c.name, got, c.want)
		}
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".local/share/flatpak/repo"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".local/share/flatpak/repo/config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := remoteFilter(flatpakRepoConfig(&api.Account{Home: home, UID: os.Getuid()}), "flathub"); got != "/etc/flatpak/limdm-flathub.filter" {
		t.Fatalf("user installation: %q", got)
	}
	if flatpakRepoConfig(&api.Account{Home: filepath.Join(home, "missing")}) != "" {
		t.Fatal("a missing config reads as empty")
	}
}

func TestLockFirst(t *testing.T) {
	cmd := func(id int64, typ string) api.Command { return api.Command{ID: id, Type: typ} }
	in := []api.Command{cmd(1, "update"), cmd(2, "script"), cmd(3, "unlock"), cmd(4, "wipe"), cmd(5, "lock"), cmd(6, "lost")}
	var got []int64
	for _, c := range lockFirst(in) {
		got = append(got, c.ID)
	}
	if want := []int64{3, 5, 6, 1, 2, 4}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	if in[0].ID != 1 {
		t.Fatal("the input must stay as it was")
	}
}

func TestKeepsTPM(t *testing.T) {
	tpmCert, fileCert := tls.Certificate{PrivateKey: &tpmSigner{}}, tls.Certificate{}
	for _, c := range []struct {
		name string
		cur  tls.Certificate
		next *tpmSigner
		ok   bool
	}{
		{"TPM to TPM", tpmCert, &tpmSigner{}, true},
		{"TPM to file key", tpmCert, nil, false},
		{"file to file key", fileCert, nil, true},
		{"file to TPM", fileCert, &tpmSigner{}, true},
	} {
		if err := keepsTPM(c.cur, c.next); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestReadEnrollConfig(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name     string
		mode     os.FileMode
		ok       bool
		wantMode os.FileMode
	}{
		{"private", 0o600, true, 0o600},
		{"readable by others: tightened", 0o644, true, 0o600},
		{"group writable", 0o620, false, 0o620},
		{"world writable", 0o666, false, 0o666},
	} {
		p := filepath.Join(dir, "enroll.conf")
		if err := os.WriteFile(p, []byte("token = x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, c.mode); err != nil {
			t.Fatal(err)
		}
		b, err := readEnrollConfig(p)
		if (err == nil) != c.ok || c.ok && string(b) != "token = x\n" {
			t.Errorf("%s: %q %v", c.name, b, err)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != c.wantMode {
			t.Errorf("%s: mode %v, want %v", c.name, fi.Mode().Perm(), c.wantMode)
		}
	}
	if _, err := readEnrollConfig(dir); err == nil {
		t.Fatal("a directory must be refused")
	}
}

func TestPostRetired(t *testing.T) {
	for _, c := range []struct {
		status  int
		retired bool
	}{
		{http.StatusGone, true},
		{http.StatusForbidden, false}, // an older server, or a certificate replaced by a renewal
		{http.StatusInternalServerError, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, `{"detail":"certificate revoked"}`)
		}))
		a := &Agent{cfg: Config{Server: srv.URL}, client: srv.Client()}
		err := a.post(context.Background(), "/api/v1/checkin", struct{}{}, &api.CheckinResponse{})
		srv.Close()
		if err == nil || errors.Is(err, errRetired) != c.retired {
			t.Errorf("status %d: %v", c.status, err)
		}
	}
}

func TestRetiredNeverOfflineLocks(t *testing.T) {
	a := &Agent{state: State{Retired: true}, pol: api.Policy{OfflineLockHours: 1}}
	a.enforceOffline(false)
	if a.state.OfflineLocked || !a.state.LastContact.IsZero() {
		t.Fatalf("a retired device must stay out of the offline lock: %+v", a.state)
	}
}

func TestQuickWhileMaintaining(t *testing.T) {
	st := &api.Status{}
	for _, c := range []struct {
		name        string
		status      *api.Status
		age         time.Duration
		maintaining bool
		want        bool
	}{
		{"fresh status", st, time.Minute, false, true},
		{"old status", st, time.Hour, false, false},
		{"old status, update runs in the background", st, time.Hour, true, true},
		{"no status yet", nil, 0, true, false},
	} {
		a := &Agent{lastStatus: c.status, lastFullAt: time.Now().Add(-c.age)}
		a.maintaining.Store(c.maintaining)
		if got := a.quickAllowed(); got != c.want {
			t.Errorf("%s: quickAllowed = %v", c.name, got)
		}
	}
}

func TestLoadStateBackup(t *testing.T) {
	dir := t.TempDir()
	main, bak := filepath.Join(dir, "state.json"), filepath.Join(dir, "state.json.bak")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, main, bak, want string
	}{
		{"state file", `{"command_key":"aa"}`, `{"command_key":"bb"}`, "aa"},
		{"damaged state file: the backup", `{"command_key":`, `{"command_key":"bb"}`, "bb"},
		{"both damaged", `{`, `{`, ""},
	} {
		write(main, c.main)
		write(bak, c.bak)
		if got := loadState(log, main, bak).CommandKey; got != c.want {
			t.Errorf("%s: command key %q, want %q", c.name, got, c.want)
		}
	}
	if b, err := os.ReadFile(main + ".broken"); err != nil || string(b) != "{" {
		t.Fatalf("the damaged file must stay for inspection: %q %v", b, err)
	}
}

// Without an update run, maintenance must not start the next full cycle:
// that kick made every cycle start the next one at once (0.31.0).
func TestMaintenanceIdleNoKick(t *testing.T) {
	a := &Agent{kick: make(chan struct{}, 1), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.startMaintenance(time.Now())
	deadline := time.Now().Add(2 * time.Second)
	for a.maintaining.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if a.maintaining.Load() {
		t.Fatal("maintenance did not finish")
	}
	select {
	case <-a.kick:
		t.Fatal("idle maintenance kicked a new check in")
	default:
	}
}
