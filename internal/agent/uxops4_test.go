package agent

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestTrayHelper(t *testing.T) {
	for _, c := range []struct {
		name, comm, cmdline, exe string
		tray, stale              bool
	}{
		{"current tray", "limdm-desktop", "/usr/bin/limdm-desktop\x00", "/usr/bin/limdm-desktop", true, false},
		{"replaced tray", "limdm-desktop", "/usr/bin/limdm-desktop\x00", "/usr/bin/limdm-desktop (deleted)", true, true},
		{"reminders only", "limdm-desktop", "/usr/bin/limdm-desktop\x00--no-tray\x00", "/usr/bin/limdm-desktop (deleted)", true, true},
		{"message dialog", "limdm-desktop", "/usr/bin/limdm-desktop\x00--message-stdin\x00", "/usr/bin/limdm-desktop (deleted)", false, false},
		{"restart dialog", "limdm-desktop", "/usr/bin/limdm-desktop\x00--reboot-at\x0012:00\x00", "/usr/bin/limdm-desktop", false, false},
		{"other program", "bash", "bash\x00", "/usr/bin/bash", false, false},
		{"renamed copy", "limdm-desktop", "/home/u/limdm-desktop\x00", "/home/u/limdm-desktop", false, false},
		{"renamed deleted copy", "limdm-desktop", "/tmp/limdm-desktop\x00", "/tmp/limdm-desktop (deleted)", false, false},
	} {
		dir := t.TempDir()
		if err := errors.Join(os.WriteFile(filepath.Join(dir, "comm"), []byte(c.comm+"\n"), 0o600),
			os.WriteFile(filepath.Join(dir, "cmdline"), []byte(c.cmdline), 0o600),
			os.Symlink(c.exe, filepath.Join(dir, "exe"))); err != nil {
			t.Fatal(err)
		}
		if tray, stale := trayHelper(dir); tray != c.tray || stale != c.stale {
			t.Errorf("%s: tray %v stale %v", c.name, tray, stale)
		}
	}
}

func TestNewSlots(t *testing.T) {
	if got := newSlots([]int{0, 1}, []int{0, 1, 3}); !slices.Equal(got, []int{3}) {
		t.Fatalf("got %v", got)
	}
	if got := newSlots([]int{0}, []int{0}); got != nil {
		t.Fatalf("got %v", got)
	}
}

// A rejected passphrase says so; any other cryptsetup failure is reported
// to IT and tells the user that retyping does not help.
func TestEscrowErrors(t *testing.T) {
	defer func() { addKeyFn = luksAddKey }()
	a := &Agent{kick: make(chan struct{}, 1), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	d := &desktopServer{a: a, queued: map[string]bool{}, inflight: map[string]bool{}, failures: map[uint32][]time.Time{}}
	d.info.Store(&desktopInfo{Need: []luksVolume{{"/dev/sda3", "u1"}}})
	for _, c := range []struct {
		err  error
		want string
	}{
		{errPassphraseRejected, "passphrase not accepted"},
		{errors.New("cryptsetup luksAddKey: All key slots full."), "could not create the recovery key, IT was informed"},
	} {
		addKeyFn = func(string, string, string) error { return c.err }
		if r := d.serve(1000, DesktopRequest{Op: "escrow", UUID: "u1", Passphrase: "x"}); r.Error != c.want {
			t.Errorf("%v: got %q", c.err, r.Error)
		}
	}
	if !slices.ContainsFunc(a.state.Events, func(e string) bool { return strings.Contains(e, "All key slots full") }) {
		t.Fatalf("cryptsetup failure not reported to IT: %+v", a.state.Events)
	}
}

func TestEscrowUnknown(t *testing.T) {
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	d := &desktopServer{a: a, queued: map[string]bool{}, inflight: map[string]bool{}, failures: map[uint32][]time.Time{}}
	d.info.Store(&desktopInfo{Need: []luksVolume{{"/dev/sda3", "u1"}}})
	if r := d.serve(4242, DesktopRequest{Op: "escrow-unknown", UUID: "u2"}); r.OK {
		t.Fatal("a volume without a missing key accepted")
	}
	if r := d.serve(4242, DesktopRequest{Op: "escrow-unknown", UUID: "u1"}); !r.OK {
		t.Fatalf("escrow-unknown: %+v", r)
	}
	if len(a.state.Events) != 1 || !strings.Contains(a.state.Events[0], "does not know the disk passphrase of /dev/sda3") {
		t.Fatalf("events: %+v", a.state.Events)
	}
	if !slices.Contains(desktopChangingOps, "escrow-unknown") {
		t.Fatal("escrow-unknown must be refused from remote sessions")
	}
}

func TestDesktopPrivacy(t *testing.T) {
	p := api.Policy{Privacy: api.Privacy{NetworkInfo: true}, RemoteShell: false}
	p.Extra.Logging = &api.Logging{Enabled: true, Journald: true, UserJournals: true, Files: []string{"/var/log/x.log"}}
	p.Extra.CustomChecks = make([]api.CustomCheck, 3)
	v := desktopPrivacy(&p, Config{AllowScripts: true, AllowRemoteShell: true})
	if !v.NetworkInfo || v.LoggedInUsers || !v.Logs || !v.UserJournals || len(v.LogFiles) != 1 || v.CustomChecks != 3 || !v.RemoteScripts || !v.RemoteShell {
		t.Fatalf("privacy: %+v", v)
	}
	p.Extra.Logging.Enabled = false
	if v := desktopPrivacy(&p, Config{}); v.Logs || v.UserJournals || v.RemoteShell {
		t.Fatalf("logging off: %+v", v)
	}
}

// Messages wait for a session up to a week; the history keeps the last ten,
// newest first.
func TestMessageStore(t *testing.T) {
	old := messagesFile
	messagesFile = filepath.Join(t.TempDir(), "messages.json")
	defer func() { messagesFile = old }()
	now := time.Now()
	if err := errors.Join(queueMessage(api.Message{Text: "old"}, now.Add(-8*24*time.Hour)), queueMessage(api.Message{Title: "T", Text: "new"}, now)); err != nil {
		t.Fatal(err)
	}
	if got := takePending(now); len(got) != 1 || got[0].Text != "new" || got[0].Title != "T" {
		t.Fatalf("pending: %+v", got)
	}
	if got := takePending(now); len(got) != 0 {
		t.Fatalf("pending taken twice: %+v", got)
	}
	for i := range 12 {
		recordMessage(DesktopMessage{Text: strconv.Itoa(i), At: now})
	}
	h := messageHistoryList()
	if len(h) != messageHistory || h[0].Text != "11" || h[len(h)-1].Text != "2" {
		t.Fatalf("history: %+v", h)
	}
}
