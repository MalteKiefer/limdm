package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestLastFullUpgrade(t *testing.T) {
	log := "[2026-11-30T06:49:00+0100] [PACMAN] starting full system upgrade\n" +
		"[2026-11-30T06:52:20+0100] [ALPM] upgraded foo (1-1 -> 2-1)\n" +
		"[2026-12-01T10:00:00+0100] [PAMAC] synchronizing package lists\n"
	want := time.Date(2026, 11, 30, 5, 49, 0, 0, time.UTC)
	if got := lastFullUpgrade(log); !got.Equal(want) {
		t.Fatal(got)
	}
	if got := lastFullUpgrade("[2020-01-02 03:04] [PACMAN] starting full system upgrade\n"); got.Year() != 2020 || got.Minute() != 4 {
		t.Fatal(got)
	}
	if got := lastFullUpgrade("[2026-12-01T10:00:00+0100] [PAMAC] synchronizing package lists\n"); !got.IsZero() {
		t.Fatal(got)
	}
}

func TestSyncedAfterUpgrade(t *testing.T) {
	dir := t.TempDir()
	logf := filepath.Join(dir, "pacman.log")
	db := filepath.Join(dir, "core.db")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	upgrade := time.Date(2026, 11, 30, 6, 49, 0, 0, time.UTC)
	if err := os.WriteFile(logf, []byte("["+upgrade.Format("2006-01-02T15:04:05-0700")+"] [PACMAN] starting full system upgrade\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mtime time.Time
		want  bool
	}{
		{upgrade.Add(-time.Hour), false}, // the database of the last upgrade
		{upgrade.Add(time.Hour), true},   // pamac refreshed it since
	} {
		if err := os.Chtimes(db, c.mtime, c.mtime); err != nil {
			t.Fatal(err)
		}
		if got := syncedAfterUpgrade(dir, logf); got != c.want {
			t.Errorf("%v: %v", c.mtime, got)
		}
	}
	if syncedAfterUpgrade(dir, filepath.Join(dir, "missing.log")) {
		t.Error("no log: the old install path")
	}
}

func TestWaitPacmanLock(t *testing.T) {
	old := pacmanLockSleep
	pacmanLockSleep = time.Millisecond
	defer func() { pacmanLockSleep = old }()
	lock := filepath.Join(t.TempDir(), "db.lck")
	write := func() {
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	_ = waitPacmanLock(lock, time.Second, func() bool { return false })
	if exists(lock) {
		t.Fatal("stale lock kept")
	}
	write()
	calls := 0
	_ = waitPacmanLock(lock, time.Second, func() bool {
		if calls++; calls == 3 {
			_ = os.Remove(lock) // the holder finished
		}
		return true
	})
	if calls != 3 {
		t.Fatalf("did not wait for the holder: %d", calls)
	}
	write()
	_ = waitPacmanLock(lock, 0, func() bool { return true })
	if !exists(lock) {
		t.Fatal("a held lock was removed")
	}
}

func TestPacmanLockHolder(t *testing.T) {
	proc := t.TempDir()
	add := func(pid, comm string) {
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, pid, "comm"), []byte(comm+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	add("1", "systemd")
	add("200", "pacman-key") // not a lock holder
	if pacmanLockHolder(proc) {
		t.Fatal("no holder runs")
	}
	add("300", "pamac-daemon")
	if !pacmanLockHolder(proc) {
		t.Fatal("pamac-daemon not seen")
	}
}

func TestParsePacmanRepo(t *testing.T) {
	r := parsePacmanRepo("core", "Usage = All\nSigLevel = PackageRequired\nSigLevel = PackageTrustedOnly\nSigLevel = DatabaseOptional\n"+
		"Server = https://a/core/x86_64\nServer = https://b/core/x86_64\n", "")
	if r.Type != "pacman" || r.URL != "https://a/core/x86_64" || r.Check != "global" || !r.Signed || !r.Enabled || r.File != pacmanConf {
		t.Fatalf("%+v", r)
	}
	global := "PackageRequired\nPackageTrustedOnly\nDatabaseOptional\nDatabaseTrustedOnly\n"
	for _, c := range []struct {
		conf, global string
		signed       bool
	}{
		{"SigLevel = PackageOptional\n", global, false},
		{"SigLevel = PackageNever\n", global, false},
		{"Usage = All\nServer = https://x/\n", global, true},                             // stock Arch: only [options] sets it
		{"Usage = All\nServer = https://x/\n", "", false},                                // nothing known
		{"SigLevel = PackageRequired\nSigLevel = PackageTrustAll\n", global, false},      // marginal and unknown keys
		{"SigLevel = Optional\n", global, false},                                         // plain flags cover packages
		{"SigLevel = DatabaseNever\n", global, true},                                     // database only: packages inherit
		{"SigLevel = PackageTrustAll\n", "Required\nTrustedOnly\n", false},               // trust overridden
		{"Usage = All\n", "PackageRequired\nPackageTrustAll\nDatabaseOptional\n", false}, // inherited TrustAll
	} {
		if r := parsePacmanRepo("x", c.conf, c.global); r.Signed != c.signed || (r.Check == "global") != c.signed {
			t.Errorf("%q %q: %+v", c.conf, c.global, r)
		}
	}
}

func TestFlatpakUnverified(t *testing.T) {
	conf := "[core]\nrepo_version=1\n\n[remote \"flathub\"]\nurl=https://dl.flathub.org/repo/\ngpg-verify=true\n\n" +
		"[remote \"open\"]\nurl=https://x/\ngpg-verify=false\n\n[remote \"off\"]\nurl=https://y/\ngpg-verify=false\nxa.disable=true\n"
	if got := flatpakUnverified(conf); !slices.Equal(got, []string{"open"}) {
		t.Fatal(got)
	}
}

func TestPamacAUR(t *testing.T) {
	conf := "## Allow Pamac to search and install packages from AUR:\nEnableAUR\n\nCheckAURUpdates\n#CheckAURVCSUpdates\n"
	locked := pamacAUR(conf, true)
	if strings.Contains(locked, "\nEnableAUR\n") || strings.Contains(locked, "\nCheckAURUpdates\n") || !strings.Contains(locked, "#CheckAURVCSUpdates\n") {
		t.Fatal(locked)
	}
	if pamacAUR(locked, true) != locked {
		t.Fatal("not idempotent")
	}
	if got := pamacAUR(locked, false); got != conf {
		t.Fatalf("not restored: %q", got)
	}
	// an admin's own commented AUR line stays commented when the lock goes
	if got := pamacAUR("#EnableAUR\n", false); got != "#EnableAUR\n" {
		t.Fatal(got)
	}
	if !strings.Contains(storeLockPkla(storeLockActions), "org.manjaro.pamac.commit") {
		t.Fatal("pkla misses pamac")
	}
}

func TestParseFlatpakPending(t *testing.T) {
	out := "Application ID\tVersion\tOrigin\norg.x.App\t2.0\tflathub\n"
	if l := parseFlatpakPending(out, nil); len(l) != 1 || l[0].Origin != "flathub" || l[0].Source != api.SourceFlatpak {
		t.Fatalf("%+v", l)
	}
	if l := parseFlatpakPending(out, &api.Account{Name: "alice"}); len(l) != 1 || l[0].Origin != "flathub (alice)" {
		t.Fatalf("%+v", l)
	}
}

func TestPacmanCachedVersion(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"firefox-130.0-1-x86_64.pkg.tar.zst", "firefox-131.0-1-x86_64.pkg.tar.zst", "firefox-131.0-1-x86_64.pkg.tar.zst.sig",
		"firefox-132.0-1-x86_64.pkg.tar.zst", "firefox-i18n-de-131.0-1-any.pkg.tar.zst"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmp := func(a, b string) int { return strings.Compare(a, b) } // enough for these versions
	got, err := pacmanCachedVersion(dir, "firefox", "", "132.0-1", cmp)
	if err != nil || filepath.Base(got) != "firefox-131.0-1-x86_64.pkg.tar.zst" {
		t.Fatal(got, err)
	}
	if got, err := pacmanCachedVersion(dir, "firefox", "130.0-1", "132.0-1", cmp); err != nil || filepath.Base(got) != "firefox-130.0-1-x86_64.pkg.tar.zst" {
		t.Fatal(got, err)
	}
	if _, err := pacmanCachedVersion(dir, "firefox", "", "130.0-1", cmp); err == nil {
		t.Fatal("found a version below the oldest")
	}
	if _, err := pacmanCachedVersion(dir, "firefox-i18n", "", "999", cmp); err == nil {
		t.Fatal("matched another package's file")
	}
}
