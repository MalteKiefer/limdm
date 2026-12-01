package agent

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestDpkgInstalled(t *testing.T) {
	for abbrev, want := range map[string]bool{"ii ": true, "hi ": true, "ri ": true, "rc ": false, "un ": false, "iU ": false, "": false} {
		if dpkgInstalled(abbrev) != want {
			t.Errorf("%q: want %v", abbrev, want)
		}
		if dpkgOnDisk(abbrev) != (want || abbrev == "iU ") {
			t.Errorf("%q on disk", abbrev)
		}
	}
}

func TestAptPartial(t *testing.T) {
	ppa := "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nGet:2 http://security.ubuntu.com/ubuntu noble-security InRelease [126 kB]\n" +
		"Err:3 https://ppa.launchpadcontent.net/x/y/ubuntu noble Release\n" +
		"E: The repository 'https://ppa.launchpadcontent.net/x/y/ubuntu noble Release' does not have a Release file.\n"
	if aptPartial(ppa) == "" {
		t.Fatal("one dead PPA blocks updates")
	}
	if aptPartial("Err:1 http://archive.ubuntu.com/ubuntu noble InRelease\nE: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/noble/InRelease  Could not resolve\n") != "" {
		t.Fatal("no list refreshed, still a warning")
	}
	if aptPartial("Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nE: Could not get lock /var/lib/apt/lists/lock\n") != "" {
		t.Fatal("lock error hidden")
	}
}

// A local IgnorePkg survives a declared hold and its removal.
func TestSyncINIListKeepsLocal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pacman.conf")
	if err := os.WriteFile(p, []byte("[options]\nIgnorePkg = linux nvidia-dkms\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	owned, err := syncINIList(p, "options", "IgnorePkg", " ", []string{"firefox", "linux"}, "")
	if b, _ := os.ReadFile(p); err != nil || owned != "firefox" || iniValue(string(b), "options", "IgnorePkg") != "linux nvidia-dkms firefox" {
		t.Fatalf("hold: %v %q\n%s", err, owned, b)
	}
	owned, err = syncINIList(p, "options", "IgnorePkg", " ", nil, owned)
	if b, _ := os.ReadFile(p); err != nil || owned != "" || iniValue(string(b), "options", "IgnorePkg") != "linux nvidia-dkms" {
		t.Fatalf("release: %v %q\n%s", err, owned, b)
	}
}

// Debian: a package held by hand before it was declared is not LiMDM's.
func TestApplyHoldsRecordsOwnOnly(t *testing.T) {
	fwStubs(t, `"apt-mark showhold") echo localpkg;;
"dpkg-query "*) printf 'ii ';;`, "apt-mark", "dpkg-query")
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), host: &host{family: "debian"}}
	if err := a.applyHolds([]string{"localpkg", "newpkg"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(a.state.Held, []string{"newpkg"}) {
		t.Fatalf("held %v", a.state.Held)
	}
}

// Selected updates go by name and version with every repository enabled.
func TestUpgradeSelectedAllRepos(t *testing.T) {
	calls := fwStubs(t, "", "dnf")
	h := &host{family: "fedora"}
	if _, err := h.upgradeSelected([]api.PendingUpdate{{Name: "glibc", Candidate: "2.40-9.fc41", Origin: "updates"}}); err != nil {
		t.Fatal(err)
	}
	if c := strings.TrimSpace(calls()); c != "dnf upgrade -y -q --refresh glibc-2.40-9.fc41" {
		t.Fatalf("call %q", c)
	}
}
