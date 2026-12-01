package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// The agent update never upgrades the whole system: on pacman a failed -U
// stays failed until the patch run in its window synced the system.
func TestLocalInstallNoSystemUpgrade(t *testing.T) {
	for _, family := range []string{"debian", "fedora", "suse", "arch", "alpine"} {
		cmd := strings.Join(localInstall(family, "/var/lib/limdm/updates/p"), " ")
		if strings.Contains(cmd, "-Syu") || strings.Contains(cmd, "-Sy ") || !strings.Contains(cmd, "/var/lib/limdm/updates/p") {
			t.Errorf("%s: %s", family, cmd)
		}
	}
	// a new Recommends must not change PAM or the firewall during the update
	if cmd := strings.Join(localInstall("debian", "p"), " "); !strings.Contains(cmd, "--no-install-recommends") {
		t.Errorf("debian: %s", cmd)
	}
}

// The token file must be root's own (here: the test user's) regular file;
// a readable one is tightened to 0600.
func TestSecureEnrollFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "enroll.conf")
	if err := os.WriteFile(f, []byte("token = x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := secureEnrollFile(f, uint32(os.Getuid())+1); err == nil {
		t.Fatal("a file of another owner was accepted")
	}
	if err := secureEnrollFile(f, uint32(os.Getuid())); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(f); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", st.Mode().Perm())
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(f, link); err != nil {
		t.Fatal(err)
	}
	if err := secureEnrollFile(link, uint32(os.Getuid())); err == nil {
		t.Fatal("a symlink was accepted")
	}
}

func TestUpdateRefusedWithoutReleaseKey(t *testing.T) {
	old := UpdatePubKey
	t.Cleanup(func() { UpdatePubKey = old })
	UpdatePubKey = ""
	a := &Agent{host: &host{family: "debian"}}
	err := a.installUpdate(context.Background(), api.AgentUpdate{Version: "999.0.0", Sums: "x  limdm-agent_999.0.0_amd64.deb\n"})
	if err == nil || !strings.Contains(err.Error(), "release signing key") {
		t.Fatalf("an agent without UpdatePubKey must refuse self updates, got %v", err)
	}
}
