package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// The agent update never upgrades the whole system: on pacman a failed -U
// stays failed until the patch run in its window synced the system.
func TestLocalInstallNoSystemUpgrade(t *testing.T) {
	for _, family := range []string{"debian", "fedora", "suse", "arch", "alpine", "void"} {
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

// On Void the release package goes through a temporary local repository
// under its canonical xbps name, and exactly that pkgver is installed.
func TestLocalInstallVoid(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh missing")
	}
	for file, want := range map[string]string{
		"limdm-agent_0.36.0_linux_amd64.xbps":                  "limdm-agent-0.36.0_1",
		"limdm-agent_0.36.0-rc.1_linux_arm64-musl.xbps":        "limdm-agent-0.36.0.rc.1_1",
		"limdm-agent_0.36.0_linux_amd64.rpm":                   "",
		"limdm-agent_0.36.0_linux_amd64-musl.xbps.bak":         "",
		"other_0.36.0_linux_amd64.xbps":                        "",
		"limdm-agent_0.36.0_linux_amd64-musl.xbps":             "limdm-agent-0.36.0_1",
		"/var/lib/limdm/update/limdm-agent_1_linux_arm64.xbps": "limdm-agent-1_1",
	} {
		if got := xbpsPkgver(file); got != want {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
	if a := (&host{family: "alpine"}).packageArch(); a != runtime.GOARCH {
		t.Errorf("alpine arch %s", a)
	}
	for _, arch := range []string{"amd64", "arm64-musl"} {
		if f := api.PackageName("1.0.0", arch, packageFormat("void")); !api.PackageRe.MatchString(f) || !strings.HasSuffix(f, ".xbps") {
			t.Errorf("void: %s", f)
		}
	}

	// recorded calls of fake xbps tools
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	log := filepath.Join(dir, "log")
	os.Mkdir(bin, 0o700)
	fakes := map[string]string{
		"xbps-uhelper": `echo x86_64-musl`,
		"xbps-rindex":  `echo "rindex $*" >> "$LOG"; test -f "$2"`,
		"xbps-install": `echo "install $1 $2 $3 $5" >> "$LOG"; ls "$4" >> "$LOG"; exit "$RC"`,
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pkg := filepath.Join(dir, "limdm-agent_0.36.0-rc.1_linux_amd64-musl.xbps")
	os.WriteFile(pkg, []byte("pkg"), 0o600)
	for _, rc := range []string{"0", "3"} {
		os.Remove(log)
		cmd := localInstall("void", pkg)
		c := exec.Command(sh, cmd[1:]...)
		c.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "LOG=" + log, "RC=" + rc, "TMPDIR=" + dir}
		out, err := c.CombinedOutput()
		if (err == nil) != (rc == "0") {
			t.Fatalf("rc %s: %v %s", rc, err, out)
		}
		got, _ := os.ReadFile(log)
		lines := strings.Split(strings.TrimSpace(string(got)), "\n")
		// xbps itself first: xbps refuses installs while a newer xbps is indexed
		if cmd[0] != "sh" || len(lines) != 4 || strings.TrimSpace(lines[0]) != "install -yu xbps" || !strings.HasSuffix(lines[1], "/limdm-agent-0.36.0.rc.1_1.x86_64-musl.xbps") ||
			lines[2] != "install -y -f -R limdm-agent-0.36.0.rc.1_1" || lines[3] != "limdm-agent-0.36.0.rc.1_1.x86_64-musl.xbps" {
			t.Fatalf("rc %s: %q", rc, lines)
		}
		// the temporary repository is gone, the downloaded package stays
		if left, _ := filepath.Glob(filepath.Join(dir, "tmp.*")); len(left) > 0 || !exists(pkg) {
			t.Fatalf("left behind: %v", left)
		}
	}
	// a file that is no agent release package is refused before xbps runs
	cmd := localInstall("void", filepath.Join(dir, "other.xbps"))
	c := exec.Command(sh, cmd[1:]...)
	c.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "LOG=" + log}
	if err := c.Run(); err == nil {
		t.Fatal("an unknown package was installed")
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
