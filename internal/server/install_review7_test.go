package server

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// installScripts are the generated /install.sh and scripts/install-agent.sh.
func installScripts(t *testing.T) map[string]string {
	t.Helper()
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ca: ca, cfg: Config{ReleaseRepo: "o/r", PublicURL: "https://mdm.test", AgentURL: "https://mdm.test:8444", ReleaseKey: strings.Repeat("ab", 32)}}
	w := httptest.NewRecorder()
	s.installScript(w, httptest.NewRequest("GET", "/install.sh", nil))
	agentScript, err := os.ReadFile("../../scripts/install-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"install.sh": w.Body.String(), "install-agent.sh": string(agentScript)}
}

// Both installers pick the package family from os-release like the agent:
// a Fedora with Fedora's own apt-get stays on dnf, openSUSE with dnf on
// zypper. The binaries present decide only on unknown systems.
func TestInstallScriptsFamilyFromOSRelease(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh missing")
	}
	cases := []struct {
		name, osRelease string
		bins            []string
		want            string
	}{
		{"fedora with apt", "NAME=Fedora\nID=fedora\n", []string{"apt-get", "dnf"}, "fedora"},
		{"rocky", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", []string{"dnf"}, "fedora"},
		{"tumbleweed with dnf", "ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n", []string{"dnf", "zypper"}, "suse"},
		{"ubuntu", "ID=ubuntu\nID_LIKE=debian\n", []string{"apt-get"}, "debian"},
		{"arch with dnf", "ID=arch\n", []string{"dnf", "pacman"}, "arch"},
		{"biglinux", "ID=biglinux\nID_LIKE=manjaro\n", []string{"pacman"}, "arch"},
		{"alpine", "ID=alpine\n", []string{"apk"}, "alpine"},
		{"void", "ID=\"void\"\n", []string{"xbps-install"}, "void"},
		{"unknown with zypper", "ID=foo\n", []string{"zypper"}, "suse"},
		{"unknown, nothing", "ID=foo\n", nil, ""},
		{"no os-release", "", []string{"dnf"}, "fedora"},
	}
	for name, script := range installScripts(t) {
		start := strings.Index(script, "os_family() {")
		if start < 0 {
			t.Fatalf("%s: os_family missing", name)
		}
		end := start + strings.Index(script[start:], "\n}\n") + 3
		for _, tc := range cases {
			dir := t.TempDir()
			osr := filepath.Join(dir, "os-release")
			if tc.osRelease != "" {
				if err := os.WriteFile(osr, []byte(tc.osRelease), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			bin := filepath.Join(dir, "bin")
			os.Mkdir(bin, 0o755)
			for _, b := range tc.bins {
				os.WriteFile(filepath.Join(bin, b), []byte("#!/bin/sh\n"), 0o700)
			}
			c := exec.Command(sh, "-c", "set -eu\n"+script[start:end]+"family=$(os_family \"$0\")\necho \"[$family]\"", osr)
			c.Env = []string{"PATH=" + bin}
			out, err := c.Output()
			if got := strings.TrimSpace(string(out)); err != nil || got != "["+tc.want+"]" {
				t.Errorf("%s, %s: %q %v", name, tc.name, got, err)
			}
		}
	}
}

// osquery is installed on its own and may fail: an unreachable osquery
// repository must not abort the agent installation. dnf installs no weak
// dependencies (the dnf4 stack on Fedora), and the openssl command is
// installed before the signature check needs it.
func TestInstallScriptsOsquerySeparate(t *testing.T) {
	for name, script := range installScripts(t) {
		if strings.Contains(script, `osquery "$`) {
			t.Errorf("%s installs osquery together with the agent package", name)
		}
		for _, want := range []string{
			`dnf install -y -q --setopt=install_weak_deps=False osquery || echo "osquery not installed, the agent retries it"`,
			`apt-get install -y -q osquery || echo "osquery not installed, the agent retries it"`,
			"repo_gpgcheck=0\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-limdm-osquery",
			"grep -rqs --exclude=limdm-osquery.repo pkg.osquerypackages.com /etc/yum.repos.d",
			`fedora) dnf install -y -q --setopt=install_weak_deps=False openssl ;;`,
			"[ ! -e /run/ostree-booted ]",
		} {
			if !strings.Contains(script, want) {
				t.Errorf("%s lacks %s", name, want)
			}
		}
		if i, j := strings.Index(script, "if ! command -v openssl"), strings.Index(script, "openssl_ok ||"); i < 0 || j < i {
			t.Errorf("%s: the openssl command is not installed before the check", name)
		}
	}
}
