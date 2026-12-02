package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// A dnf repository for osquery set up by someone else (osquery's own
// osquery-s3-rpm-repo, Fleet) is found; LiMDM's own file, comments and
// switched off sections do not count.
func TestRpmHasOsquerySource(t *testing.T) {
	const url = "baseurl=https://pkg.osquerypackages.com/rpm/$basearch/\n"
	for name, tc := range map[string]struct {
		file, body string
		want       bool
	}{
		"none":      {"fedora.repo", "[fedora]\nmetalink=https://mirrors.fedoraproject.org/metalink\n", false},
		"own":       {"limdm-osquery.repo", "[limdm-osquery]\n" + url, false},
		"upstream":  {"osquery-s3-rpm.repo", "[osquery-s3-rpm-repo]\nname=osquery\n" + url + "enabled=1\n", true},
		"disabled":  {"osquery.repo", "[osquery]\n" + url + "enabled=0\n\n[other]\nbaseurl=https://x\n", false},
		"commented": {"osquery.repo", "[osquery]\n#" + url, false},
		"backup":    {"osquery.repo.rpmsave", "[osquery]\n" + url, false},
		"second":    {"misc.repo", "[a]\nbaseurl=https://x\nenabled=1\n[osquery]\n" + url, true},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := rpmHasOsquerySource(dir); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// The dnf self update installs no new weak dependencies, as apt and zypper.
func TestLocalInstallDnfNoWeakDeps(t *testing.T) {
	cmd := strings.Join(localInstall("fedora", "p"), " ")
	if strings.Count(cmd, "$o") != 3 || !strings.Contains(cmd, "o=--setopt=install_weak_deps=False;") {
		t.Errorf("fedora: %s", cmd)
	}
}

// Image based systems refuse the dnf self update and patch run with a clear
// error, once per offered version.
func TestOstreeRefusesUpdates(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ostree-booted")
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	old, oldKey := ostreeMarker, UpdatePubKey
	t.Cleanup(func() { ostreeMarker, UpdatePubKey = old, oldKey })
	ostreeMarker = marker
	UpdatePubKey = hex.EncodeToString(pub)
	if !errors.Is(errOstree, errUnsupported) {
		t.Fatal("errOstree must be unsupported")
	}
	h := &host{family: "fedora"}
	if _, err := h.installSource(api.UpdateRule{Source: api.SourceOSAll}, false); !errors.Is(err, errOstree) {
		t.Errorf("patch run: %v", err)
	}
	a := &Agent{host: h}
	sums := "x  limdm-agent_999.0.0_linux_amd64.rpm\n"
	err = a.installUpdate(context.Background(), api.AgentUpdate{Version: "999.0.0", Sums: sums, SumsSig: api.SignSums(priv, sums)})
	if !errors.Is(err, errOstree) || a.failedUpdate != "999.0.0" {
		t.Errorf("self update: %v, failed %q", err, a.failedUpdate)
	}
}
