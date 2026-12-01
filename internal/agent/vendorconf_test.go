package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeConf(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVendorConf(t *testing.T) {
	root := t.TempDir()
	old := confRoot
	confRoot = root
	t.Cleanup(func() { confRoot = old })
	writeConf(t, root, map[string]string{
		"/usr/etc/login.defs":          "UMASK 022\nPASS_MAX_DAYS 99999\n",
		"/usr/etc/login.defs.d/a.defs": "PASS_MIN_DAYS 0\n",
		"/usr/etc/login.defs.d/b.defs": "PASS_MIN_DAYS 3\n",
		"/etc/login.defs.d/b.defs":     "PASS_MIN_DAYS 1\n", // hides the vendor b.defs
		"/etc/login.defs.d/c.txt":      "PASS_MIN_DAYS 9\n", // wrong suffix
	})
	defs, files := loginDefsMerged()
	want := []string{root + "/usr/etc/login.defs", root + "/usr/etc/login.defs.d/a.defs", root + "/etc/login.defs.d/b.defs"}
	if !slices.Equal(files, want) || defs["UMASK"] != "022" || defs["PASS_MIN_DAYS"] != "1" {
		t.Fatalf("%v %v", files, defs)
	}
	// an admin /etc/login.defs replaces the vendor file
	writeConf(t, root, map[string]string{"/etc/login.defs": "UMASK 027\n"})
	if defs, files = loginDefsMerged(); files[0] != root+"/etc/login.defs" || defs["UMASK"] != "027" || defs["PASS_MAX_DAYS"] != "" {
		t.Fatalf("%v %v", files, defs)
	}
}

func TestZyppDefaults(t *testing.T) {
	checks := func(d rpmDefaults, repo string) (c []string) {
		for _, r := range parseYumRepo(repo, "f.repo", d) {
			c = append(c, r.Check)
		}
		return c
	}
	repos := "[plain]\nbaseurl=https://a/\n[off]\ngpgcheck=0\n[nopkg]\npkg_gpgcheck=0\n[on]\ngpgcheck=1\n"
	for _, tc := range []struct {
		name, conf string
		want       []string
	}{
		{"vendor default", "", []string{"global", "none", "metadata", "global"}},
		{"global off", "[main]\ngpgcheck = off\n", []string{"none", "none", "none", "global"}},
		{"pkg off globally", "[main]\npkg_gpgcheck = off\n", []string{"metadata", "none", "metadata", "metadata"}},
		{"other section", "[other]\ngpgcheck = off\n", []string{"global", "none", "metadata", "global"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			old := confRoot
			confRoot = root
			t.Cleanup(func() { confRoot = old })
			writeConf(t, root, map[string]string{"/usr/etc/zypp/zypp.conf": "[main]\n# gpgcheck = off\n"})
			if tc.conf != "" {
				writeConf(t, root, map[string]string{"/etc/zypp/zypp.conf.d/99-x.conf": tc.conf})
			}
			if c := checks(zyppDefaults(), repos); !slices.Equal(c, tc.want) {
				t.Fatalf("%v", c)
			}
		})
	}
	// Signed follows the effective value, not only an explicit gpgcheck=1
	if r := parseYumRepo("[a]\nbaseurl=https://a/\n", "f.repo", rpmDefaults{gpg: "1", zypp: true}); !r[0].Signed {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(checks(rpmDefaults{}, "[a]\npkg_gpgcheck=1\n")[0], "global") {
		t.Fatal("dnf5 pkg_gpgcheck")
	}
}
