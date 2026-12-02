package agent

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func dnfChecks(t *testing.T, files map[string]string) map[string]string {
	t.Helper()
	root := t.TempDir()
	old := confRoot
	confRoot = root
	t.Cleanup(func() { confRoot = old })
	writeConf(t, root, files)
	got := map[string]string{}
	for _, r := range dnfRepos() {
		c := r.Check
		if !r.Enabled {
			c = "off"
		}
		got[r.Name] = c
	}
	return got
}

// Fedora 45: vendor repositories in /usr/share/dnf5/repos.d, [main] from
// the libdnf5 drop-ins, repos.override.d applied last.
func TestDnfRepos(t *testing.T) {
	base := map[string]string{
		"/usr/share/dnf5/libdnf.conf.d/20-fedora-defaults.conf": "[main]\npkg_gpgcheck=True\n",
		"/etc/dnf/dnf.conf":                    "[main]\n",
		"/usr/share/dnf5/repos.d/fedora.repo":  "[fedora]\nmetalink=https://m/\nenabled=1\n[fedora-debug]\nenabled=0\n",
		"/usr/share/dnf5/repos.d/chrome.repo":  "[google-chrome]\nbaseurl=https://g/\nenabled=1\ngpgcheck=0\n",
		"/etc/yum.repos.d/limdm-osquery.repo":  "[limdm-osquery]\nbaseurl=https://o/\ngpgcheck=1\n",
		"/etc/yum.repos.d/zz-nocheck.repo":     "[third]\nbaseurl=https://t/\n",
		"/usr/share/dnf5/repos.d/dup.repo":     "[limdm-osquery]\nbaseurl=https://x/\ngpgcheck=0\n", // first definition wins
		"/usr/share/dnf5/repos.d/ignored.conf": "[nope]\n",
	}
	want := map[string]string{"fedora": "global", "fedora-debug": "off", "google-chrome": "none", "limdm-osquery": "global", "third": "global"}
	if got := dnfChecks(t, base); !mapsEqual(got, want) {
		t.Fatalf("vendor: %v", got)
	}
	for _, tc := range []struct {
		name  string
		extra map[string]string
		want  map[string]string
	}{
		{"override all off", map[string]string{"/etc/dnf/repos.override.d/99-config-manager.repo": "[*]\npkg_gpgcheck=0\n"},
			map[string]string{"fedora": "none", "fedora-debug": "off", "google-chrome": "none", "limdm-osquery": "none", "third": "none"}},
		{"override glob", map[string]string{"/etc/dnf/repos.override.d/50-x.repo": "[fed*]\ngpgcheck=0\n[google-chrome]\nenabled=0\n"},
			map[string]string{"fedora": "none", "fedora-debug": "off", "google-chrome": "off", "limdm-osquery": "global", "third": "global"}},
		{"admin drop-in off", map[string]string{"/etc/dnf/libdnf5.conf.d/20-fedora-defaults.conf": "[main]\nrepo_gpgcheck=1\n"},
			map[string]string{"fedora": "metadata", "fedora-debug": "off", "google-chrome": "metadata", "limdm-osquery": "global", "third": "metadata"}},
		{"dnf.conf last", map[string]string{"/etc/dnf/dnf.conf": "[main]\ngpgcheck=0\n"},
			map[string]string{"fedora": "none", "fedora-debug": "off", "google-chrome": "none", "limdm-osquery": "global", "third": "none"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{}
			for k, v := range base {
				files[k] = v
			}
			for k, v := range tc.extra {
				files[k] = v
			}
			if got := dnfChecks(t, files); !mapsEqual(got, tc.want) {
				t.Fatalf("%v", got)
			}
		})
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// A vendor repository file is switched off through an override that
// names its sections; dnfRepos sees them off.
func TestDnfOverrideDisable(t *testing.T) {
	src := "[fedora-cisco-openh264]\nmetalink=https://m/\nenabled=1\n[fedora-cisco-openh264-debuginfo]\nenabled=0\n"
	o := disableRepoContent("fedora-cisco-openh264.repo", dnfOverrideSource(src))
	if !strings.HasPrefix(o, disabledMark) || strings.Count(o, "enabled=0") != 2 || strings.Contains(o, "metalink") {
		t.Fatalf("%q", o)
	}
	got := dnfChecks(t, map[string]string{
		"/usr/share/dnf5/repos.d/fedora-cisco-openh264.repo":              src,
		dnfOverridePath("fedora-cisco-openh264.repo"):                     o,
		"/etc/dnf/repos.override.d/99-config-manager.repo":                "[*]\nenabled=1\n", // sorts before limdm-disabled-
		"/usr/share/dnf5/libdnf.conf.d/20-fedora-defaults.conf":           "[main]\npkg_gpgcheck=True\n",
		"/usr/share/dnf5/repos.d/fedora-cisco-openh264.repo.rpmsave.repo": "",
	})
	if got["fedora-cisco-openh264"] != "off" || got["fedora-cisco-openh264-debuginfo"] != "off" {
		t.Fatalf("%v", got)
	}
}

func TestLockFailureDnf(t *testing.T) {
	for _, d := range []string{"Transaction failed: Rpm transaction failed.: exit status 1", "Failed to obtain rpm transaction lock. Another transaction is in progress."} {
		if !lockFailure(d) {
			t.Errorf("%q", d)
		}
	}
	if lockFailure("No match for argument: foo") {
		t.Error("no lock")
	}
}

// One empty pending list does not restart the security age clock.
func TestSecuritySinceDebounce(t *testing.T) {
	a := &Agent{}
	t0 := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	a.securitySince(1, t0)
	a.securitySince(0, t0.Add(time.Hour)) // a lagging mirror
	if got := a.securitySince(1, t0.Add(2*time.Hour)); !got.Equal(t0) {
		t.Fatalf("flap reset the clock: %v", got)
	}
	a.securitySince(0, t0.Add(3*time.Hour))
	if got := a.securitySince(0, t0.Add(6*time.Hour)); !got.IsZero() {
		t.Fatalf("lasting empty list kept the clock: %v", got)
	}
	// an update run of the agent resets at once
	a.securitySince(1, t0.Add(7*time.Hour))
	a.state.LastUpdateRun = t0.Add(8 * time.Hour)
	if got := a.securitySince(0, t0.Add(8*time.Hour)); !got.IsZero() {
		t.Fatalf("update run kept the clock: %v", got)
	}
}

func TestParseVersionlock(t *testing.T) {
	toml := "version = \"1.0\"\n# keep bash\n[[packages]]\nname = \"bash\" # comment\n[[packages.conditions]]\nkey = \"evr\"\nvalue = \"0:5.2\"\n[[packages]]\nname = \"libgsf\"\n[[packages]]\nname = \"bash\"\n"
	if got := parseVersionlock(toml); !slices.Equal(got, []string{"bash", "libgsf"}) {
		t.Fatalf("%v", got)
	}
}

// dnf5daemon (GNOME Software on Fedora 45) is locked by prefix; an update
// rule alone denies only the update actions.
func TestStoreLockDnf5AndUpdates(t *testing.T) {
	r := storeLockRule(storeLockSet(true, false, false))
	for _, id := range []string{"org.rpm.dnf.v0.rpm.execute_trusted_transaction", "org.rpm.dnf.v0.*", "org.fedoraproject.thirdparty.run"} {
		if !strings.Contains(r, `"`+id+`"`) {
			t.Errorf("%s not locked", id)
		}
	}
	if !strings.Contains(r, `d.slice(-1) == "*"`) {
		t.Fatal(r)
	}
	u := storeLockSet(false, true, true)
	if !slices.Contains(u, "org.freedesktop.packagekit.trigger-offline-update") || !slices.Contains(u, "org.freedesktop.Flatpak.app-update") || slices.Contains(u, "org.freedesktop.packagekit.package-install") {
		t.Fatalf("%v", u)
	}
	if len(storeLockSet(false, false, false)) != 0 {
		t.Fatal("nothing declared, nothing denied")
	}
}

func TestFlatpakOrigins(t *testing.T) {
	m := flatpakOrigins("app/org.gnome.Calculator/x86_64/stable\tfedora\nruntime/org.fedoraproject.Platform/x86_64/f45\tfedora\napp/a/x86_64/stable\tflathub\n\n")
	if len(m["fedora"]) != 2 || len(m["flathub"]) != 1 {
		t.Fatalf("%v", m)
	}
}
