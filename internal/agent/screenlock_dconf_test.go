package agent

import "testing"

// A user can drop the dconf locks with DCONF_PROFILE; the default profile is fine.
func TestDconfProfile(t *testing.T) {
	if environDconfProfile([]byte("HOME=/home/a\x00DCONF_PROFILE=/tmp/p\x00")) != "/tmp/p" || environDconfProfile([]byte("HOME=/home/a\x00")) != "" {
		t.Error("environDconfProfile")
	}
	for content, want := range map[string]bool{
		"DCONF_PROFILE=/home/a/p\n":          true,
		"export DCONF_PROFILE='mine'\n":      true,
		"DCONF_PROFILE DEFAULT=/home/a/p\n":  true,
		"DCONF_PROFILE=user\n":               false,
		"# DCONF_PROFILE=x\nPATH=/usr/bin\n": false,
		"":                                   false,
	} {
		if setsDconfProfile(content) != want {
			t.Errorf("%q: want %v", content, want)
		}
	}
}
