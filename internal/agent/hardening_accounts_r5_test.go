package agent

import (
	"strings"
	"testing"
)

func TestSuRestricted(t *testing.T) {
	for in, want := range map[string]bool{
		"auth sufficient pam_rootok.so\nauth required pam_wheel.so use_uid group=sugroup\n": true,
		"auth requisite /usr/lib64/security/pam_wheel.so use_uid\n":                         true,
		"# auth required pam_wheel.so use_uid\nauth include common-auth\n":                  false,
		"auth required pam_wheel.so\n":                                                      false, // without use_uid
		"auth sufficient pam_wheel.so trust use_uid\n":                                      false,
	} {
		if got := suRestricted(in); got != want {
			t.Errorf("%q: %v", in, got)
		}
	}
}

func TestSharedRootGap(t *testing.T) {
	suse := map[string]string{"/usr/etc/sudoers": "Defaults targetpw\nALL ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n"}
	paths := []string{"/usr/etc/sudoers", "/etc/sudoers.d/x"}
	if g := sharedRootGap("$6$abc", paths, suse); !strings.Contains(g, "/usr/etc/sudoers") {
		t.Fatalf("suse: %q", g)
	}
	if g := sharedRootGap("!$6$abc", paths, suse); g != "" {
		t.Fatalf("locked root: %q", g)
	}
	// a later !targetpw makes it a rule for every user's own password, which
	// accounts.admins reports; the root password is no longer the key
	suse["/etc/sudoers.d/x"] = "Defaults !targetpw\n"
	if g := sharedRootGap("$6$abc", paths, suse); g != "" {
		t.Fatalf("!targetpw: %q", g)
	}
	if g := sharedRootGap("$6$abc", []string{"/etc/sudoers"}, map[string]string{"/etc/sudoers": "root ALL=(ALL) ALL\n%sudo ALL=(ALL) ALL\n"}); g != "" {
		t.Fatalf("debian: %q", g)
	}
}

func TestCryptoPolicySHA1Free(t *testing.T) {
	for p, want := range map[string]bool{"DEFAULT": false, "DEFAULT:NO-SHA1": false, "DEFAULT:NO-SHA1:NO-HMAC-SHA1": true, "FUTURE\n": true, "BSI": true,
		"LEGACY:AD-SUPPORT": false, "DEFAULT:OSPP:NO-SHA1": false, "DEFAULT:OSPP:NO-HMAC-SHA1:NO-SHA1": true} {
		if cryptoPolicySHA1Free(p) != want {
			t.Errorf("%q", p)
		}
	}
}

func TestSelinuxGaps(t *testing.T) {
	conf := "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n"
	cmd := "BOOT_IMAGE=/vmlinuz root=/dev/x security=selinux selinux=1"
	if g := selinuxGaps(conf, cmd, "400 local cil\n", true); len(g) != 0 {
		t.Fatal(g)
	}
	if g := selinuxGaps("SELINUX=permissive\nSELINUXTYPE=targeted\n", cmd, "", false); len(g) != 0 {
		t.Fatalf("permissive is enabled: %v", g)
	}
	if g := selinuxGaps("SELINUX=disabled\nSELINUXTYPE=targeted\n", cmd, "", false); len(g) != 1 {
		t.Fatal(g)
	}
	g := selinuxGaps("SELINUX=permissive\nSELINUXTYPE=minimum\n", cmd+" enforcing=0 selinux=0", "400 permissive_httpd_t cil\n", true)
	if want := []string{"SELINUX=permissive", "SELINUXTYPE=minimum", "selinux=0", "enforcing=0", "permissive domains: httpd_t"}; len(g) != len(want) {
		t.Fatal(g)
	} else {
		for i, w := range want {
			if !strings.Contains(g[i], w) {
				t.Errorf("%d: %q lacks %q", i, g[i], w)
			}
		}
	}
}

func TestVisudoProblems(t *testing.T) {
	tw := "/usr/etc/sudoers: bad permissions, should be mode 0440\n/etc/sudoers.d/50-x: parsed OK\n"
	if p, ran := visudoProblems(tw); len(p) != 0 || !ran {
		t.Fatalf("%v %v", p, ran)
	}
	bad := "/etc/sudoers.d/70-limdm-x:1:5: syntax error\nfoo ALL\n    ^\n"
	if p, _ := visudoProblems(bad); len(p) == 0 {
		t.Fatal("syntax error ignored")
	}
	if _, ran := visudoProblems(""); ran {
		t.Fatal("no output")
	}
}
