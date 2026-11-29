package agent

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Admins by primary group, by a granted %admin group and by sudoers user
// rules count, not only the supplementary members of sudo or wheel.
func TestSudoAdmins(t *testing.T) {
	passwd := "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\nbob:x:1001:27::/home/bob:/bin/bash\n" +
		"carl:x:1002:1002::/home/carl:/bin/bash\ndora:x:1003:1003::/home/dora:/bin/bash\neve:x:1004:1004::/home/eve:/bin/bash\n"
	group := "sudo:x:27:anna\nadmin:x:116:carl\nwheel:x:10:eve\n"
	sudoers := "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n# eve ALL=(ALL) ALL\ndora ALL=(ALL) ALL\n"
	got := sudoAdmins(passwd, group, sudoers, "sudo")
	slices.Sort(got)
	if want := []string{"anna", "bob", "carl", "dora"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v (wheel is not granted here)", got, want)
	}
}

// The main pwquality.conf is read last: the fix comments out its keys.
func TestCommentKeys(t *testing.T) {
	got := commentKeys("# minlen = 9\nminlen = 8\n enforce_for_root\nretry = 3\n", pwqualityKeys)
	if !strings.Contains(got, "# minlen = 8") || !strings.Contains(got, "#  enforce_for_root") || !strings.Contains(got, "\nretry = 3") ||
		!strings.HasPrefix(got, "# minlen = 9\n") {
		t.Fatal(got)
	}
	if commentKeys(got, pwqualityKeys) != got {
		t.Fatal("not idempotent")
	}
}

// Only the agent's locker command line counts for the limdm-idle-lock unit.
func TestSameArgs(t *testing.T) {
	argv := []string{"swayidle", "-w", "timeout", "300", "swaylock -f -c 000000"}
	if !sameArgs("/usr/bin/swayidle\x00-w\x00timeout\x00300\x00swaylock -f -c 000000\x00", argv) {
		t.Fatal("agent's locker not recognised")
	}
	for _, c := range []string{"/usr/bin/sleep\x00infinity\x00", "/usr/bin/swayidle\x00-w\x00", "/usr/bin/swayidle\x00-w\x00timeout\x0099999\x00swaylock -f -c 000000\x00"} {
		if sameArgs(c, argv) {
			t.Errorf("%q taken for the agent's locker", c)
		}
	}
}

// The PAM hook rejects what the password policy would reject before the
// SSO device flow starts.
func TestCheckLocalPasswordPolicy(t *testing.T) {
	old := pwPolicyOK
	defer func() { pwPolicyOK = old }()
	pwPolicyOK = func(pw string) bool { return pw != "correcthorsebatterystaple" }
	if err := checkLocalPassword("anna", "correcthorsebatterystaple"); !errors.Is(err, errPWPolicy) {
		t.Fatal(err)
	}
	if err := checkLocalPassword("anna", "Correct-Horse-7-Battery"); err != nil {
		t.Fatal(err)
	}
}
