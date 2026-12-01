package agent

import "testing"

func TestMarkSudoAdmins(t *testing.T) {
	passwd := "root:x:0:0::/root:/bin/bash\np37:x:1000:1000::/home/p37:/bin/bash\nanna:x:1001:1001::/home/anna:/bin/bash\ndock:x:1002:1002::/home/dock:/bin/bash\njdoe:*:70001:70001::/home/jdoe:/bin/bash\n"
	group := "wheel:x:495:\np37:x:1000:\n"
	sudoers := "Defaults targetpw\nALL ALL=(ALL) ALL\nroot ALL=(ALL) ALL\np37 ALL=(ALL:ALL) NOPASSWD: ALL\n# jdoe ALL=(ALL) ALL\n"
	users, _ := parseAccounts(passwd, group, passwd, group)
	markSudoAdmins(users, passwd, group, sudoers, func(n string) bool { return n == "dock" || n == "jdoe" })
	want := map[string]bool{"root": true, "p37": true, "anna": false, "dock": true, "jdoe": true}
	for _, u := range users {
		if u.Admin != want[u.Name] {
			t.Errorf("%s: admin %v", u.Name, u.Admin)
		}
	}
}

func TestSRPMName(t *testing.T) {
	for in, want := range map[string]string{"openssl-3-3.5.3-11.1.src.rpm": "openssl-3", "bash-5.2.37-1.fc41.src.rpm": "bash",
		"x-1-2.nosrc.rpm": "x", "(none)": "", "": "", "broken.src.rpm": ""} {
		if got := srpmName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSnapshotMount(t *testing.T) {
	for target, want := range map[string]bool{"/.snapshots": true, "/home/.snapshots": true, "/.snapshots/1/snapshot": true, "/": false, "/snapshots": false, "/var": false} {
		if snapshotMount(target) != want {
			t.Errorf("%s: want %v", target, want)
		}
	}
}
