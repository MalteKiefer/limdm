package agent

import "testing"

// root and unknown uids get no direct identity: runuser stays their path.
func TestSessionCred(t *testing.T) {
	for _, uid := range []string{"0", "x", "4294967299"} {
		if c, _ := sessionCred(uid); c != nil {
			t.Errorf("%s: %+v", uid, c)
		}
	}
}
