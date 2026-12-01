package agent

import "testing"

func TestSSHDTextHasMatch(t *testing.T) {
	for text, want := range map[string]bool{
		"":                                     false,
		"PermitRootLogin no\n# Match User x\n": false,
		"Include /etc/ssh/sshd_config.d/*.conf\nInclude /usr/etc/ssh/sshd_config.d/*.conf\n": false,
		"Include sshd_config.d/*.conf\n":           false,
		"Match User backup\n  X11Forwarding yes\n": true,
		"\tmatch address 10.0.0.0/8\n":             true,
		"Include /etc/ssh/extra.conf\n":            true,
		"Include\t/opt/ssh/*.conf\n":               true,
	} {
		if got := sshdTextHasMatch(text); got != want {
			t.Errorf("%q: got %v", text, got)
		}
	}
}
