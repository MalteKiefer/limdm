package agent

import (
	"fmt"
	"os"
	"strings"

	"github.com/maltekiefer/limdm/internal/api"
)

// openSUSE (and other chrony setups without Debian's sources.d) read
// configuration snippets through confdir /etc/chrony.d; the main file is
// /etc/chrony.conf, or the vendor /usr/etc/chrony.conf.
var (
	chronyMainPaths = []string{"/etc/chrony.conf", "/usr/etc/chrony.conf"}
	chronyConfd     = "/etc/chrony.d/limdm.conf"
)

// chronyServers renders the declared servers. prefer: chrony selects these
// over DHCP and distribution sources; nts keeps the time authenticated like
// Ubuntu's pools it replaces.
func chronyServers(n *api.NTP) string {
	var b strings.Builder
	b.WriteString(managedHeader)
	opts := "iburst prefer"
	if n.NTS {
		opts = "iburst nts prefer"
	}
	for _, s := range n.Servers {
		fmt.Fprintf(&b, "server %s %s\n", s, opts)
	}
	return b.String()
}

// confdirHasChronyD: a confdir or include line of a chrony.conf names /etc/chrony.d.
func confdirHasChronyD(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "confdir" && f[0] != "include" {
			continue
		}
		for _, p := range f[1:] {
			if p == "/etc/chrony.d" || strings.HasPrefix(p, "/etc/chrony.d/") {
				return true
			}
		}
	}
	return false
}

// chronyReadsConfd: chronyd runs and its main file reads /etc/chrony.d.
func chronyReadsConfd() bool {
	if !unitActive("chronyd") {
		return false
	}
	for _, p := range chronyMainPaths {
		if exists(p) {
			return confdirHasChronyD(readFile(p))
		}
	}
	return false
}

// applyChronyConfd writes (n nil: removes) the /etc/chrony.d snippet. chronyc
// reload sources rereads sourcedir only, so chronyd restarts on a change.
// The distribution pool stays: the declared servers are preferred.
func applyChronyConfd(n *api.NTP) error {
	content := ""
	if n != nil {
		content = chronyServers(n)
	}
	changed, err := writeOrRemove(chronyConfd, content, 0o644)
	if err != nil || !changed {
		return err
	}
	return svc("try-restart", "chronyd")
}

// chronyInclude makes a stock chrony.conf read /etc/chrony.d: include
// (not confdir) also works on chrony 3, and a pattern without matches is no
// error.
const chronyInclude = "# LiMDM: declared time servers\ninclude /etc/chrony.d/*.conf\n"

// withChronyInclude is conf with chronyInclude appended, "" when it
// already reads /etc/chrony.d.
func withChronyInclude(conf string) string {
	if confdirHasChronyD(conf) {
		return ""
	}
	if conf != "" && !strings.HasSuffix(conf, "\n") {
		conf += "\n"
	}
	return conf + chronyInclude
}

// applyChronyInclude serves a running chronyd whose /etc/chrony.conf reads
// neither sources.d nor /etc/chrony.d (Void, Arch and Fedora stock files):
// it writes the snippet, adds the include once and restarts chronyd.
func applyChronyInclude(n *api.NTP) error {
	const main = "/etc/chrony.conf"
	st, err := os.Stat(main)
	if err != nil {
		return err
	}
	conf := withChronyInclude(readFile(main))
	if conf == "" {
		return applyChronyConfd(n)
	}
	if _, err := writeIfChanged(chronyConfd, chronyServers(n), 0o644); err != nil {
		return err
	}
	if _, err := writeIfChanged(main, conf, st.Mode().Perm()); err != nil {
		return err
	}
	return svc("restart", "chronyd")
}
