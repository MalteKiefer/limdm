package agent

import (
	"errors"
	"strings"
)

// openSUSE (Tumbleweed, Leap 16, SLE 16) ships the SSH main files in
// /usr/etc/ssh; /etc/ssh holds only local drop ins, which the vendor files
// include before their own ones.
var (
	sshdMainPaths      = []string{"/etc/ssh/sshd_config", "/usr/etc/ssh/sshd_config"}
	sshClientMainPaths = []string{"/etc/ssh/ssh_config", "/usr/etc/ssh/ssh_config"}
)

// sshMainFile is the first existing main file, the /etc one when none exists.
func sshMainFile(paths []string) string {
	for _, p := range paths {
		if exists(p) {
			return p
		}
	}
	return paths[0]
}

func sshdMainConfig() string      { return sshMainFile(sshdMainPaths) }
func sshClientMainConfig() string { return sshMainFile(sshClientMainPaths) }

// includesDropins reports whether conf has an active Include of
// /etc/ssh/<dir>/*.conf (absolute, or relative to /etc/ssh). A comment, or
// only the vendor /usr/etc/ssh/<dir> include, does not count.
func includesDropins(conf, dir string) bool {
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || !strings.EqualFold(f[0], "include") {
			continue
		}
		for _, p := range f[1:] {
			if p == "/etc/ssh/"+dir+"/*.conf" || p == dir+"/*.conf" {
				return true
			}
		}
	}
	return false
}

// sshdDropinsActive errors when sshd never reads /etc/ssh/sshd_config.d.
func sshdDropinsActive() error {
	main := sshdMainConfig()
	if !includesDropins(readFile(main), "sshd_config.d") {
		return errors.New(main + " does not include /etc/ssh/sshd_config.d")
	}
	return nil
}
