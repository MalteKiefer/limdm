package agent

import (
	"path/filepath"
	"slices"
	"strings"
)

// sudo-rs (the default sudo of Ubuntu 25.10 and later) reads /etc/sudoers-rs
// instead of /etc/sudoers when that file exists, and logs through syslog
// only: it rejects the logfile and loglinelen settings.

const sudoersRS = "/etc/sudoers-rs"

// sudoIsRS reports whether the sudo command is sudo-rs.
func sudoIsRS() bool {
	if !hasCmd("sudo") {
		return false
	}
	out, _ := sh("sudo", "--version")
	return strings.HasPrefix(strings.TrimSpace(out), "sudo-rs")
}

// sudoersClassicMain is the main file of the classic sudo (openSUSE may
// keep it in /usr/etc).
func sudoersClassicMain() string {
	if !exists("/etc/sudoers") && exists("/usr/etc/sudoers") {
		return "/usr/etc/sudoers"
	}
	return "/etc/sudoers"
}

// sudoersMains are the main files any installed sudo implementation may
// read: /etc/sudoers for sudo (or sudo.ws next to sudo-rs) and
// /etc/sudoers-rs for sudo-rs when it exists.
func sudoersMains() []string {
	m := []string{sudoersClassicMain()}
	if exists(sudoersRS) {
		m = append(m, sudoersRS)
	}
	return m
}

// sudoersMain is the main file the sudo command reads.
func sudoersMain() string {
	if exists(sudoersRS) && sudoIsRS() {
		return sudoersRS
	}
	return sudoersClassicMain()
}

// sudoersWalk lists the given files and everything they include, the way
// sudo reads them.
func sudoersWalk(roots ...string) []string {
	var out []string
	var walk func(f string, depth int)
	walk = func(f string, depth int) {
		if depth > 8 || slices.Contains(out, f) || !exists(f) {
			return
		}
		out = append(out, f)
		files, dirs := sudoersIncludes(readFile(f), f)
		for _, d := range dirs {
			m, _ := filepath.Glob(filepath.Join(d, "*"))
			for _, g := range m {
				// sudo skips names with a dot or ending in ~
				if b := filepath.Base(g); !strings.Contains(b, ".") && !strings.HasSuffix(b, "~") {
					files = append(files, g)
				}
			}
		}
		for _, inc := range files {
			walk(inc, depth+1)
		}
	}
	for _, r := range roots {
		walk(r, 0)
	}
	return out
}

// sudoersIncludesDir reports whether a sudoers file, directly or through
// its includes, reads dir.
func sudoersIncludesDir(root, dir string) bool {
	for _, f := range sudoersWalk(root) {
		if _, dirs := sudoersIncludes(readFile(f), f); slices.Contains(dirs, dir) {
			return true
		}
	}
	return false
}

// sudoersRSGap: an /etc/sudoers-rs without /etc/sudoers.d drops the rules
// and compliance defaults LiMDM writes there for sudo-rs.
func sudoersRSGap() string {
	if !exists(sudoersRS) || sudoersIncludesDir(sudoersRS, "/etc/sudoers.d") {
		return ""
	}
	return sudoersRS + " replaces /etc/sudoers for sudo-rs and does not include /etc/sudoers.d"
}

// sudoersText concatenates the content of sudoers files.
func sudoersText(files []string) string {
	var b strings.Builder
	for _, f := range files {
		b.WriteString(readFile(f))
		b.WriteString("\n")
	}
	return b.String()
}
