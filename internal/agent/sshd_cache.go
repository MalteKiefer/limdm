package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// sshdConfigFiles are the files that decide what sshd -T prints: the
// configuration (also openSUSE's /usr/etc vendor files), the system crypto
// policy (Fedora, RHEL), the host keys, the group database (Match Group)
// and the binary itself (an upgrade changes the defaults).
func sshdConfigFiles(bin string) []string {
	files := []string{bin, "/etc/ssh/sshd_config", "/usr/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/usr/etc/ssh/sshd_config.d",
		"/etc/crypto-policies/back-ends/opensshserver.config", "/etc/group"}
	for _, g := range []string{"/etc/ssh/sshd_config.d/*", "/usr/etc/ssh/sshd_config.d/*", "/etc/ssh/ssh_host_*_key"} {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	return files
}

// sshdStamp fingerprints sshdConfigFiles by name, size and modification time.
func sshdStamp(bin string) string {
	var b strings.Builder
	for _, f := range sshdConfigFiles(bin) {
		if st, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", f, st.Size(), st.ModTime().UnixNano())
		}
	}
	return b.String()
}

// sshdCacheTTL bounds how long a result stays without a change to the
// files above, for files an Include outside them pulls in.
const sshdCacheTTL = time.Hour

var sshdCache struct {
	sync.Mutex
	stamp string
	at    time.Time
	out   map[string]string // spec ("" for the global context) to sshd -T output
}

// sshdDumps returns the sshd -T output for each spec (a -C connection spec,
// "" for the global context). Results are kept while the configuration is
// unchanged, so the SSH checks and the firewall inventory share one run per
// spec instead of running sshd dozens of times per cycle. Specs sshd rejects
// (an old sshd without -C) are missing from the result; only a failing
// global evaluation is an error.
func sshdDumps(bin string, specs []string) (map[string]string, error) {
	sshdCache.Lock()
	defer sshdCache.Unlock()
	stamp := sshdStamp(bin)
	if stamp != sshdCache.stamp || time.Since(sshdCache.at) > sshdCacheTTL {
		sshdCache.stamp, sshdCache.at, sshdCache.out = stamp, time.Now(), map[string]string{}
	}
	res := map[string]string{}
	var extra []string
	cleanup, keyed := func() {}, false
	defer func() { cleanup() }()
	for _, spec := range specs {
		if out, ok := sshdCache.out[spec]; ok {
			res[spec] = out
			continue
		}
		if !keyed { // sshd -T needs a host key: a throwaway one where none exists yet
			_ = os.MkdirAll("/run/sshd", 0o755) //nolint:gosec // sshd privilege separation dir, missing with socket activation
			extra, cleanup = sshdHostKeyArgs()
			keyed = true
		}
		args := append([]string{"-T"}, extra...)
		if spec != "" {
			args = append(args, "-C", spec)
		}
		out, err := sh(bin, args...)
		if err != nil {
			if spec == "" {
				return nil, fmt.Errorf("sshd -T: %w", err)
			}
			continue
		}
		sshdCache.out[spec], res[spec] = out, out
	}
	return res, nil
}

var sshdMatchLine = regexp.MustCompile(`(?im)^\s*match\s`)

// sshdHasMatch reports whether the configuration may have Match blocks:
// a Match line in the known files, or an Include of a file elsewhere,
// which counts as possible. Without one, every connection gets the global
// values and the per user probes add nothing.
func sshdHasMatch(bin string) bool {
	for _, f := range sshdConfigFiles(bin)[1:] {
		if strings.HasPrefix(f, "/etc/ssh/ssh_host_") || f == "/etc/group" {
			continue
		}
		if sshdTextHasMatch(readFile(f)) {
			return true
		}
	}
	return false
}

// sshdTextHasMatch: a Match line, or an Include outside the drop-in
// directories, in one configuration file.
func sshdTextHasMatch(text string) bool {
	if sshdMatchLine.MatchString(text) {
		return true
	}
	for _, l := range strings.Split(text, "\n") {
		w := strings.Fields(l)
		if len(w) < 2 || !strings.EqualFold(w[0], "include") {
			continue
		}
		for _, p := range w[1:] {
			if !strings.HasPrefix(p, "/") { // relative to /etc/ssh
				p = "/etc/ssh/" + p
			}
			if !strings.HasPrefix(p, "/etc/ssh/sshd_config.d/") && !strings.HasPrefix(p, "/usr/etc/ssh/sshd_config.d/") {
				return true
			}
		}
	}
	return false
}
