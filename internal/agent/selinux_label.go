package agent

import (
	"path/filepath"
	"strings"
	"time"
)

// missingDirs lists dir and its missing parents, the ones mkdirReadable
// creates.
func missingDirs(dir string) []string {
	var out []string
	for d := dir; d != "/" && d != "." && !exists(d); d = filepath.Dir(d) {
		out = append(out, d)
	}
	return out
}

// etcRelabelArgs are the restorecon arguments for paths: only the ones
// under /etc that exist.
func etcRelabelArgs(paths []string) []string {
	var args []string
	for _, p := range paths {
		if strings.HasPrefix(p, "/etc/") && exists(p) {
			args = append(args, p)
		}
	}
	if len(args) == 0 {
		return nil
	}
	return append([]string{"-F", "--"}, args...)
}

// relabelEtc restores the SELinux label of the paths under /etc the agent
// created or replaced: a new file or directory gets the label of its parent
// (etc_t), not the one the policy sets for it (systemd_conf_t for
// /etc/systemd/coredump.conf.d).
func relabelEtc(paths []string) {
	args := etcRelabelArgs(paths)
	if args == nil || !exists("/sys/fs/selinux/enforce") || !hasCmd("restorecon") {
		return
	}
	_, _ = run(30*time.Second, "restorecon", args...)
}
