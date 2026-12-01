package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// removeHook is the pacman hook that refuses the agent's removal without
// the console release. A file of the same name in /etc/pacman.d/hooks or a
// HookDir of pacman.conf takes its place (a link to /dev/null disables it).
const (
	removeHook     = "limdm-agent-remove.hook"
	hookOverrides  = stateDir + "/hook-overrides" // the findings last reported, so each is reported once
	pacmanHooksDir = "/usr/share/libalpm/hooks"
)

// pacmanHookFindings lists what disables the removal hook below root ("/"
// on a device): a missing hook of an installed pacman package, and hooks
// of the same name in the hook directories that take precedence.
func pacmanHookFindings(root string) []string {
	if pkgs, _ := filepath.Glob(filepath.Join(root, "/var/lib/pacman/local/limdm-agent-[0-9]*")); len(pkgs) == 0 {
		return nil // not installed with pacman
	}
	var res []string
	if _, err := os.Stat(filepath.Join(root, pacmanHooksDir, removeHook)); err != nil {
		res = append(res, filepath.Join(pacmanHooksDir, removeHook)+" is missing")
	}
	dirs := []string{"/etc/pacman.d/hooks"}
	for _, l := range strings.Split(readFile(filepath.Join(root, "/etc/pacman.conf")), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == "HookDir" {
			dirs = append(dirs, strings.TrimSpace(v))
		}
	}
	for _, d := range dirs {
		p := filepath.Join(d, removeHook)
		if _, err := os.Lstat(filepath.Join(root, p)); err == nil {
			res = append(res, removeHook+" is overridden by "+p)
		}
	}
	return res
}

// checkRemoveHook reports the pacman hook findings once each change.
func checkRemoveHook() []string {
	msg := strings.Join(pacmanHookFindings("/"), ", ")
	if old, _ := os.ReadFile(hookOverrides); string(old) == msg {
		return nil
	}
	if msg == "" {
		_ = os.Remove(hookOverrides)
		return nil
	}
	_ = os.WriteFile(hookOverrides, []byte(msg), 0o600)
	return []string{"pacman removal hook: " + msg}
}
