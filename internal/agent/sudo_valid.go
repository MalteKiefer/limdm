package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// visudoCheck validates the complete sudo configuration. LiMDM's own
// drop-ins get their 0440 mode back first (a 0077 umask left older ones at
// 0400). visudo also fails on a mode or owner warning, for example for the
// read only vendor /usr/etc/sudoers (0444) of openSUSE; sudo still parses
// such files, so only the other lines count as invalid.
func visudoCheck() (string, error) {
	own, _ := filepath.Glob(filepath.Join(sudoersDir, "[0-9][0-9]-limdm*"))
	for _, f := range own {
		if st, err := os.Stat(f); err == nil && st.Mode().Perm() != 0o440 {
			_ = os.Chmod(f, 0o440) //nolint:gosec // sudoers mode
		}
	}
	out, err := sh("visudo", "-c")
	if err == nil {
		return out, nil
	}
	p, ran := visudoProblems(out)
	if len(p) == 0 && ran {
		return out, nil
	}
	if len(p) > 0 {
		return strings.Join(p, "\n"), err
	}
	return out, err
}

// visudoProblems are the lines of visudo -c (LC_ALL=C) other than
// "parsed OK" and mode or owner warnings (visudo prints those only when
// every file parsed); ran is whether any such line came (no output at all
// means visudo did not run).
func visudoProblems(out string) (problems []string, ran bool) {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case strings.HasSuffix(l, "parsed OK"), strings.Contains(l, "bad permissions"), strings.Contains(l, "wrong owner"):
			ran = true
		default:
			problems = append(problems, l)
		}
	}
	return problems, ran
}
