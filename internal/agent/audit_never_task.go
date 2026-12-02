package agent

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// auditRulesDir holds the rule files augenrules merges; a variable for tests.
var auditRulesDir = "/etc/audit/rules.d"

// auditNeverTaskRe matches a task list never rule in either field order
// (rule files write -a task,never, auditctl -l prints -a never,task). It
// keeps processes from getting an audit context, so every syscall rule
// and watch stays silent.
var auditNeverTaskRe = regexp.MustCompile(`(?m)^[ \t]*-a[ \t]+(task,never|never,task)[ \t]*$`)

// auditNeverTask reports a task list never rule in auditctl -l or a rule file.
func auditNeverTask(rules string) bool { return auditNeverTaskRe.MatchString(rules) }

// disableAuditNeverTask comments out task list never rules in the rule
// files of dir (Fedora's and RHEL's stock audit.rules carries one); the
// LiMDM files never contain it.
func disableAuditNeverTask(dir string) error {
	files, _ := filepath.Glob(filepath.Join(dir, "*.rules"))
	var errs []error
	for _, f := range files {
		cur := readFile(f)
		if !auditNeverTask(cur) {
			continue
		}
		fixed := auditNeverTaskRe.ReplaceAllStringFunc(cur, func(l string) string {
			return "# disabled by LiMDM, it silences every audit rule: " + strings.TrimSpace(l)
		})
		mode := os.FileMode(0o640)
		if st, err := os.Stat(f); err == nil {
			mode = st.Mode().Perm()
		}
		errs = append(errs, os.WriteFile(f, []byte(fixed), mode))
	}
	return errors.Join(errs...)
}
