package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Custom compliance checks (com.limdm.customchecks). They have no automatic
// fix; exceptions and advisory work like for the built in catalog.

// evaluateCustom runs the custom checks of the policy level.
func (a *Agent) evaluateCustom() []api.CheckResult {
	p := a.pol.Compliance
	var out []api.CheckResult
	for _, c := range a.pol.Extra.CustomChecks {
		if c.Level > p.Level {
			continue
		}
		r := api.CheckResult{ID: c.ID, Title: c.Title, Level: c.Level, Refs: c.Refs, Severity: c.Severity}
		r.Status, r.Detail = a.runCustom(c)
		if slices.Contains(p.Exclude, c.ID) {
			// still evaluated: the evidence shows whether the exception is still needed
			r.Status, r.Detail = "excepted", exceptedDetail("documented exception (risk accepted)", r.Status, r.Detail)
		}
		if r.Status == fail && slices.Contains(p.Advisory, c.ID) {
			r.Status = "advisory"
		}
		out = append(out, r)
	}
	return out
}

func (a *Agent) runCustom(c api.CustomCheck) (string, string) {
	switch {
	case c.Query != nil:
		// validated with the declaration already; again right before osqueryi
		if err := api.ValidateOsquerySQL(c.Query.SQL); err != nil {
			return fail, err.Error()
		}
		if !hasOsquery() {
			return fail, "osquery is not installed, the query cannot run"
		}
		// second barrier next to the validator: osqueryi itself registers
		// only the allowed tables and disables the network ones
		rows, err := osqWithin(30*time.Second, c.Query.SQL,
			"--enable_tables="+strings.Join(customQueryTables(a.pol.Privacy), ","),
			"--disable_tables="+strings.Join(api.OsqueryDeniedTables, ","))
		if err != nil {
			return fail, "query failed: " + truncateText(lastLines(err.Error(), 3), 200)
		}
		return evalQuery(rows, *c.Query)
	case c.File != nil:
		return fileWithin(10*time.Second, *c.File)
	case c.Sysctl != nil:
		p := sysctlPath(c.Sysctl.Key)
		if !exists(p) {
			return na, c.Sysctl.Key + " does not exist on this kernel"
		}
		got := readTrim(p)
		if ok, err := compare(got, c.Sysctl.Op, c.Sysctl.Value); err != nil || !ok {
			return fail, fmt.Sprintf("%s=%s (want %s %s)", c.Sysctl.Key, got, c.Sysctl.Op, c.Sysctl.Value)
		}
		return pass, c.Sysctl.Key + "=" + got
	case c.Package != nil:
		installed := a.host.isInstalled(c.Package.Name)
		if installed == (c.Package.State == "installed") {
			return pass, c.Package.Name + " " + c.Package.State
		}
		return fail, fmt.Sprintf("%s is %s", c.Package.Name, map[bool]string{true: "installed", false: "not installed"}[installed])
	case c.Service != nil:
		s := c.Service
		active := unitActive(s.Name)
		if active != (s.State == "active") {
			return fail, fmt.Sprintf("%s is %s", s.Name, map[bool]string{true: "active", false: "inactive"}[active])
		}
		if s.Enabled != nil && systemd() {
			_, err := run(30*time.Second, "systemctl", "is-enabled", "--quiet", "--", s.Name)
			if (err == nil) != *s.Enabled {
				return fail, fmt.Sprintf("%s enabled=%v, want %v", s.Name, err == nil, *s.Enabled)
			}
		}
		return pass, s.Name + " " + s.State
	}
	return fail, "check has no test"
}

// customQueryTables are the tables osqueryi registers for a custom check:
// the allowlist without the network tables while the privacy declaration
// keeps network_info on the device.
func customQueryTables(priv api.Privacy) []string {
	if priv.NetworkInfo {
		return api.OsqueryTables
	}
	return slices.DeleteFunc(slices.Clone(api.OsqueryTables), func(t string) bool {
		return slices.Contains(api.OsqueryNetworkTables, t)
	})
}

// exceptedDetail keeps the real outcome of an excepted check next to the
// exception note, so an auditor sees whether the risk acceptance still holds.
func exceptedDetail(note, status, detail string) string {
	if detail == "" {
		return note + ", currently " + status
	}
	return note + ", currently " + status + ": " + detail
}

// evalQuery decides a query test from osquery's rows. The detail sent to
// the server carries row counts and, for compare, the expected value, never
// an observed value or whole rows.
func evalQuery(rows []map[string]string, q api.QueryTest) (string, string) {
	switch q.Expect {
	case "rows":
		if len(rows) == 0 {
			return fail, "no rows"
		}
		return pass, fmt.Sprintf("%d rows", len(rows))
	case "no_rows":
		if len(rows) > 0 {
			return fail, fmt.Sprintf("%d rows", len(rows))
		}
		return pass, "no rows"
	case "compare":
		if len(rows) == 0 {
			return fail, "no rows to compare"
		}
		for i, r := range rows {
			got, ok := r[q.Column]
			if !ok {
				return fail, "column " + q.Column + " not in the result"
			}
			if ok, err := compare(got, q.Op, q.Value); err != nil || !ok {
				return fail, fmt.Sprintf("row %d of %d: %s is not %s %q", i+1, len(rows), q.Column, q.Op, q.Value)
			}
		}
		return pass, fmt.Sprintf("%d rows match", len(rows))
	}
	return fail, "unknown expectation " + q.Expect
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// compare applies a comparison operator; lt, le, gt and ge need numbers.
func compare(got, op, want string) (bool, error) {
	got = strings.TrimSpace(got)
	switch op {
	case "eq":
		return got == want, nil
	case "ne":
		return got != want, nil
	case "contains":
		return strings.Contains(got, want), nil
	case "matches":
		re, err := regexp.Compile(want)
		if err != nil {
			return false, err
		}
		return re.MatchString(got), nil
	}
	g, err1 := strconv.ParseFloat(got, 64)
	w, err2 := strconv.ParseFloat(want, 64)
	if err := errors.Join(err1, err2); err != nil {
		return false, fmt.Errorf("%s needs numbers: %w", op, err)
	}
	switch op {
	case "lt":
		return g < w, nil
	case "le":
		return g <= w, nil
	case "gt":
		return g > w, nil
	case "ge":
		return g >= w, nil
	}
	return false, fmt.Errorf("unknown operator %q", op)
}

// fileWithin runs evalFile with a deadline: a file on a hung network mount
// must not stop the check in. The read itself cannot be cancelled and ends
// with the mount.
func fileWithin(d time.Duration, f api.FileTest) (string, string) {
	type result struct{ status, detail string }
	ch := make(chan result, 1)
	go func() {
		st, detail := evalFile(f)
		ch <- result{st, detail}
	}()
	select {
	case r := <-ch:
		return r.status, r.detail
	case <-time.After(d):
		return fail, f.Path + " did not answer within " + d.String()
	}
}

// readableByAll: every user may read path, through every directory above
// it. Content tests run as root but only on such files, so a custom check
// (which needs no second approval) cannot test /etc/shadow or private keys
// line by line.
func readableByAll(path string, fi os.FileInfo) bool {
	if fi.Mode().Perm()&0o004 == 0 {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		st, err := os.Stat(dir)
		if err != nil || st.Mode().Perm()&0o001 == 0 {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

// evalFile checks a file condition. Symbolic links are followed, like a
// program reading the path would.
func evalFile(f api.FileTest) (string, string) {
	fi, err := os.Stat(f.Path)
	switch {
	case f.State == "absent" && errors.Is(err, os.ErrNotExist):
		return pass, f.Path + " does not exist"
	case f.State == "absent" && err == nil:
		return fail, f.Path + " exists"
	case err != nil:
		return fail, err.Error()
	}
	var bad []string
	if f.MaxMode != "" {
		max, _ := (api.File{Mode: f.MaxMode}).FileMode()
		if m := uint32(fi.Mode().Perm()); m&^max != 0 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			bad = append(bad, fmt.Sprintf("mode %04o exceeds %s", m, f.MaxMode))
		}
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if f.Owner != "" {
			if u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err != nil || u.Username != f.Owner {
				bad = append(bad, fmt.Sprintf("owner uid %d is not %s", st.Uid, f.Owner))
			}
		}
		if f.Group != "" {
			if g, err := user.LookupGroupId(strconv.FormatUint(uint64(st.Gid), 10)); err != nil || g.Name != f.Group {
				bad = append(bad, fmt.Sprintf("group gid %d is not %s", st.Gid, f.Group))
			}
		}
	}
	if f.Contains != "" || f.NotContains != "" {
		if !fi.Mode().IsRegular() {
			return fail, f.Path + " is not a regular file"
		}
		// the server refuses secret paths; a link must not lead there either
		real, err := filepath.EvalSymlinks(f.Path)
		if err != nil {
			return fail, err.Error()
		}
		if api.ContentSecret(real) {
			return fail, f.Path + " is in a secret location"
		}
		// non blocking: a FIFO swapped in after the Stat must not hang the
		// open; the opened file is checked again
		fh, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return fail, err.Error()
		}
		if hi, err := fh.Stat(); err != nil || !hi.Mode().IsRegular() {
			fh.Close()
			return fail, f.Path + " is not a regular file"
		} else if !readableByAll(f.Path, hi) {
			fh.Close()
			return fail, f.Path + " is not readable for every user; content tests only read such files"
		}
		b, err := io.ReadAll(io.LimitReader(fh, 1<<20))
		fh.Close()
		if err != nil {
			return fail, err.Error()
		}
		// (?m): ^ and $ match at line boundaries, so expressions work per line
		reC, err1 := regexp.Compile("(?m)" + f.Contains)
		reN, err2 := regexp.Compile("(?m)" + f.NotContains)
		if err := errors.Join(err1, err2); err != nil {
			return fail, err.Error()
		}
		if f.Contains != "" && !reC.Match(b) {
			bad = append(bad, "no line matches "+f.Contains)
		}
		if f.NotContains != "" && reN.Match(b) {
			bad = append(bad, "a line matches "+f.NotContains)
		}
	}
	if len(bad) > 0 {
		return fail, strings.Join(bad, ", ")
	}
	return pass, f.Path + " ok"
}
