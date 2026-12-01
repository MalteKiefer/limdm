package agent

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/packaging"
)

type fakeFileInfo struct {
	fakeDirInfo
	gid uint32
}

func (f fakeFileInfo) Sys() any { return &syscall.Stat_t{Uid: f.uid, Gid: f.gid} }

// xbps records no modes or owners: a script root runs must stay root's and
// closed.
func TestFileModeIssues(t *testing.T) {
	infos := map[string]fakeFileInfo{
		"/ok":     {fakeDirInfo{0o755, 0}, 0},
		"/open":   {fakeDirInfo{0o757, 0}, 0},
		"/group":  {fakeDirInfo{0o775, 0}, 0},
		"/suid":   {fakeDirInfo{os.ModeSetuid | 0o755, 0}, 0},
		"/user":   {fakeDirInfo{0o755, 1000}, 0},
		"/gid":    {fakeDirInfo{0o755, 0}, 1000},
		"/link":   {fakeDirInfo{os.ModeSymlink | 0o777, 0}, 0},
		"/closed": {fakeDirInfo{0o700, 0}, 0},
	}
	lstat := func(p string) (os.FileInfo, error) {
		if f, ok := infos[p]; ok {
			return f, nil
		}
		return nil, os.ErrNotExist
	}
	got := fileModeIssues([]string{"/ok", "/open", "/group", "/suid", "/user", "/gid", "/link", "/closed", "/gone"}, lstat)
	want := []string{"/open has mode 0757, at most 0755 expected", "/group has mode 0775, at most 0755 expected",
		"/suid has mode 4755, at most 0755 expected", "/user is not owned by root", "/gid is not owned by root", "/link is not a regular file"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
}

// runsv runs control/<c>, finish and check from a service directory: only
// the packaged entries stay.
func TestRunitExtras(t *testing.T) {
	runitDirs(t)
	agent, wd := filepath.Join(svDir, runitAgent), filepath.Join(svDir, runitWatchdog)
	for _, d := range []string{agent + "/log", agent + "/control", wd} {
		_ = os.MkdirAll(d, 0o755)
	}
	for _, f := range []string{agent + "/run", agent + "/log/run", agent + "/control/d", agent + "/control/x", agent + "/down", wd + "/run",
		agent + "/control/k", agent + "/finish", agent + "/log/check", wd + "/conf"} {
		_ = os.WriteFile(f, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	}
	_ = os.Symlink("/run/runit/supervise.limdm-agent", agent+"/supervise")
	_ = os.MkdirAll(wd+"/control", 0o755)

	removed, left := runitExtras(svDir, false)
	if len(removed) != 0 || len(left) != 4 { // finish is packaged
		t.Fatalf("report only: removed %q, left %q", removed, left)
	}
	removed, left = runitExtras(svDir, true)
	want := []string{agent + "/control/k", agent + "/log/check", wd + "/control"}
	if !reflect.DeepEqual(left, []string{wd + "/conf is not part of the package"}) || len(removed) != len(want) {
		t.Fatalf("removed %q, left %q", removed, left)
	}
	for _, p := range want {
		if _, err := os.Lstat(p); err == nil || !slices.ContainsFunc(removed, func(m string) bool { return strings.HasPrefix(m, p+" ") }) {
			t.Errorf("%s not removed", p)
		}
	}
	for _, p := range []string{agent + "/run", agent + "/finish", agent + "/control/d", agent + "/down", agent + "/supervise", wd + "/run"} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed", p)
		}
	}
	// a control symlink is an extra itself, its target stays
	target := t.TempDir()
	_ = os.WriteFile(target+"/k", nil, 0o755)
	_ = os.RemoveAll(agent + "/control")
	_ = os.Symlink(target, agent+"/control")
	if removed, _ := runitExtras(svDir, true); len(removed) != 1 || !exists(target+"/k") {
		t.Errorf("symlinked control: %q", removed)
	}
}

// The INSTALL and REMOVE scripts live only in the xbps package database.
func TestXbpsScriptIssues(t *testing.T) {
	want := xbpsScripts()
	if !strings.HasPrefix(want["remove-script"], packaging.VoidRemove) || !strings.Contains(want["remove-script"], "limdm-agent removal-check") ||
		strings.Count(want["remove-script"], "#!/bin/sh") != 1 || !strings.HasPrefix(want["install-script"], packaging.VoidInstall) {
		t.Fatal("scripts not assembled as build-xbps.sh does")
	}
	if got := xbpsScriptIssues(func(p string) (string, error) { return want[p], nil }); got != nil {
		t.Errorf("packaged: %q", got)
	}
	got := xbpsScriptIssues(func(p string) (string, error) {
		if p == "remove-script" {
			return "#!/bin/sh\nexit 0\n", nil
		}
		return "", errors.New("xbps-query failed")
	})
	if !reflect.DeepEqual(got, []string{"the remove-script of limdm-agent in the xbps package database differs from the packaged one"}) {
		t.Errorf("edited: %q", got)
	}
	// a dropped script reads as empty
	if got := xbpsScriptIssues(func(string) (string, error) { return "", nil }); len(got) != 2 {
		t.Errorf("dropped: %q", got)
	}
}

// runit starts every service in init's cgroup: another one was made to
// freeze or limit the agent.
func TestRunitCgroupGuard(t *testing.T) {
	cgs := map[string]string{"/proc/1/cgroup": "2:net_cls:/\n1:name=elogind:/\n0::/\n", "/proc/42/cgroup": "1:name=elogind:/\n0::/\n"}
	read := func(p string) string { return cgs[p] }
	var wrote, killed []string
	write := func(p, v string) error { wrote = append(wrote, p+"="+v); return nil }
	kill := func(pid int) error { killed = append(killed, "kill"); return nil }
	if got := runitCgroupGuard(42, read, write, kill); got != "" || wrote != nil {
		t.Fatalf("in place: %q %q", got, wrote)
	}
	cgs["/proc/42/cgroup"] = "0::/x\n"
	if got := runitCgroupGuard(42, read, write, kill); got != "limdm-agent ran in cgroup /x (frozen or limited there), moved back" ||
		!reflect.DeepEqual(wrote, []string{"/sys/fs/cgroup/cgroup.procs=42"}) || killed != nil {
		t.Fatalf("moved: %q %q", got, wrote)
	}
	fail := func(string, string) error { return errors.New("EBUSY") }
	if got := runitCgroupGuard(42, read, fail, kill); !strings.HasSuffix(got, "killed for a restart") || len(killed) != 1 {
		t.Fatalf("killed: %q", got)
	}
	if got := runitCgroupGuard(42, read, fail, func(int) error { return errors.New("EPERM") }); !strings.HasSuffix(got, "moving it back failed") {
		t.Fatalf("failed: %q", got)
	}
	// cgroup v1 only: nothing to compare
	if got := runitCgroupGuard(42, func(string) string { return "1:name=elogind:/\n" }, write, kill); got != "" {
		t.Fatalf("v1: %q", got)
	}
}

func TestHeartbeatGap(t *testing.T) {
	m := time.Minute
	if heartbeatGap(m, nil) != "" || heartbeatGap(0, os.ErrNotExist) != "" {
		t.Error("restart or new boot reported")
	}
	if got := heartbeatGap(12*m, nil); got != "limdm-agent started after 12 min without a heartbeat (stopped or hung)" {
		t.Errorf("gap: %q", got)
	}
}

// The control hook always lets runsv stop the agent and reports without a
// release.
func TestRunitControlHook(t *testing.T) {
	c := packaging.RunitAgentControl
	if !strings.HasSuffix(c, "\nexit 1\n") || !strings.Contains(c, "limdm-agent removal-check") ||
		!strings.Contains(c, "limdm-agent tamper-report") || !strings.Contains(c, "[ -x /etc/runit/stopit ] && exit 1") || strings.Contains(c, "\nexit 0") {
		t.Fatal("control hook does not do what the agent expects")
	}
}

// Every packaged runit file must be an allowed entry of its directory,
// or runitExtras deletes a file the package just installed.
func TestRunitEntriesCoverPackagedFiles(t *testing.T) {
	for p := range runitFiles() {
		rel, err := filepath.Rel(svDir, p)
		if err != nil {
			t.Fatal(err)
		}
		dir, name := filepath.Dir(rel), filepath.Base(rel)
		if !slices.Contains(runitEntries[dir], name) {
			t.Errorf("%s is packaged but not in runitEntries[%q]", p, dir)
		}
		for d := dir; filepath.Dir(d) != "."; d = filepath.Dir(d) { // the service directories themselves are the roots
			if parent := filepath.Dir(d); !slices.Contains(runitEntries[parent], filepath.Base(d)) {
				t.Errorf("directory %s is not in runitEntries[%q]", d, parent)
			}
		}
	}
}
