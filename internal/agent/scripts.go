package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// scriptDir holds the script file while it runs (a variable for tests).
var scriptDir = stateDir

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}

// parseScriptCommand reads a script command payload: a ScriptCommand JSON
// object, or (servers before 0.16, no parameters) the plain body.
func parseScriptCommand(payload string) (api.ScriptCommand, error) {
	var sc api.ScriptCommand
	if strings.HasPrefix(strings.TrimSpace(payload), "{") && json.Unmarshal([]byte(payload), &sc) == nil && sc.Body != "" {
		return sc, api.ValidateScriptParams(sc.Params, sc.TimeoutMinutes)
	}
	return api.ScriptCommand{Body: payload}, nil
}

// runScript runs a script IT sent with its parameters as environment
// variables and a bounded timeout (default 30 minutes). A shebang line
// picks the interpreter (bash, python …); without one it runs with /bin/sh.
func runScript(body string, params map[string]string, timeoutMinutes int) (api.ScriptResult, error) {
	res := api.ScriptResult{ExitCode: -1, Start: time.Now().UTC()}
	if err := api.ValidateScriptParams(params, timeoutMinutes); err != nil { // checked on the agent too: the declaration may come from an old server
		res.End = res.Start
		return res, err
	}
	f, err := os.CreateTemp(scriptDir, "script-*")
	if err != nil {
		res.End = time.Now().UTC()
		return res, err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(strings.ReplaceAll(body, "\r\n", "\n")) // pasted from Windows editors
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		res.End = time.Now().UTC()
		return res, err
	}
	timeout := time.Duration(max(timeoutMinutes, 0)) * time.Minute
	if timeout == 0 {
		timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// the service runs with UMask=0077 and Nice=10: a script gets the umask
	// and priority it has when run by hand as root, so the files it writes
	// (configs in /etc, tools in /usr/local/bin) stay readable. The unit's
	// bounding set still lacks CAP_SYS_TIME (ProtectClock) and kernel log
	// access (ProtectKernelLogs); the IO priority stays idle class.
	argv := append([]string{"/bin/sh", "-c", `umask 022; exec "$@"`, "sh"}, scriptInterpreter(body)...)
	argv = append(argv, f.Name())
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// on timeout the whole process group: what the script started (apt-get
	// holding the dpkg lock) must not outlive it as an orphan
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// what IT's script installs passes the store lock's guards (pkgguard.go)
	tok, endRun := beginPkgRun()
	defer endRun()
	defer notePkgRun()()
	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C", pkgRunEnv+"="+tok)
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+params[k])
	}
	cmd.Env = env
	out, errOut := &tailBuffer{max: api.MaxScriptOutput}, &tailBuffer{max: api.MaxScriptOutput}
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.WaitDelay = 5 * time.Second // a background child must not keep the pipes open forever
	if err = cmd.Start(); err == nil {
		// ponytail: set right after the start, a child forked within
		// microseconds keeps nice 10
		_ = syscall.Setpriority(syscall.PRIO_PROCESS, cmd.Process.Pid, 0)
		err = cmd.Wait()
	}
	res.End = time.Now().UTC()
	res.Stdout, res.Stderr = string(out.b), string(errOut.b)
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if res.ExitCode > 0 {
		sh, _ := filepath.EvalSymlinks("/bin/sh")
		res.Stderr += noShebangHint(body, res.ExitCode, sh)
	}
	switch {
	case errors.Is(err, exec.ErrWaitDelay) && res.ExitCode == 0:
		err = nil // exited fine; a background child it started keeps the output open
	case ctx.Err() != nil:
		res.ExitCode = -1
		err = fmt.Errorf("timed out after %s", timeout)
	}
	return res, err
}

// scriptSum identifies what a recurring script runs (run_on_change).
func scriptSum(sc api.Script) string {
	b, _ := json.Marshal([]any{sc.Body, sc.Params, sc.TimeoutMinutes})
	return contentSum(b)
}

// scriptJitter is the fixed delay of a scheduled script on this device:
// spread over the jitter window, the same at every check.
func scriptJitter(deviceID string, sc api.Script) time.Duration {
	if sc.Schedule == nil || sc.Schedule.JitterMinutes <= 0 {
		return 0
	}
	h := fnv.New32a()
	h.Write([]byte(deviceID + "\x00" + sc.Name))
	return time.Duration(int64(h.Sum32())%int64(sc.Schedule.JitterMinutes*60)) * time.Second
}

// scriptDue reports whether a recurring script runs now: its content
// changed (run_on_change), its interval passed since the last run, or a
// scheduled slot began after the last run. A schedule without a last run
// waits for its next slot.
func scriptDue(sc api.Script, last time.Time, lastSum, sum string, now time.Time, jitter time.Duration) bool {
	if sc.RunOnChange && lastSum != sum {
		return true
	}
	if sc.Schedule == nil {
		return now.Sub(last) >= time.Duration(sc.IntervalHours)*time.Hour
	}
	if last.IsZero() {
		return false
	}
	slot := sc.Schedule.LastSlot(now, jitter)
	return !slot.IsZero() && slot.After(last)
}

// scriptOutput is the short text a command result shows besides the
// structured result.
func scriptOutput(r api.ScriptResult) string {
	return strings.TrimSpace(lastLines(r.Stdout, 200) + "\n" + lastLines(r.Stderr, 20))
}
