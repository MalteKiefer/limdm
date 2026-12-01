//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/agent"
)

// helperLogMax bounds the log file: a larger one starts over at the next start.
const helperLogMax = 256 << 10

// runtimeDir is the user's runtime directory.
func runtimeDir() string {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return dir
	}
	return fmt.Sprintf("/run/user/%d", os.Getuid())
}

// logToRuntimeDir sends the helper's own errors to a file in the runtime
// directory when stderr is /dev/null: the agent started it without a user
// service manager and journal (Void Linux), and the errors would be lost.
// The agent's diagnostics bundle includes the file's tail.
// ponytail: bounded per start only; the helper writes a line per failure.
func logToRuntimeDir() {
	var errSt, nullSt syscall.Stat_t
	if syscall.Fstat(2, &errSt) != nil || syscall.Stat("/dev/null", &nullSt) != nil ||
		errSt.Mode&syscall.S_IFMT != syscall.S_IFCHR || errSt.Rdev != nullSt.Rdev {
		return
	}
	p := filepath.Join(runtimeDir(), agent.DesktopLogName)
	if fi, err := os.Lstat(p); err == nil && fi.Size() > helperLogMax {
		_ = os.Remove(p)
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if syscall.Dup3(int(f.Fd()), 2, 0) == nil {
		fmt.Fprintln(os.Stderr, time.Now().Format(time.RFC3339), "limdm-desktop started")
	}
}
