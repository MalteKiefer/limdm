package agent

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// DesktopLogName is the desktop helper's log in the user's runtime
// directory, written when the helper runs without a journal (Void Linux).
const DesktopLogName = "limdm-desktop.log"

// desktopLogs returns the tails of the desktop helpers' logs below runRoot
// (/run/user), each at most n bytes. The files are the users': opened
// without following a link and read only when the owner of the runtime
// directory owns them, so no other file ends up in the bundle.
func desktopLogs(runRoot string, n int64) string {
	files, _ := filepath.Glob(filepath.Join(runRoot, "*", DesktopLogName))
	var b strings.Builder
	for _, p := range files {
		if s := userFileTail(p, n); s != "" {
			fmt.Fprintf(&b, "--- %s\n%s\n", p, s)
		}
	}
	return b.String()
}

func userFileTail(p string, n int64) string {
	var dir syscall.Stat_t
	if syscall.Stat(filepath.Dir(p), &dir) != nil {
		return ""
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	if own, ok := st.Sys().(*syscall.Stat_t); !ok || own.Uid != dir.Uid {
		return ""
	}
	if st.Size() > n {
		_, _ = f.Seek(st.Size()-n, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return tail(string(b), int(n)-1)
}
