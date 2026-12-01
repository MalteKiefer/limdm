package agent

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// Files below a home directory belong to its user, and the agent reads
// some of them as root. The user can replace any of them with a FIFO (the
// open would block the cycle forever), a device such as /dev/zero (an
// endless read) or a link out of the home (root reads files the user
// cannot). These helpers open them below the home only, non blocking, and
// accept regular files only.

// userFileLimit bounds what is read from a user's file.
const userFileLimit = 1 << 20

// openUserFile opens rel below home without leaving it, without blocking on
// a FIFO, and only when it is a regular file.
func openUserFile(home, rel string) (*os.File, *syscall.Stat_t, error) {
	r, err := os.OpenRoot(home)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = r.Close() }()
	f, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || st == nil {
		f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	return f, st, nil
}

// readUserFile reads rel below home as openUserFile opens it; the file must
// belong to uid or root (a hard link to another user's file does not count).
// Anything else reads as empty.
func readUserFile(home, rel string, uid int) string {
	f, st, err := openUserFile(home, rel)
	if err != nil {
		return ""
	}
	defer f.Close()
	if int(st.Uid) != uid && st.Uid != 0 {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, userFileLimit))
	return string(b)
}
