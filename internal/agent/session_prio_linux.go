package agent

import "syscall"

// ioprioWhoPgrp selects a process group in ioprio_set(2).
const ioprioWhoPgrp = 2

// resetPriority gives the process group pgid (a program started in a
// user's session with Setsid) nice 0 and no IO class, which follows nice:
// it inherited the agent's background priority. Children forked before
// the call are members of the group, later ones inherit it.
func resetPriority(pgid int) {
	_ = syscall.Setpriority(syscall.PRIO_PGRP, pgid, 0)
	_, _, _ = syscall.Syscall(syscall.SYS_IOPRIO_SET, ioprioWhoPgrp, uintptr(pgid), 0)
}
