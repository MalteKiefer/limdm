package agent

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// storageMounts are the paths whose file system must keep room: a full
// /boot fails kernel updates, a full /var the package manager and the
// agent state. minFree is the absolute floor in MiB, besides 5 percent.
var storageMounts = []struct {
	path    string
	minFree uint64
}{{"/", 500}, {"/var", 500}, {"/boot", 150}, {"/boot/efi", 10}}

// mountFor returns the mount point holding path and its options, from a
// /proc/self/mounts text: the longest mount point that is a prefix.
func mountFor(mounts, path string) (mnt, opts string) {
	for _, line := range strings.Split(mounts, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		m := strings.ReplaceAll(f[1], `\040`, " ")
		if (path == m || m == "/" || strings.HasPrefix(path, m+"/")) && len(m) >= len(mnt) {
			mnt, opts = m, f[3] // a later mount over the same point wins
		}
	}
	return mnt, opts
}

// statfs is replaced in tests: free and total bytes of a file system.
var statfs = func(path string) (free, total uint64, err error) {
	var s unix.Statfs_t
	if err := unix.Statfs(path, &s); err != nil {
		return 0, 0, err
	}
	return s.Bavail * uint64(s.Bsize), s.Blocks * uint64(s.Bsize), nil
}

// storageProblems lists the file systems of storageMounts that are nearly
// full or mounted read only. ostree hosts keep / read only by design.
func storageProblems(mounts string, ostree bool) []string {
	var bad []string
	for _, sm := range storageMounts {
		mnt, opts := mountFor(mounts, sm.path)
		if mnt != sm.path {
			continue // not a file system of its own: covered by the one it is on
		}
		if slices.Contains(strings.Split(opts, ","), "ro") && (!ostree || mnt != "/") {
			bad = append(bad, mnt+" is mounted read only")
			continue
		}
		free, total, err := statfs(mnt)
		if err != nil || total == 0 {
			continue
		}
		if free < sm.minFree<<20 || free*100 < total*5 {
			bad = append(bad, fmt.Sprintf("%s has %d MiB free of %d MiB", mnt, free>>20, total>>20))
		}
	}
	return bad
}

func runStorageFree(a *Agent) (string, string) {
	if bad := storageProblems(readFile("/proc/self/mounts"), exists("/run/ostree-booted")); len(bad) > 0 {
		return fail, strings.Join(bad, "; ")
	}
	return pass, ""
}
