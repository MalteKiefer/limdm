package agent

import (
	"os"
	"os/user"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// polkitRootActions are polkit actions that reach root: pkexec of any
// program, starting any systemd unit, installing packages.
var polkitRootActions = []string{"org.freedesktop.policykit.exec", "org.freedesktop.systemd1.manage-units", "org.freedesktop.packagekit.package-install"}

// polkitAdmin says why polkit makes name an admin: probe reports whether
// an action is granted without a password. Rules in /etc/polkit-1/rules.d
// may name single accounts or any group, so asking polkit is the only
// reliable test. Empty means no such grant.
func polkitAdmin(name string, probe func(action string) bool) string {
	for _, a := range polkitRootActions {
		if probe(a) {
			return name + " may use " + a + " without a password (polkit rule)"
		}
	}
	return ""
}

// rootRoute says why account u reaches root: privileged() or a polkit
// grant (probe, polkitProbe outside tests). The guard of everything that
// must not touch such accounts (shells without AllowRoot, helpdesk user
// commands); privileged() alone stays cheap for the inventory.
func rootRoute(u *user.User, probe func(action string) bool) string {
	if why := privileged(u.Username); why != "" {
		return why
	}
	return polkitAdmin(u.Username, probe)
}

// polkitProbe asks polkit with pkcheck, run as u about its own process,
// outside any session: only "yes" (exit 0) counts, a password prompt
// (exit 2) or "no" does not. Without pkcheck nothing is granted.
func polkitProbe(u *user.User) func(string) bool {
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || !hasCmd("pkcheck") {
		return func(string) bool { return false }
	}
	cred := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	return func(action string) bool {
		_, err := runAs(cred, nil, 15*time.Second, "/bin/sh", "-c", `exec pkcheck --action-id "$1" --process $$`, "sh", action)
		return err == nil
	}
}

// journalGroups may read the system journal (journald's ACL and the
// wheel ACL some distributions add).
var journalGroups = []string{"adm", "systemd-journal", "wheel"}

// runitLogGroups may read logs on runit (Void Linux), which has no journal:
// the admins and socklog, which owns the system logs. adm reads nothing
// there, and the agent's own log is root only.
var runitLogGroups = []string{"socklog", "wheel"}

// journalReader reports whether uid may read the agent's journal anyway:
// root or a member of a journal group. groups looks up the group names.
func journalReader(uid uint32, groups func(uid uint32) []string) bool {
	if uid == 0 {
		return true
	}
	readers := journalGroups
	if runit() {
		readers = runitLogGroups
	}
	return slices.ContainsFunc(groups(uid), func(g string) bool { return slices.Contains(readers, g) })
}

// userGroups are the group names of uid.
func userGroups(uid uint32) []string {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil
	}
	ids, _ := u.GroupIds()
	var names []string
	for _, id := range ids {
		if g, err := user.LookupGroupId(id); err == nil {
			names = append(names, g.Name)
		}
	}
	return names
}

// ownTTY hands a PTY slave to account like login does: owner the account,
// group tty, mode 0620. The device node goes away with the PTY pair.
func ownTTY(f *os.File, account string) error {
	u, err := user.Lookup(account)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return err
	}
	gid := -1 // keeps the group devpts gave the node
	if g, err := user.LookupGroup("tty"); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gid = n
		}
	}
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Chmod(0o620)
}
