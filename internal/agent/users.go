package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Local accounts IT manages remotely: create (optionally as admin), grant
// and revoke admin rights, lock, unlock, reset the password and delete.
// They work with or without SSO. Accounts managed through the device's
// desktop user list are changed there, not with these commands, because the
// list is applied again at every check in.

func (a *Agent) userCommand(typ, payload string) (string, error) {
	var u api.UserCommand
	if err := json.Unmarshal([]byte(payload), &u); err != nil {
		return "", err
	}
	if err := u.Validate(typ); err != nil {
		return "", err
	}
	if _, managed := readUsers()[u.Username]; managed && a.policy().Login.Enabled && typ != "user_lock" && typ != "user_unlock" {
		return "", errors.New(u.Username + " is managed through the device's desktop user list; change it there")
	}
	// the directory removed the account: it comes back only through the
	// device user list, never with a helpdesk unlock or a known password
	if a.state.DirRemoved[u.Username] && (typ == "user_unlock" || typ == "user_password") {
		return "", errors.New("refused: " + u.Username + " was removed from the directory; it is unlocked when it is back in the device's desktop user list")
	}
	lu, lookupErr := user.Lookup(u.Username)
	exists := lookupErr == nil
	if typ != "user_create" && !exists {
		return "", errors.New("no local account " + u.Username)
	}
	// an account with uid 0 is root under another name; commands of the
	// helpdesk role (NoAdmin, signed by the server) never touch accounts
	// that can reach root
	if why := privileged(u.Username); typ != "user_create" && why != "" && (u.NoAdmin || lu.Uid == "0") {
		return "", errors.New("refused: " + why + "; accounts with admin rights are changed by an admin")
	}
	switch typ {
	case "user_create":
		if exists {
			return "", errors.New("account " + u.Username + " exists already")
		}
		if _, err := sh("useradd", "-m", "-s", "/bin/bash", "-c", u.FullName, u.Username); err != nil {
			return "", err
		}
		if err := setPassword(u.Username, u.Password); err != nil {
			return "", err
		}
		out := "created " + u.Username + "; the password must be changed at the first login"
		if u.Admin {
			if err := a.host.grantAdmin(u.Username); err != nil {
				return out, err
			}
			out += ", admin rights granted"
		}
		a.event("created local user %s (admin %v)", u.Username, u.Admin)
		return out, nil
	case "user_admin":
		if u.Admin {
			if err := a.host.grantAdmin(u.Username); err != nil {
				return "", err
			}
			a.event("granted admin to %s", u.Username)
			return "admin rights granted to " + u.Username, nil
		}
		removed, err := revokeAdmin(u.Username)
		if err != nil {
			return "", err
		}
		a.event("revoked admin from %s", u.Username)
		out := "removed " + u.Username + " from the admin groups " + strings.Join(removed, ", ")
		// primary group, root equivalent groups, sudo and doas rules stay
		if why := privileged(u.Username); why != "" {
			return out, errors.New("admin rights remain: " + why + "; change this with a script")
		}
		return "admin rights revoked from " + u.Username + " (groups: " + strings.Join(removed, ", ") + ")", nil
	case "user_lock":
		if _, err := sh("usermod", "-L", "-e", "1", u.Username); err != nil {
			return "", err
		}
		if a.state.UserLocked == nil {
			a.state.UserLocked = map[string]bool{}
		}
		a.state.UserLocked[u.Username] = true
		a.event("locked user %s", u.Username)
		if err := endUserSessions(u.Username); err != nil {
			return "account " + u.Username + " locked; ending its sessions failed", err
		}
		return "account " + u.Username + " locked and its sessions ended", nil
	case "user_unlock":
		if _, err := sh("usermod", "-U", "-e", "", u.Username); err != nil {
			return "", err
		}
		delete(a.state.UserLocked, u.Username)
		a.syncPasswordLocks() // the SSO rules may keep a managed user's password locked
		a.event("unlocked user %s", u.Username)
		out := "account " + u.Username + " unlocked"
		if _, managed := readUsers()[u.Username]; managed && passwordLocked(u.Username) {
			out += "; the local password stays locked until the next company account confirmation"
		}
		return out, nil
	case "user_password":
		if err := setPassword(u.Username, u.Password); err != nil {
			return "", err
		}
		a.event("password of %s reset", u.Username)
		return "password of " + u.Username + " reset; it must be changed at the next login", nil
	case "user_delete":
		_ = endUserSessions(u.Username)
		args := []string{u.Username}
		if !u.KeepHome {
			args = []string{"-r", u.Username}
		}
		if _, err := sh("userdel", args...); err != nil {
			return "", err
		}
		forgetSSO(u.Username)
		delete(a.state.UserLocked, u.Username)
		delete(a.state.DirRemoved, u.Username)
		a.event("deleted user %s (home kept %v)", u.Username, u.KeepHome)
		return "account " + u.Username + " deleted", nil
	}
	return "", errors.New("unknown user command")
}

// endUserSessions ends every session and process of name: through logind,
// and without it (or when it fails) by killing the account's processes.
func endUserSessions(name string) error {
	if hasCmd("loginctl") {
		if _, err := sh("loginctl", "terminate-user", name); err == nil {
			return nil
		}
	}
	if _, err := sh("pkill", "-KILL", "-u", name); err != nil && exitCode(err) != 1 { // 1: no process left
		return err
	}
	return nil
}

// revokeAdmin removes name from every admin group it is a supplementary
// member of.
func revokeAdmin(name string) ([]string, error) {
	var removed []string
	for _, g := range adminGroups {
		if slices.Contains(groupMembers(g), name) {
			if _, err := sh("gpasswd", "-d", name, g); err != nil {
				return removed, err
			}
			removed = append(removed, g)
		}
	}
	return removed, nil
}

// setPassword sets a password through chpasswd's standard input (never in
// argv) and makes the user choose a new one at the next login.
func setPassword(name, password string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "chpasswd")
	cmd.Stdin = strings.NewReader(name + ":" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New("chpasswd: " + strings.TrimSpace(string(out)))
	}
	_, err := sh("chage", "-d", "0", name)
	return err
}

// sudoersMentions lists sudoers files that name the user (by name or as
// #uid), as %group one of the given groups (names, or #gid for %#gid), or
// grant every user (an ALL user spec, unless sudo asks for the target's
// password as openSUSE does).
func sudoersMentions(name string, groups ...string) []string {
	names := []string{name}
	if u, err := user.Lookup(name); err == nil {
		names = append(names, "#"+u.Uid)
	}
	all := sudoersAll()
	targetpw := false
	for _, f := range all {
		targetpw = targetpw || sudoersTargetPW(readFile(f))
	}
	var files []string
	for _, f := range all {
		if t := readFile(f); sudoersNames(t, names, groups...) || !targetpw && sudoersAllUsers(t) {
			files = append(files, f)
		}
	}
	return files
}

// sudoersAll lists the sudoers files sudo reads: the main file (openSUSE
// may keep it in /usr/etc), what it includes, and /etc/sudoers.d.
func sudoersAll() []string {
	var out []string
	var walk func(f string, depth int)
	walk = func(f string, depth int) {
		if depth > 8 || slices.Contains(out, f) || !exists(f) {
			return
		}
		out = append(out, f)
		files, dirs := sudoersIncludes(readFile(f), f)
		for _, d := range dirs {
			m, _ := filepath.Glob(filepath.Join(d, "*"))
			for _, g := range m {
				// sudo skips names with a dot or ending in ~
				if b := filepath.Base(g); !strings.Contains(b, ".") && !strings.HasSuffix(b, "~") {
					files = append(files, g)
				}
			}
		}
		for _, inc := range files {
			walk(inc, depth+1)
		}
	}
	main := "/etc/sudoers"
	if !exists(main) && exists("/usr/etc/sudoers") {
		main = "/usr/etc/sudoers"
	}
	walk(main, 0)
	for _, f := range sudoersFiles() {
		walk(f, 1)
	}
	return out
}

// sudoersIncludes are the files (@include, #include) and directories
// (@includedir, #includedir) a sudoers file at path includes; relative
// paths are relative to its directory.
func sudoersIncludes(text, path string) (files, dirs []string) {
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue
		}
		p := strings.Trim(f[1], `"`)
		if !filepath.IsAbs(p) {
			p = filepath.Join(filepath.Dir(path), p)
		}
		switch f[0] {
		case "@include", "#include":
			files = append(files, p)
		case "@includedir", "#includedir":
			dirs = append(dirs, p)
		}
	}
	return files, dirs
}

// sudoersAllUsers reports whether a sudoers text has a rule for ALL users.
func sudoersAllUsers(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "@") || strings.HasPrefix(f[0], "Defaults") || strings.HasSuffix(f[0], "_Alias") {
			continue
		}
		if slices.Contains(strings.Split(f[0], ","), "ALL") {
			return true
		}
	}
	return false
}

// sudoersTargetPW: sudo asks for the root or target user's password instead
// of the user's own (Defaults targetpw, rootpw or runaspw), so a rule for
// ALL users does not make them admins.
func sudoersTargetPW(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		f := strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		if len(f) < 2 || f[0] != "Defaults" {
			continue
		}
		for _, w := range f[1:] {
			if w == "targetpw" || w == "rootpw" || w == "runaspw" {
				return true
			}
		}
	}
	return false
}

// sudoersNames reports whether a sudoers text names one of names (in a
// user list, alias or Defaults:user) or %group (also %:group) of one of the
// groups. A line starting with # and a digit is a #uid user spec, not a comment.
func sudoersNames(text string, names []string, groups ...string) bool {
	for _, l := range strings.Split(text, "\n") {
		t := strings.ReplaceAll(strings.TrimSpace(l), "%:", "%") // %:group is a non-Unix group of that name
		if strings.HasPrefix(t, "#") && (len(t) < 2 || t[1] < '0' || t[1] > '9') {
			continue
		}
		for _, w := range strings.FieldsFunc(t, func(r rune) bool { return strings.ContainsRune(" \t,:=!()\\", r) }) {
			if slices.Contains(names, w) || (strings.HasPrefix(w, "%") && slices.Contains(groups, w[1:])) {
				return true
			}
		}
	}
	return false
}

// doasNames reports whether a doas.conf text has a permit rule for one of
// names (user name or uid) or :group of one of the groups (names or gids)
// whose target is root (the default, also as 0).
func doasNames(text string, names []string, groups ...string) bool {
	opts := []string{"nopass", "nolog", "persist", "keepenv", "setenv", "{", "}"}
	for _, l := range strings.Split(text, "\n") {
		l, _, _ = strings.Cut(l, "#")
		f := strings.Fields(strings.NewReplacer("{", " { ", "}", " } ").Replace(l))
		if len(f) < 2 || f[0] != "permit" {
			continue
		}
		i, depth := 1, 0
		for ; i < len(f) && (depth > 0 || slices.Contains(opts, f[i])); i++ { // options, setenv { ... }
			switch f[i] {
			case "{":
				depth++
			case "}":
				depth--
			}
		}
		if i == len(f) || (i+2 < len(f) && f[i+1] == "as" && f[i+2] != "root" && f[i+2] != "0") {
			continue
		}
		if id := f[i]; slices.Contains(names, id) || (strings.HasPrefix(id, ":") && slices.Contains(groups, id[1:])) {
			return true
		}
	}
	return false
}

// doasFiles are the doas configurations (OpenDoas, the default on Alpine).
func doasFiles() []string {
	m, _ := filepath.Glob("/etc/doas.d/*.conf")
	return append([]string{"/etc/doas.conf"}, m...)
}

// rootEquivalentGroups reach root without sudo: a container or VM daemon
// that mounts / for its members, or raw access to the disks.
var rootEquivalentGroups = []string{"docker", "lxd", "incus-admin", "libvirt", "disk"}

// privileged says why an account can reach root: uid 0, membership in an
// admin or root equivalent group or a sudoers or doas rule for the account or one of its groups (which
// covers NOPASSWD rules). Empty means none of these.
func privileged(name string) string {
	u, err := user.Lookup(name)
	if err != nil {
		return ""
	}
	if u.Uid == "0" {
		return name + " has uid 0"
	}
	var groups, gids []string
	if ids, err := u.GroupIds(); err == nil {
		for _, id := range ids {
			gids = append(gids, id)
			if g, err := user.LookupGroupId(id); err == nil {
				groups = append(groups, g.Name)
			}
		}
	}
	for _, g := range slices.Concat(adminGroups, rootEquivalentGroups) {
		if slices.Contains(groups, g) || slices.Contains(groupMembers(g), name) {
			return name + " is a member of " + g
		}
	}
	sudoGroups := slices.Clone(groups)
	for _, id := range gids {
		sudoGroups = append(sudoGroups, "#"+id) // %#gid
	}
	if files := sudoersMentions(name, sudoGroups...); len(files) > 0 {
		return name + " has sudo rules in " + strings.Join(files, ", ")
	}
	for _, f := range doasFiles() {
		if doasNames(readFile(f), []string{name, u.Uid}, slices.Concat(groups, gids)...) {
			return name + " has doas rules in " + f
		}
	}
	return ""
}

// sudoersFiles are the files @includedir /etc/sudoers.d reads: sudo skips
// names that end in ~ or contain a dot.
func sudoersFiles() []string {
	m, _ := filepath.Glob("/etc/sudoers.d/*")
	return slices.DeleteFunc(m, func(f string) bool {
		n := filepath.Base(f)
		return strings.HasSuffix(n, "~") || strings.Contains(n, ".")
	})
}
