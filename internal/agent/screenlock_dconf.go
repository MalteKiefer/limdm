package agent

import (
	"bytes"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// DCONF_PROFILE names the dconf profile a process reads. A profile without
// system-db:local drops the locked screen lock and media keys of LiMDM, and
// any user can set it for the session (~/.config/environment.d), so the
// enforced settings only hold for sessions that run with the default profile.

// managedDconfProfile: unset or the default profile, which LiMDM checks.
func managedDconfProfile(v string) bool {
	return v == "" || v == "user" || v == "/etc/dconf/profile/user"
}

// environDconfProfile reads DCONF_PROFILE from a /proc/PID/environ text.
func environDconfProfile(raw []byte) string {
	for _, kv := range bytes.Split(raw, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte("DCONF_PROFILE=")); ok {
			return string(v)
		}
	}
	return ""
}

// setsDconfProfile: a login environment file (environment.d, .pam_environment)
// sets DCONF_PROFILE to another profile.
func setsDconfProfile(content string) bool {
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "export "))
		k, v, _ := strings.Cut(l, "=")
		if f := strings.Fields(l); len(f) >= 2 && !strings.Contains(f[0], "=") {
			// .pam_environment: DCONF_PROFILE DEFAULT=x OVERRIDE=y
			k, v = f[0], strings.Join(f[1:], " ")
		}
		if strings.TrimSpace(k) == "DCONF_PROFILE" && !managedDconfProfile(strings.Trim(strings.TrimSpace(v), `"'`)) {
			return true
		}
	}
	return false
}

// dconfProfileOverrides names the users of graphical sessions whose
// processes run with another dconf profile, or whose login environment
// sets one for the next session.
func dconfProfileOverrides(sessions []graphicalSession) []string {
	users := map[uint32]string{}
	for _, s := range sessions {
		if n, err := strconv.ParseUint(s.uid, 10, 32); err == nil {
			users[uint32(n)] = s.user
		}
	}
	if len(users) == 0 {
		return nil
	}
	found := map[string]bool{}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		var st syscall.Stat_t
		name, ok := "", false
		if syscall.Stat(d, &st) == nil {
			name, ok = users[st.Uid]
		}
		if !ok || found[name] {
			continue
		}
		if raw, err := os.ReadFile(d + "/environ"); err == nil && !managedDconfProfile(environDconfProfile(raw)) {
			found[name] = true
		}
	}
	for uid, name := range users {
		if uid > math.MaxInt32 { // int(uid) below must not wrap on 32 bit
			continue
		}
		u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if err != nil || found[name] || u.HomeDir == "" {
			continue
		}
		// the user owns these files: read below the home only, no FIFO or device
		files, _ := filepath.Glob(filepath.Join(u.HomeDir, ".config/environment.d/*.conf"))
		for _, f := range append(files, filepath.Join(u.HomeDir, ".pam_environment")) {
			rel, err := filepath.Rel(u.HomeDir, f)
			if err == nil && setsDconfProfile(readUserFile(u.HomeDir, rel, int(uid))) {
				found[name] = true
				break
			}
		}
	}
	var out []string
	for name := range found {
		out = append(out, name+": dconf profile overridden (DCONF_PROFILE), the locked settings do not apply")
	}
	slices.Sort(out)
	return out
}
