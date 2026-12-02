package agent

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// capList shortens a list for a check detail.
func capList(l []string, n int) []string {
	if len(l) > n {
		return append(l[:n:n], fmt.Sprintf("and %d more", len(l)-n))
	}
	return l
}

// ---- session umask ----

// weakSessionUmasks samples the umask of running sessions of accounts from
// uidMin up: systemd user managers and login shells (argv[0] starts with
// "-"). It lists "uid N name umask" once per uid and umask weaker than 027.
func weakSessionUmasks(proc string, uidMin int) []string {
	entries, _ := os.ReadDir(proc)
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		pid := e.Name()
		if pid == "" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		var name, uid, mask string
		for _, l := range strings.Split(readFile(filepath.Join(proc, pid, "status")), "\n") {
			k, v, _ := strings.Cut(l, ":")
			switch f := strings.Fields(v); {
			case len(f) == 0:
			case k == "Name":
				name = f[0]
			case k == "Uid":
				uid = f[0]
			case k == "Umask":
				mask = f[0]
			}
		}
		argv0, _, _ := strings.Cut(readFile(filepath.Join(proc, pid, "cmdline")), "\x00")
		n, err := strconv.ParseUint(mask, 8, 32)
		if err != nil || atoiOr(uid, -1) < uidMin || name != "systemd" && !strings.HasPrefix(argv0, "-") || n&0o027 == 0o027 {
			continue
		}
		if k := uid + " " + mask; !seen[k] {
			seen[k] = true
			out = append(out, "uid "+uid+" "+name+" "+mask)
		}
	}
	slices.Sort(out)
	return out
}

// ---- authselect ----

// authselectManaged: authselect owns the shared stacks (Fedora, RHEL), so
// hand edits are reverted and features are the way to change them.
func authselectManaged() bool {
	t, err := os.Readlink("/etc/pam.d/system-auth")
	return err == nil && strings.Contains(t, "authselect")
}

// vendorNullok are service files a package ships with nullok that no
// authselect feature changes (sssd's offline check of local passwords).
var vendorNullok = []string{"sssd-shadowutils"}

// nullokResult splits the files with pam_unix nullok into the ones that
// count and vendor files that only matter while an account has an empty
// password (accounts.empty_passwords locks those).
func nullokResult(files []string, emptyPasswords, authselect bool) (string, string) {
	var bad, vendor []string
	for _, f := range files {
		if !emptyPasswords && slices.Contains(vendorNullok, filepath.Base(f)) {
			vendor = append(vendor, f)
			continue
		}
		bad = append(bad, f)
	}
	note := ""
	if len(vendor) > 0 {
		note = "nullok in " + strings.Join(vendor, ", ") + " ignored: package file, no account has an empty password"
	}
	if len(bad) == 0 {
		return pass, note
	}
	d := "pam_unix nullok in " + strings.Join(bad, ", ")
	if authselect {
		d += " (authselect enable-feature without-nullok)"
	}
	if note != "" {
		d += "; " + note
	}
	return fail, d
}

// ---- polkit ----

// polkitGaps lists local polkit rules (JavaScript rules.d in /etc and
// localauthority .pkla files) that answer yes without authentication for
// every action or for the root actions (polkitRootActions, shellguard.go), and members of systemd's empower
// group, whose vendor rule allows every action.
func polkitGaps(rules, pkla map[string]string, empower []string) []string {
	var gaps []string
	for _, f := range sortedKeys(rules) {
		c := rules[f]
		if strings.Contains(c, "polkit.Result.YES") && (!strings.Contains(c, "action.id") ||
			slices.ContainsFunc(polkitRootActions, func(a string) bool { return strings.Contains(c, a) })) {
			gaps = append(gaps, "polkit rule returns YES for root actions in "+f)
		}
	}
	for _, f := range sortedKeys(pkla) {
		if pklaGrantsRoot(pkla[f]) {
			gaps = append(gaps, "polkit .pkla grants root actions without a password in "+f)
		}
	}
	if len(empower) > 0 {
		gaps = append(gaps, "members of group empower (every polkit action without a password): "+strings.Join(empower, ", "))
	}
	return gaps
}

// pklaGrantsRoot: a section whose Action globs match a root action and
// whose ResultAny, ResultInactive or ResultActive is yes.
func pklaGrantsRoot(content string) bool {
	check := func(actions string, yes bool) bool {
		if !yes {
			return false
		}
		for _, g := range strings.Split(actions, ";") {
			for _, a := range polkitRootActions {
				if ok, _ := path.Match(strings.TrimSpace(g), a); ok {
					return true
				}
			}
		}
		return false
	}
	actions, yes := "", false
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			if check(actions, yes) {
				return true
			}
			actions, yes = "", false
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		switch {
		case !ok:
		case k == "Action":
			actions = v
		case strings.HasPrefix(k, "Result") && strings.EqualFold(strings.TrimSpace(v), "yes"):
			yes = true
		}
	}
	return check(actions, yes)
}

// runPolkit reports only: polkit rules belong to the admin and the
// vendor rules in /usr/share are left out.
func runPolkit(a *Agent) (string, string) {
	if !exists("/etc/polkit-1") && !exists("/usr/share/polkit-1") {
		return na, "polkit not installed"
	}
	rf, _ := filepath.Glob("/etc/polkit-1/rules.d/*.rules")
	pf, _ := filepath.Glob("/etc/polkit-1/localauthority/*/*.pkla")
	vf, _ := filepath.Glob("/var/lib/polkit-1/localauthority/*/*.pkla")
	var empower []string
	if exists("/usr/share/polkit-1/rules.d/empower.rules") {
		empower = groupMembers("empower")
	}
	if gaps := polkitGaps(readAll(rf), readAll(append(pf, vf...)), empower); len(gaps) > 0 {
		return fail, strings.Join(gaps, ", ")
	}
	return pass, ""
}

// ---- login banners ----

var bannerPerms = []permSpec{{"/etc/motd", 0o644, false}, {"/etc/issue", 0o644, false}, {"/etc/issue.net", 0o644, false}}

// bannerEscape matches the getty escapes for the OS, release, machine and
// version (\s \r \m \v).
var bannerEscape = regexp.MustCompile(`\\[mrsv]`)

// bannerGaps checks the banner texts (path to content, missing files left
// out) against CIS 1.6.1 to 1.6.3: /etc/issue says something and no text
// names the OS (os-release ID) or uses the escapes for it.
func bannerGaps(files map[string]string, osID string) []string {
	var gaps []string
	if c, ok := files["/etc/issue"]; !ok || strings.TrimSpace(c) == "" {
		gaps = append(gaps, "/etc/issue is empty")
	}
	var name *regexp.Regexp
	if osID != "" {
		name = regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(osID) + `\b`)
	}
	for _, f := range sortedKeys(files) {
		if bannerEscape.MatchString(files[f]) || name != nil && name.MatchString(files[f]) {
			gaps = append(gaps, f+" shows the OS or kernel version")
		}
	}
	return gaps
}

// sshBannerGap is CIS 5.1.5 for the sshd -T value of banner.
func sshBannerGap(v string) string {
	switch {
	case v == "" || v == "none":
		return "sshd Banner none"
	case exists(v) && strings.TrimSpace(readFile(v)) == "":
		return "sshd Banner " + v + " is empty"
	}
	return ""
}

// runBanners reports only: the banner declaration (com.limdm.banner)
// writes the texts and points sshd at /etc/issue.net. Fedora links
// /etc/issue to the vendor file in /usr/lib, which is checked through the
// link.
func runBanners(a *Agent) (string, string) {
	files := map[string]string{}
	for _, s := range bannerPerms {
		if exists(s.path) {
			files[s.path] = readFile(s.path)
		}
	}
	gaps := bannerGaps(files, parseOSRelease(readFile("/etc/os-release"))["ID"])
	if bin := sshdBinary(); bin != "" && os.MkdirAll("/run/sshd", 0o755) == nil { //nolint:gosec // sshd privilege separation dir
		if got, err := sshdGlobal(bin); err == nil {
			if g := sshBannerGap(got["banner"]); g != "" {
				gaps = append(gaps, g)
			}
		}
	}
	p, _ := permGaps(bannerPerms)
	gaps = append(gaps, p...)
	if len(gaps) > 0 {
		return fail, strings.Join(gaps, ", ") + " (declare com.limdm.banner)"
	}
	return pass, ""
}

// ---- account database integrity ----

// dbLines are the colon separated entries of passwd, group or shadow; NIS
// compat lines (+, -) are no entries.
func dbLines(content string) [][]string {
	var out [][]string
	for _, l := range strings.Split(content, "\n") {
		if l == "" || l[0] == '+' || l[0] == '-' || l[0] == '#' {
			continue
		}
		out = append(out, strings.Split(l, ":"))
	}
	return out
}

// duplicates lists the values of column col that occur more than once.
func duplicates(entries [][]string, col int, what string) []string {
	by := map[string][]string{}
	var order []string
	for _, f := range entries {
		if len(f) <= col {
			continue
		}
		if by[f[col]] == nil {
			order = append(order, f[col])
		}
		by[f[col]] = append(by[f[col]], f[0])
	}
	var out []string
	for _, k := range order {
		if len(by[k]) > 1 {
			out = append(out, "duplicate "+what+" "+k+" ("+strings.Join(by[k], ", ")+")")
		}
	}
	return out
}

// integrityGaps checks passwd and group like pwck and grpck (CIS 7.2.1
// and 7.2.3 to 7.2.8): every password is in shadow, every primary group
// exists, no UID, GID, user or group name repeats and the shadow group has
// no members.
func integrityGaps(passwd, group string) []string {
	pw, gr := dbLines(passwd), dbLines(group)
	var gaps []string
	gids := map[string]bool{}
	shadowGID := ""
	for _, g := range gr {
		if len(g) >= 3 {
			gids[g[2]] = true
		}
		if len(g) >= 4 && g[0] == "shadow" {
			shadowGID = g[2]
			if g[3] != "" {
				gaps = append(gaps, "group shadow has members: "+g[3])
			}
		}
	}
	for _, f := range pw {
		if len(f) < 4 {
			continue
		}
		if f[1] != "x" {
			gaps = append(gaps, f[0]+" has no shadowed password")
		}
		if !gids[f[3]] {
			gaps = append(gaps, f[0]+" has primary GID "+f[3]+", which is not in /etc/group")
		}
		if shadowGID != "" && f[3] == shadowGID {
			gaps = append(gaps, f[0]+" has the shadow group as primary group")
		}
	}
	gaps = append(gaps, duplicates(pw, 2, "UID")...)
	gaps = append(gaps, duplicates(gr, 2, "GID")...)
	gaps = append(gaps, duplicates(pw, 0, "user name")...)
	return append(gaps, duplicates(gr, 0, "group name")...)
}

// loginShells are the shells of /etc/shells that allow a login.
func loginShells(content string) []string {
	var out []string
	for _, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "/") && !strings.HasSuffix(l, "nologin") && !strings.HasSuffix(l, "/false") {
			out = append(out, l)
		}
	}
	return out
}

// homeGaps checks the homes of interactive accounts (a shell of
// loginShells) for CIS 7.2.9 and 7.2.10: the directory exists, the
// account owns it and group and others cannot write or open it (750).
func homeGaps(passwd string, shells []string) []string {
	var gaps []string
	for _, f := range dbLines(passwd) {
		if len(f) < 7 || !slices.Contains(shells, f[6]) || f[5] == "" || f[5] == "/" {
			continue
		}
		st, uid, _, ok := statOwner(f[5])
		switch {
		case !ok:
			gaps = append(gaps, "home of "+f[0]+" ("+f[5]+") is missing")
		case !st.IsDir():
			gaps = append(gaps, "home of "+f[0]+" ("+f[5]+") is no directory")
		default:
			if strconv.Itoa(uid) != f[2] {
				gaps = append(gaps, f[5]+" is not owned by "+f[0])
			}
			if st.Mode().Perm()&0o027 != 0 {
				gaps = append(gaps, fmt.Sprintf("%s mode %04o (want 0750 or stricter)", f[5], st.Mode().Perm()))
			}
		}
	}
	return gaps
}

// runIntegrity reports only: renumbering accounts or groups and changing
// homes are decisions for the admin.
func runIntegrity(a *Agent) (string, string) {
	passwd := readFile("/etc/passwd")
	gaps := integrityGaps(passwd, readFile("/etc/group"))
	gaps = append(gaps, homeGaps(passwd, loginShells(readFile("/etc/shells")))...)
	if len(gaps) > 0 {
		return fail, strings.Join(capList(gaps, 15), ", ")
	}
	return pass, ""
}
