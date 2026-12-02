package agent

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ---- chpasswd ----

// shadowHash is the password field of name in /etc/shadow, "" when missing.
func shadowHash(name string) string {
	for _, f := range shadowEntries() {
		if f[0] == name {
			return f[1]
		}
	}
	return ""
}

// chpasswdVerified runs chpasswd and reads the hash back: where the
// chpasswd PAM service sets nothing (Void: password pam_permit) chpasswd
// exits 0 and keeps the old hash. Then chpasswd hashes itself (-c, no PAM).
func chpasswdVerified(name string, hash func(string) string, chpasswd func(args ...string) (string, error)) error {
	before := hash(name)
	for _, args := range [][]string{nil, {"-c", "SHA512"}} {
		if out, err := chpasswd(args...); err != nil {
			return errors.New("chpasswd: " + lastLines(out, 2))
		}
		if hash(name) != before {
			return nil
		}
	}
	return errors.New("chpasswd exited 0 but the password in /etc/shadow did not change")
}

// ---- PAM service stacks ----

// pamServiceFile is the file PAM reads for a service or include name, ""
// when there is none.
func pamServiceFile(name string) string {
	if strings.HasPrefix(name, "/") {
		if exists(name) {
			return name
		}
		return ""
	}
	for _, d := range pamStackDirs {
		if f := filepath.Join(d, name); exists(f) {
			return f
		}
	}
	return ""
}

func pamReadService(name string) string {
	if f := pamServiceFile(name); f != "" {
		return readFile(f)
	}
	return ""
}

// pamExpand returns the active lines of a PAM service with include,
// substack and @include replaced by the lines of the named file (only the
// lines of the same type for include and substack).
func pamExpand(read func(string) string, name, typ string, depth int) []string {
	if depth > 8 {
		return nil
	}
	var out []string
	for _, l := range strings.Split(read(name), "\n") {
		t := strings.TrimSpace(l)
		f := strings.Fields(t)
		if len(f) == 0 || strings.HasPrefix(t, "#") {
			continue
		}
		if f[0] == "@include" {
			if len(f) >= 2 {
				out = append(out, pamExpand(read, f[1], typ, depth+1)...)
			}
			continue
		}
		ty := strings.TrimPrefix(f[0], "-")
		if typ != "" && ty != typ {
			continue
		}
		if len(f) >= 3 && (f[1] == "include" || f[1] == "substack") {
			out = append(out, pamExpand(read, f[2], ty, depth+1)...)
			continue
		}
		out = append(out, t)
	}
	return out
}

// pamService is the expanded stack of a service, joined for pamLines.
func pamService(name string) string {
	return strings.Join(pamExpand(pamReadService, name, "", 0), "\n")
}

// pamPhaseLines are the lines of stack of type phase that use module.
func pamPhaseLines(stack, phase, module string) []string {
	var out []string
	for _, l := range pamLines(stack, module) {
		if strings.TrimPrefix(strings.Fields(l)[0], "-") == phase {
			out = append(out, l)
		}
	}
	return out
}

// ---- pam_pwquality in the passwd service ----

// passwdHasPWQuality: the passwd service (also behind GNOME Settings) runs
// pam_pwquality. Void ships a passwd file with its own pam_unix line that
// does not include system-auth. Without a passwd service the shared stacks
// decide.
func passwdHasPWQuality() bool {
	if pamServiceFile("passwd") == "" {
		return pamHasPWQuality()
	}
	return len(pamPhaseLines(pamService("passwd"), "password", "pam_pwquality.so")) > 0
}

// fixPasswdPWQuality puts pam_pwquality into /etc/pam.d/passwd where it
// does not reach the shared stack.
func fixPasswdPWQuality() error {
	const f = "/etc/pam.d/passwd"
	if pamServiceFile("passwd") != f || passwdHasPWQuality() {
		return nil
	}
	next, err := insertPWQuality(readFile(f))
	if err != nil {
		return fmt.Errorf("%s: %w", f, err)
	}
	_, err = writeIfChanged(f, next, 0o644)
	return err
}

// ---- su ----

// suServices are the PAM services of util-linux su: "su -" uses su-l.
var suServices = []string{"su", "su-l"}

func runSuRestricted(a *Agent) (string, string) {
	var bad []string
	found := false
	for _, s := range suServices {
		f := pamServiceFile(s)
		if f == "" {
			continue
		}
		found = true
		if !suRestricted(pamService(s)) {
			bad = append(bad, f)
		}
	}
	switch {
	case !found:
		return na, "no PAM su configuration"
	case len(bad) > 0:
		return fail, "no auth required pam_wheel.so use_uid in " + strings.Join(bad, ", ") + suExposure(shadowHash("root"))
	}
	return pass, ""
}

// suExposure says who can use an unrestricted su: with root locked
// (Fedora, Ubuntu) nobody until root gets a password.
func suExposure(rootHash string) string {
	if !usableHash(rootHash) {
		return " (root is locked; su would be open to everyone once root gets a password)"
	}
	return " (anyone who knows the root password can use su)"
}

// ---- faillock per service ----

// faillockServices are the services that authenticate with a password.
// On Void su, su-l and polkit-1 carry their own pam_unix line.
var faillockServices = []string{"login", "gdm-password", "sshd", "sudo", "su", "su-l", "polkit-1"}

// faillockStackGap lists what an expanded service stack lacks for a
// lockout: pam_faillock preauth before the first auth pam_unix, authfail
// after it and the account line. "" when it complies or has no pam_unix
// auth.
func faillockStackGap(stack string) string {
	unix, pre, authfail, acct := -1, -1, -1, false
	for i, l := range strings.Split(stack, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		ty := strings.TrimPrefix(f[0], "-")
		fl := len(pamLines(l, "pam_faillock.so")) > 0
		switch {
		case ty == "auth" && unix < 0 && len(pamLines(l, "pam_unix.so")) > 0:
			unix = i
		case ty == "auth" && fl && pre < 0 && slices.Contains(f, "preauth"):
			pre = i
		case ty == "auth" && fl && slices.Contains(f, "authfail"):
			authfail = i
		case ty == "account" && fl:
			acct = true
		}
	}
	if unix < 0 {
		return ""
	}
	var miss []string
	if pre < 0 || pre > unix {
		miss = append(miss, "auth pam_faillock.so preauth before pam_unix")
	}
	if authfail < unix {
		miss = append(miss, "auth pam_faillock.so authfail after pam_unix")
	}
	if !acct {
		miss = append(miss, "account pam_faillock.so")
	}
	return strings.Join(miss, ", ")
}

// runFaillock reports only: the lockout belongs to the login stack, which
// the agent does not change. Every password service counts, since su and
// polkit-1 often have their own auth lines.
func runFaillock(a *Agent) (string, string) {
	var all strings.Builder
	var svc []string
	for _, s := range faillockServices {
		f := pamServiceFile(s)
		if f == "" {
			continue
		}
		st := pamService(s)
		all.WriteString(st + "\n")
		if g := faillockStackGap(st); g != "" {
			svc = append(svc, s+" ("+f+") needs "+g)
		}
	}
	if all.Len() == 0 {
		for _, f := range pamSharedStacks {
			all.WriteString(readFile(f) + "\n")
		}
	}
	gaps := faillockGaps(all.String(), readFile("/etc/security/faillock.conf"))
	if len(pamLines(all.String(), "pam_faillock.so")) > 0 {
		gaps = append(gaps, svc...)
	}
	if len(gaps) > 0 && authselectManaged() {
		gaps = append(gaps, "authselect enable-feature with-faillock")
	}
	if len(gaps) > 0 {
		return fail, strings.Join(gaps, "; ")
	}
	return pass, ""
}

// ---- pam_umask ----

// pamUmaskGaps lists session pam_umask lines that weaken the umask: an
// umask= argument weaker than 027, or the usergroups argument, which
// copies the owner bits to the group for user private groups (027
// becomes 007). pam_umask never reads USERGROUPS_ENAB (Linux PAM 1.7: only
// UMASK from login.defs), so only the argument counts.
func pamUmaskGaps(defs map[string]string, files map[string]string) []string {
	var gaps []string
	for _, f := range sortedKeys(files) {
		for _, l := range pamPhaseLines(files[f], "session", "pam_umask.so") {
			fl := strings.Fields(l)
			mask, explicit := defs["UMASK"], false
			for _, a := range fl {
				if v, ok := strings.CutPrefix(a, "umask="); ok {
					mask, explicit = v, true
				}
			}
			if explicit && !umaskStrict(mask) {
				gaps = append(gaps, "pam_umask umask="+mask+" in "+f)
				continue
			}
			n, err := strconv.ParseUint(mask, 8, 32)
			if !slices.Contains(fl, "usergroups") || err != nil {
				continue
			}
			if eff := n&^0o070 | (n>>3)&0o070; eff&0o027 != 0o027 {
				gaps = append(gaps, fmt.Sprintf("pam_umask usergroups in %s turns umask %s into %04o for user private groups", f, mask, eff))
			}
		}
	}
	return gaps
}

// ---- password aging of existing accounts ----

func usableHash(h string) bool {
	return h != "" && !strings.HasPrefix(h, "!") && !strings.HasPrefix(h, "*")
}

// accountAgingGaps lists accounts with a usable password whose aging
// breaks CIS 5.4.1.1 to 5.4.1.6: max 1 to 365, min at least 1, warn at
// least 7, inactive 0 to 45 days and a last change date that is set
// (empty turns aging off, shadow(5)) and not after today (days since
// 1970).
func accountAgingGaps(shadow [][]string, today int) []string {
	var out []string
	or := func(s string) string {
		if s == "" {
			return "unset"
		}
		return s
	}
	for _, f := range shadow {
		if len(f) < 7 || !usableHash(f[1]) {
			continue
		}
		var p []string
		switch n := atoiOr(f[2], -1); {
		case f[2] == "":
			p = append(p, "last change never set, aging off")
		case n > today:
			p = append(p, "last change "+f[2]+" in the future")
		}
		if n := atoiOr(f[4], -1); n < 1 || n > 365 {
			p = append(p, "max "+or(f[4]))
		}
		if atoiOr(f[3], 0) < 1 {
			p = append(p, "min "+or(f[3]))
		}
		if atoiOr(f[5], 0) < 7 {
			p = append(p, "warn "+or(f[5]))
		}
		if n := atoiOr(f[6], -1); n < 0 || n > 45 {
			p = append(p, "inactive "+or(f[6]))
		}
		if len(p) > 0 {
			out = append(out, f[0]+" ("+strings.Join(p, ", ")+")")
		}
	}
	return out
}

// useraddInactive is INACTIVE of /etc/default/useradd, "" when unset.
func useraddInactive(content string) string {
	v := ""
	for _, l := range strings.Split(content, "\n") {
		if k, val, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == "INACTIVE" {
			v = strings.TrimSpace(val)
		}
	}
	return v
}

// runAging reports only: login.defs reaches every account created later,
// the accounts of the desktop login too, whose expired password would
// force a change at the next login. chage changes existing accounts.
func runAging(a *Agent) (string, string) {
	defs, files := loginDefsMerged()
	var gaps []string
	if len(files) > 0 {
		if g := agingGaps(defs); len(g) > 0 {
			gaps = append(gaps, strings.Join(g, ", ")+" in "+strings.Join(files, ", "))
		}
	}
	if v := useraddInactive(readFile("/etc/default/useradd")); atoiOr(v, -1) < 0 || atoiOr(v, -1) > 45 {
		if v == "" {
			v = "unset"
		}
		gaps = append(gaps, "INACTIVE="+v+" in /etc/default/useradd (want 0 to 45, useradd -D -f 45)")
	}
	if acc := accountAgingGaps(shadowEntries(), int(time.Now().Unix()/86400)); len(acc) > 0 {
		hint := "chage --maxdays 365 --mindays 1 --warndays 7 --inactive 45"
		if strings.Contains(strings.Join(acc, ","), "last change") {
			hint += ", with --lastday $(date +%F) where the last change is unset or in the future"
		}
		if len(acc) > 10 {
			acc = append(acc[:10], fmt.Sprintf("and %d more", len(acc)-10))
		}
		gaps = append(gaps, "accounts "+strings.Join(acc, ", ")+" ("+hint+")")
	}
	switch {
	case len(gaps) > 0:
		return fail, strings.Join(gaps, "; ")
	case len(files) == 0:
		return na, "no login.defs"
	}
	return pass, ""
}

// ---- password hashing ----

// hashGaps: ENCRYPT_METHOD (used by chpasswd, newusers and pam_unix
// without a hash option) is SHA512 or YESCRYPT, and no pam_unix password
// line asks for a weak hash.
func hashGaps(defs map[string]string, defsFiles []string, pam map[string]string) []string {
	var gaps []string
	if m := strings.ToUpper(defs["ENCRYPT_METHOD"]); m != "SHA512" && m != "YESCRYPT" {
		if m == "" {
			m = "unset"
		}
		where := "login.defs"
		if len(defsFiles) > 0 {
			where = strings.Join(defsFiles, ", ")
		}
		gaps = append(gaps, "ENCRYPT_METHOD "+m+" in "+where+" (want SHA512 or YESCRYPT)")
	}
	for _, f := range sortedKeys(pam) {
		for _, l := range pamPhaseLines(pam[f], "password", "pam_unix.so") {
			for _, w := range strings.Fields(l) {
				if slices.Contains(pamUnixHashes, w) && !slices.Contains(strongPamHashes, w) {
					gaps = append(gaps, "pam_unix "+w+" in "+f)
				}
			}
		}
	}
	return gaps
}

// pamUnixHashes are the hash options of pam_unix; CIS 5.3.3.4.3 allows
// sha512 and yescrypt (gost_yescrypt is yescrypt with a GOST hash).
var (
	pamUnixHashes   = []string{"md5", "bigcrypt", "descrypt", "sha256", "sha512", "blowfish", "gost_yescrypt", "yescrypt"}
	strongPamHashes = []string{"sha512", "yescrypt", "gost_yescrypt"}
)

// weakHashAccounts lists accounts with a usable password not stored as
// SHA512 ($6$) or yescrypt ($y$, $gy$); they need a password change.
func weakHashAccounts(shadow [][]string) []string {
	var out []string
	for _, f := range shadow {
		h := f[1]
		if usableHash(h) && !strings.HasPrefix(h, "$6$") && !strings.HasPrefix(h, "$y$") && !strings.HasPrefix(h, "$gy$") {
			out = append(out, f[0])
		}
	}
	return out
}

// runPasswordHash reports only: the hash method applies to the next
// password change.
func runPasswordHash(a *Agent) (string, string) {
	defs, files := loginDefsMerged()
	gaps := hashGaps(defs, files, readAll(pamStackFiles(pamStackDirs)))
	if acc := weakHashAccounts(shadowEntries()); len(acc) > 0 {
		gaps = append(gaps, "accounts with a weak password hash (set a new password): "+strings.Join(acc, ", "))
	}
	if len(gaps) > 0 {
		return fail, strings.Join(gaps, ", ")
	}
	return pass, ""
}

// ---- cron ----

// cronDaemons are the schedulers that read /etc/crontab or the cron
// directories (busybox installs a crond link).
var cronDaemons = []string{"crond", "cron", "fcron", "snooze", "anacron"}

func cronInstalled() bool {
	return slices.ContainsFunc(cronDaemons, hasCmd)
}

// ---- bash rc of Void and Gentoo ----

const bashrcDir = "/etc/bash/bashrc.d"

// bashrcTmout sets TMOUT for interactive non-login shells unless a login
// profile already made it read only (setting it again would print an
// error).
const bashrcTmout = managedHeader + `case $(readonly -p) in
*" TMOUT="*) ;;
*) TMOUT=900; readonly TMOUT; export TMOUT ;;
esac
`

// bashrcFiles: /etc/bash/bashrc sources /etc/bash/bashrc.d/*.sh for every
// interactive shell.
func bashrcFiles() []string {
	var out []string
	if f := confRoot + "/etc/bash/bashrc"; exists(f) {
		out = append(out, f)
	}
	files, _ := filepath.Glob(confRoot + bashrcDir + "/*.sh")
	return append(out, files...)
}
