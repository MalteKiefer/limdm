package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Hardening checks of the catalog. Most only report: their fix would touch
// the PAM stack, mounts, the disk header or firmware, which the agent does
// not change on its own.

// ---- core dumps ----

// coreHardLimit is the hard core limit pam_limits sets for every user:
// limits.conf first, then limits.d in name order, the last line wins.
func coreHardLimit(confs []string) string {
	v := ""
	for _, c := range confs {
		for _, l := range strings.Split(c, "\n") {
			f := strings.Fields(l)
			if len(f) >= 4 && f[0] == "*" && (f[1] == "hard" || f[1] == "-") && f[2] == "core" {
				v = f[3]
			}
		}
	}
	return v
}

// coreDumpGaps lists what besides fs.suid_dumpable lets core dumps through:
// the hard limit and, under systemd, systemd-coredump storing them.
func coreDumpGaps() []string {
	confs := []string{readFile("/etc/security/limits.conf")}
	files, _ := filepath.Glob("/etc/security/limits.d/*.conf")
	slices.Sort(files)
	for _, f := range files {
		confs = append(confs, readFile(f))
	}
	var gaps []string
	if coreHardLimit(confs) != "0" {
		gaps = append(gaps, "hard core limit is not 0")
	}
	if g := corePatternGap(readTrim(procSys + "/kernel/core_pattern")); g != "" {
		gaps = append(gaps, g)
	}
	if systemd() {
		dropins, _ := filepath.Glob("/etc/systemd/coredump.conf.d/*.conf")
		slices.Sort(dropins)
		storage := ""
		for _, f := range append([]string{"/etc/systemd/coredump.conf"}, dropins...) {
			if v := iniValue(readFile(f), "Coredump", "Storage"); v != "" {
				storage = v
			}
		}
		if storage != "none" {
			gaps = append(gaps, "systemd-coredump stores core dumps (Storage is not none)")
		}
	}
	return gaps
}

// corePatternGap: a core_pattern pipe hands every crash to a helper that
// ignores the hard limit, apport (CIS Ubuntu 1.5.5) or abrt write the full
// core dump to disk. systemd-coredump is covered by its Storage setting.
func corePatternGap(pattern string) string {
	helper, ok := strings.CutPrefix(pattern, "|")
	if !ok {
		return ""
	}
	f := strings.Fields(helper)
	if len(f) == 0 || strings.Contains(f[0], "systemd-coredump") {
		return ""
	}
	return "core_pattern pipes core dumps to " + filepath.Base(f[0])
}

const apportDefault = "/etc/default/apport"

// apportDisabled is /etc/default/apport with enabled=0.
func apportDisabled(s string) string {
	re := regexp.MustCompile(`(?m)^\s*enabled\s*=.*$`)
	if re.MatchString(s) {
		return re.ReplaceAllString(s, "enabled=0")
	}
	return strings.TrimSuffix(s, "\n") + "\nenabled=0\n"
}

// disableApport turns off Ubuntu's crash reporting: apport --stop on
// service stop restores the plain core_pattern. Other pipe helpers are
// reported only.
func disableApport() error {
	if !strings.Contains(readTrim(procSys+"/kernel/core_pattern"), "apport") {
		return nil
	}
	var err error
	if exists(apportDefault) {
		_, err = writeIfChanged(apportDefault, apportDisabled(readFile(apportDefault)), 0o644)
	}
	for _, u := range []string{"apport.service", "whoopsie.service", "apport-autoreport.path"} {
		if systemd() && unitStatus(u).file != "" {
			err = errors.Join(err, svc("disable-now", u))
		}
	}
	if strings.Contains(readTrim(procSys+"/kernel/core_pattern"), "apport") {
		err = errors.Join(err, os.WriteFile(procSys+"/kernel/core_pattern", []byte("core\n"), 0o644)) //nolint:gosec // procfs
	}
	return err
}

// ---- sudo ----

const (
	sudoLogFile       = "/var/log/sudo.log"
	sudoLogrotateFile = "/etc/logrotate.d/limdm-sudo"
	// delaycompress keeps the newest rotation readable for the log collector
	sudoLogrotate = managedHeader + sudoLogFile + ` {
    weekly
    rotate 12
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
}
`
)

// sudoLogrotateMissing: the agent's sudo log has no rotation rule although
// logrotate is installed.
func sudoLogrotateMissing() bool {
	return strings.Contains(readFile("/etc/sudoers.d/60-limdm"), sudoLogFile) && exists("/etc/logrotate.d") &&
		readFile(sudoLogrotateFile) != sudoLogrotate
}

func writeSudoLogrotate() error {
	if !exists("/etc/logrotate.d") {
		return nil // no logrotate installed
	}
	_, err := writeIfChanged(sudoLogrotateFile, sudoLogrotate, 0o644)
	return err
}

var (
	sudoNoAuth   = regexp.MustCompile(`(?m)^\s*Defaults\b[^\n#]*!\s*authenticate\b`)
	sudoNopasswd = regexp.MustCompile(`(?m)^[^#\n]*\bNOPASSWD\s*:`)
	sudoTimeout  = regexp.MustCompile(`(?m)^\s*Defaults\b[^\n#]*\btimestamp_timeout\s*=\s*(-?\d+)`)
)

// localSudoers maps the sudoers files sudo and sudo-rs read (following
// their includes) to their content, without the rules a policy declares
// (70-limdm-*): those are the allowed entries.
func localSudoers() map[string]string {
	m := map[string]string{}
	for _, f := range sudoersWalk(sudoersMains()...) {
		if !strings.HasPrefix(filepath.Base(f), "70-limdm-") {
			m[f] = readFile(f)
		}
	}
	return m
}

// sudoAuthIssues checks the sudoers files in the order sudo reads them:
// /etc/sudoers, then the drop-ins by name.
func sudoAuthIssues(files map[string]string) []string {
	var bad []string
	timeout := ""
	for _, f := range sortedKeys(files) {
		c := files[f]
		if sudoNoAuth.MatchString(c) {
			bad = append(bad, "!authenticate in "+f)
		}
		for _, m := range sudoTimeout.FindAllStringSubmatch(c, -1) {
			timeout = m[1]
		}
	}
	if n, err := strconv.Atoi(timeout); err == nil && (n < 0 || n > 15) {
		bad = append(bad, "timestamp_timeout="+timeout+" (want 0 to 15)")
	}
	return bad
}

func runSudoAuth(a *Agent) (string, string) {
	if !hasCmd("sudo") && !exists("/etc/sudoers") {
		return na, "sudo not installed"
	}
	bad := sudoAuthIssues(localSudoers())
	if g := sudoersRSGap(); g != "" {
		bad = append(bad, g)
	}
	if len(bad) > 0 {
		return fail, strings.Join(bad, ", ")
	}
	return pass, ""
}

func runSudoNopasswd(a *Agent) (string, string) {
	if !hasCmd("sudo") && !exists("/etc/sudoers") {
		return na, "sudo not installed"
	}
	files := localSudoers()
	var bad []string
	for _, f := range sortedKeys(files) {
		if sudoNopasswd.MatchString(files[f]) {
			bad = append(bad, f)
		}
	}
	if len(bad) > 0 {
		return fail, "NOPASSWD rules not declared by a policy: " + strings.Join(bad, ", ")
	}
	return pass, ""
}

// ---- PAM ----

// pamLines are the active lines of a PAM file that use module.
func pamLines(content, module string) []string {
	var out []string
	for _, l := range strings.Split(content, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") && slices.ContainsFunc(strings.Fields(t), func(f string) bool {
			return f == module || strings.HasSuffix(f, "/"+module)
		}) {
			out = append(out, t)
		}
	}
	return out
}

// pamSharedStacks are the stacks every distribution includes for logins.
var pamSharedStacks = []string{"/etc/pam.d/common-auth", "/etc/pam.d/common-password", "/etc/pam.d/system-auth",
	"/etc/pam.d/password-auth", "/etc/pam.d/base-auth", "/etc/pam.d/base-password"}

// pamStackDirs: a service file in /etc/pam.d shadows the vendor one in
// /usr/lib/pam.d (openSUSE, newer Fedora and Arch packages).
var pamStackDirs = []string{"/etc/pam.d", "/usr/lib/pam.d"}

// pamStackFiles lists the PAM service files in effect, the first directory
// winning per name. Package manager leftovers (.pacnew, .rpmsave,
// .dpkg-old, backups) are no service and skipped.
func pamStackFiles(dirs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range dirs {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			n := e.Name()
			if e.IsDir() || seen[n] || strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
				continue
			}
			seen[n] = true
			out = append(out, filepath.Join(d, n))
		}
	}
	return out
}

// runNullok reports only: removing nullok changes the login stack, an
// account without a password is locked by accounts.empty_passwords. Every
// service file counts, sudo and polkit-1 carry their own pam_unix line on
// Arch and Manjaro.
func runNullok(a *Agent) (string, string) {
	var bad []string
	for _, f := range pamStackFiles(pamStackDirs) {
		for _, l := range pamLines(readFile(f), "pam_unix.so") {
			if slices.Contains(strings.Fields(l), "nullok") {
				bad = append(bad, f)
				break
			}
		}
	}
	if len(bad) > 0 {
		return fail, "pam_unix nullok in " + strings.Join(bad, ", ")
	}
	return pass, ""
}

// ---- mounts ----

// tmpMountGaps checks /tmp and /dev/shm in a /proc/self/mounts listing.
func tmpMountGaps(mounts string) []string {
	opts := map[string]string{}
	for _, l := range strings.Split(mounts, "\n") {
		if f := strings.Fields(l); len(f) >= 4 {
			opts[f[1]] = f[3] // the last mount on a path is the visible one
		}
	}
	var gaps []string
	for _, mnt := range []string{"/tmp", "/dev/shm"} {
		o, ok := opts[mnt]
		if !ok {
			gaps = append(gaps, mnt+" is not a separate mount")
			continue
		}
		var miss []string
		for _, want := range []string{"nodev", "nosuid", "noexec"} {
			if !slices.Contains(strings.Split(o, ","), want) {
				miss = append(miss, want)
			}
		}
		if len(miss) > 0 {
			gaps = append(gaps, mnt+" without "+strings.Join(miss, ", "))
		}
	}
	return gaps
}

func runTmpMounts(a *Agent) (string, string) {
	if gaps := tmpMountGaps(readFile("/proc/self/mounts")); len(gaps) > 0 {
		return fail, strings.Join(gaps, "; ")
	}
	return pass, ""
}

// ---- LUKS key derivation ----

var (
	luks1Header = regexp.MustCompile(`(?m)^Version:\s+1\s*$`)
	dumpSlot    = regexp.MustCompile(`^\s+(\d+):\s+(\S+)`)
)

// weakKDF names why a luksDump's key slots are not memory hard, "" when
// every slot uses Argon2. Slots a systemd-tpm2, -fido2 or -pkcs11 token
// unlocks are left out: their secret is random and high entropy, so the
// KDF does not protect it, and systemd-cryptenroll always uses PBKDF2.
func weakKDF(dump string) string {
	if luks1Header.MatchString(dump) {
		return "LUKS1 (PBKDF2)"
	}
	section, cur, token := "", "", false
	pbkdf2 := map[string]bool{}
	tokenSlot := map[string]bool{}
	for _, l := range strings.Split(dump, "\n") {
		if l != "" && l[0] != ' ' && l[0] != '\t' {
			section = strings.TrimSuffix(strings.TrimSpace(l), ":")
			continue
		}
		if m := dumpSlot.FindStringSubmatch(l); m != nil {
			cur, token = m[1], strings.HasPrefix(m[2], "systemd-")
			continue
		}
		k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
		switch {
		case section == "Keyslots" && k == "PBKDF" && strings.TrimSpace(v) == "pbkdf2":
			pbkdf2[cur] = true
		case section == "Tokens" && token && strings.HasPrefix(k, "Keyslot"):
			for _, n := range strings.Fields(v) {
				tokenSlot[n] = true
			}
		case section == "Tokens" && token && k != "" && strings.Trim(k, "0123456789") == "":
			tokenSlot[k] = true // further slots of a token, one per line
		}
	}
	for s := range pbkdf2 {
		if !tokenSlot[s] {
			return "PBKDF2 key slot"
		}
	}
	return ""
}

var (
	argon2Line     = regexp.MustCompile(`(?m)^\s+PBKDF:\s+argon2`)
	grubCryptoLine = regexp.MustCompile(`(?m)^\s*GRUB_ENABLE_CRYPTODISK=["']?(y|yes|true)\b`)
)

// argon2Slot reports whether a luksDump has an Argon2 key slot.
func argon2Slot(dump string) bool { return argon2Line.MatchString(dump) }

// grubCryptodisk reports whether GRUB unlocks encrypted disks itself
// (GRUB reads PBKDF2 key slots only).
func grubCryptodisk() bool {
	for _, f := range vendorConf("default/grub", "default/grub.d", ".cfg") {
		if grubCryptoLine.MatchString(readFile(f)) {
			return true
		}
	}
	return false
}

func runDiskKDF(a *Agent) (string, string) {
	vols := luksVolumes()
	if len(vols) == 0 {
		return na, "no LUKS volume"
	}
	var bad []string
	for _, v := range vols {
		out, err := sh("cryptsetup", "luksDump", v.Path)
		if err != nil {
			return fail, v.Path + ": luksDump failed"
		}
		if w := weakKDF(out); w != "" {
			bad = append(bad, v.Path+" "+w)
		}
	}
	if len(bad) > 0 {
		return fail, strings.Join(bad, ", ") + "; convert with cryptsetup convert --type luks2 and luksConvertKey --pbkdf argon2id, unless GRUB unlocks an encrypted /boot (GRUB reads PBKDF2 only)"
	}
	return pass, "Argon2 on every key slot"
}

// ---- firmware ----

// hsiAttr is one entry of fwupdmgr security --json. Attributes without a
// level are runtime checks (Secure Boot, kernel lockdown, taint).
type hsiAttr struct {
	AppstreamID string   `json:"AppstreamId"`
	HsiLevel    int      `json:"HsiLevel"`
	Flags       []string `json:"Flags"`
}

// hostSecurityID computes the Host Security ID the way fwupd does: the
// highest level whose attributes, and those of every level below, all
// succeed. runtime lists the failing runtime attributes (the "!" suffix);
// ok is false when no attribute has a level (virtual machine).
func hostSecurityID(attrs []hsiAttr) (level int, runtime []string, ok bool) {
	for l := 1; l <= 5; l++ {
		success, failed := 0, 0
		for _, a := range attrs {
			switch {
			case a.HsiLevel != l:
			case slices.Contains(a.Flags, "success"):
				success++
			case !slices.Contains(a.Flags, "obsoleted"):
				failed++
			}
		}
		if success+failed > 0 {
			ok = true
		}
		if failed > 0 {
			break
		}
		if success > 0 {
			level = l
		}
	}
	for _, a := range attrs {
		if a.HsiLevel == 0 && slices.Contains(a.Flags, "runtime-issue") && !slices.Contains(a.Flags, "success") {
			runtime = append(runtime, a.AppstreamID)
		}
	}
	return level, runtime, ok
}

// jsonPart cuts the JSON object out of a command output that may carry
// warnings around it.
func jsonPart(out string) []byte {
	i, j := strings.Index(out, "{"), strings.LastIndex(out, "}")
	if i < 0 || j < i {
		return nil
	}
	return []byte(out[i : j+1])
}

// fwupdJSON runs a fwupdmgr subcommand with JSON output into v. Older
// fwupd lacks --no-unreported-check: the command is retried without it.
func fwupdJSON(v any, args ...string) bool {
	for _, extra := range [][]string{{"--json", "--no-unreported-check"}, {"--json"}} {
		out, _ := sh("fwupdmgr", append(slices.Clone(args), extra...)...)
		if json.Unmarshal(jsonPart(out), v) == nil {
			return true
		}
	}
	return false
}

// runFirmwareHSI reads the machine readable report: the text output is
// localized and colored. Runtime issues (the "!" suffix) fail the check.
func runFirmwareHSI(a *Agent) (string, string) {
	if !hasCmd("fwupdmgr") {
		return na, "fwupd not installed"
	}
	var r struct{ SecurityAttributes []hsiAttr }
	if !fwupdJSON(&r, "security") {
		return na, "fwupd gives no machine readable security report (fwupd too old)"
	}
	level, runtime, ok := hostSecurityID(r.SecurityAttributes)
	if !ok {
		return na, "fwupd reports no Host Security ID (virtual machine or unsupported platform)"
	}
	id := "HSI:" + strconv.Itoa(level)
	if len(runtime) > 0 {
		id += "!"
	}
	switch {
	case level == 0:
		return fail, id + ", the firmware lacks basic protections (fwupdmgr security lists them)"
	case len(runtime) > 0:
		return fail, id + ", runtime issues: " + strings.Join(runtime, ", ")
	}
	return pass, id
}

// ---- SSH file permissions ----

// sshModeOK: configuration readable by root only, private host keys at
// most group readable (the ssh_keys group of Fedora).
func sshModeOK(mode os.FileMode, key bool) bool {
	if key {
		return mode.Perm()&0o137 == 0
	}
	return mode.Perm()&0o077 == 0
}

func sshPermFiles() (conf, keys []string) {
	conf, _ = filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	conf = append([]string{"/etc/ssh/sshd_config"}, conf...)
	// openSUSE vendor files; absent paths are skipped by the callers
	vendor, _ := filepath.Glob("/usr/etc/ssh/sshd_config.d/*.conf")
	conf = append(append(conf, "/usr/etc/ssh/sshd_config"), vendor...)
	keys, _ = filepath.Glob("/etc/ssh/ssh_host_*_key")
	return
}

var sshDir = "/etc/ssh/" // a variable for tests

// sshPermTarget resolves path. A symlink out of /etc/ssh (the systemd
// userdb drop-in links to /usr/lib) points at a package file: it holds no
// secrets, the package manager owns its mode, so it only must not be
// writable by others and is never changed (vendor true).
func sshPermTarget(path string) (target string, st os.FileInfo, vendor bool, err error) {
	target = path
	if lst, err := os.Lstat(path); err == nil && lst.Mode()&os.ModeSymlink != 0 {
		if target, err = filepath.EvalSymlinks(path); err != nil {
			return "", nil, false, err
		}
		vendor = !strings.HasPrefix(target, sshDir)
	}
	st, err = os.Stat(target)
	return target, st, vendor, err
}

// sshPermProblem is why path is not protected, "" when it is or is absent.
func sshPermProblem(path string, key bool) string {
	target, st, vendor, err := sshPermTarget(path)
	if err != nil {
		return ""
	}
	if target != path {
		path += " (" + target + ")"
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s.Uid != 0 {
		return path + " not owned by root"
	}
	if vendor && st.Mode().Perm()&0o022 != 0 || !vendor && !sshModeOK(st.Mode(), key) {
		return fmt.Sprintf("%s mode %04o", path, st.Mode().Perm())
	}
	return ""
}

func runSSHPerms(a *Agent) (string, string) {
	if sshdBinary() == "" {
		return na, "no SSH server installed"
	}
	conf, keys := sshPermFiles()
	var bad []string
	for _, f := range conf {
		if p := sshPermProblem(f, false); p != "" {
			bad = append(bad, p)
		}
	}
	for _, f := range keys {
		if p := sshPermProblem(f, true); p != "" {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		return fail, strings.Join(bad, ", ")
	}
	return pass, ""
}

func fixSSHPerms(a *Agent) error {
	conf, keys := sshPermFiles()
	var errs []error
	fix := func(f string, mask os.FileMode) {
		f, st, vendor, err := sshPermTarget(f)
		if err != nil || vendor {
			return // a package file outside /etc/ssh is reported, never changed
		}
		if s, ok := st.Sys().(*syscall.Stat_t); ok && s.Uid != 0 {
			errs = append(errs, os.Chown(f, 0, -1))
		}
		if st.Mode().Perm()&mask != 0 {
			errs = append(errs, os.Chmod(f, st.Mode().Perm()&^mask))
		}
	}
	for _, f := range conf {
		fix(f, 0o077)
	}
	for _, f := range keys {
		fix(f, 0o137)
	}
	return errors.Join(errs...)
}
