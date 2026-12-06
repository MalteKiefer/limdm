package agent

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Baseline checks of the catalog: firmware updates, kernel lockdown, the
// effective reverse path and router advertisement settings, account
// defaults, file permissions and the GDM login banner.

// ---- firmware updates ----

const fwupdRefreshTimer = "fwupd-refresh.timer"

// pendingFirmware lists "device version" for every device of a fwupdmgr
// get-updates --json report with an update.
func pendingFirmware(r fwupdUpdates) []string {
	var out []string
	for _, d := range r.Devices {
		if len(d.Releases) > 0 {
			out = append(out, d.Name+" "+d.Releases[0].Version)
		}
	}
	return out
}

type fwupdUpdates struct {
	Devices []struct {
		Name     string
		Releases []struct{ Version string }
	}
}

// runFirmwareUpdates fails while firmware updates (UEFI, dbx, ME, device
// firmware) are pending, or while fwupd never refreshes its metadata: then
// no update is visible at all (the timer is disabled on Arch and Manjaro).
func runFirmwareUpdates(a *Agent) (string, string) {
	if !hasCmd("fwupdmgr") {
		return na, "fwupd not installed"
	}
	var gaps []string
	// a disabled timer counts only without current metadata: on Fedora
	// GNOME Software refreshes it and the timer is off by preset
	var remotes fwupdRemotes
	if !fwupdJSON(&remotes, "get-remotes") {
		if systemd() && unitStatus(fwupdRefreshTimer).file == "disabled" {
			gaps = append(gaps, fwupdRefreshTimer+" disabled, the update metadata is never refreshed")
		}
	} else if g := fwupdMetadataGap(remotes, time.Now()); g != "" {
		if systemd() && unitStatus(fwupdRefreshTimer).file == "disabled" {
			g += " (" + fwupdRefreshTimer + " disabled)"
		}
		gaps = append(gaps, g)
	}
	var r fwupdUpdates
	if !fwupdJSON(&r, "get-updates") {
		if len(gaps) == 0 {
			return na, "fwupd gives no machine readable update list (fwupd too old)"
		}
	} else if p := pendingFirmware(r); len(p) > 0 {
		gaps = append(gaps, "firmware updates pending: "+strings.Join(p, ", ")+firmwareUpdateHint(a != nil && a.storeLocked()))
	}
	if len(gaps) > 0 {
		return fail, strings.Join(gaps, "; ")
	}
	return pass, "no firmware update pending"
}

// firmwareUpdateHint: with the store lock on users may not run fwupd, IT
// installs firmware with an IT script (it runs as root).
func firmwareUpdateHint(storeLocked bool) string {
	if storeLocked {
		return " (store lock on: IT installs it, fwupdmgr update in an IT script)"
	}
	return " (fwupdmgr update)"
}

// fwupdMetadataMaxAge: the refresh timer runs daily, metadata older than
// this means the refresh keeps failing (proxy, offline).
const fwupdMetadataMaxAge = 14 * 24 * time.Hour

type fwupdRemotes struct {
	Remotes []struct {
		ID            string `json:"Id"`
		Kind          string
		Enabled       bool
		Mtime         int64
		FilenameCache string
	}
}

// fwupdMetadataGap: without current metadata from an enabled download
// remote (LVFS) fwupd cannot know of any update, so an empty update list
// says nothing.
func fwupdMetadataGap(r fwupdRemotes, now time.Time) string {
	newest, enabled := int64(0), false
	for _, rm := range r.Remotes {
		if rm.Kind != "download" || !rm.Enabled {
			continue
		}
		enabled = true
		m := rm.Mtime
		if m <= 0 && rm.FilenameCache != "" {
			if fi, err := os.Stat(rm.FilenameCache); err == nil {
				m = fi.ModTime().Unix()
			}
		}
		newest = max(newest, m)
	}
	switch {
	case !enabled:
		return "no firmware download remote (LVFS) is enabled, updates stay unknown"
	case newest <= 0:
		return "fwupd has never downloaded firmware metadata, updates are unknown"
	case now.Sub(time.Unix(newest, 0)) > fwupdMetadataMaxAge:
		return "firmware metadata is older than 14 days (last refresh " + time.Unix(newest, 0).UTC().Format(time.DateOnly) + ")"
	}
	return ""
}

// fixFirmwareUpdates enables the metadata refresh and fetches missing or
// stale metadata; installing firmware needs a reboot and stays with the
// admin.
func fixFirmwareUpdates(a *Agent) error {
	if systemd() && unitStatus(fwupdRefreshTimer).file == "disabled" {
		if err := svc("enable-now", fwupdRefreshTimer); err != nil {
			return err
		}
	}
	var remotes fwupdRemotes
	if !fwupdJSON(&remotes, "get-remotes") || fwupdMetadataGap(remotes, time.Now()) == "" {
		return nil
	}
	if out, err := sh("fwupdmgr", "refresh", "--force", "--no-unreported-check"); err != nil {
		return fmt.Errorf("fwupdmgr refresh: %s", lastLines(out, 2))
	}
	return nil
}

// ---- kernel lockdown ----

var lockdownFile = "/sys/kernel/security/lockdown" // a variable for tests

// lockdownMode is the selected mode of the lockdown file
// ("[none] integrity confidentiality" gives none).
func lockdownMode(s string) string {
	i := strings.Index(s, "[")
	j := strings.Index(s, "]")
	if i < 0 || j < i {
		return ""
	}
	return s[i+1 : j]
}

// runLockdown reports only: lockdown follows Secure Boot or needs lockdown=
// on the kernel command line (a boot loader item).
func runLockdown(a *Agent) (string, string) {
	switch m := lockdownMode(readFile(lockdownFile)); m {
	case "":
		if !exists(filepath.Dir(lockdownFile)) {
			return na, "securityfs not mounted"
		}
		return fail, "kernel without the lockdown LSM"
	case "none":
		return fail, "lockdown none: root can load unsigned modules and read kernel memory (Secure Boot or lockdown=integrity on the kernel command line)"
	default:
		return pass, "lockdown " + m
	}
}

// ---- reverse path filter and router advertisements ----

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}

// runRPFilter checks what the kernel does: it filters with the higher of
// "all" and the interface value, so loose filtering (2) set per interface
// by systemd passes although all is 0. "default" covers new interfaces.
// Literal CIS 3.3.7 reads all and default only; the detail names that.
func runRPFilter(*Agent) (string, string) {
	const allKey = "net.ipv4.conf.all.rp_filter"
	if !exists(sysctlPath(allKey)) {
		return na, "no IPv4"
	}
	all := atoiOr(readTrim(sysctlPath(allKey)), 0)
	list := append([]ifaceSetting{{"net.ipv4.conf.default.rp_filter", sysctlPath("net.ipv4.conf.default.rp_filter")}}, ifaceSettings(allKey)...)
	var bad []string
	for _, s := range list {
		if filepath.Base(filepath.Dir(s.path)) == "lo" || !exists(s.path) {
			continue
		}
		if v := atoiOr(readTrim(s.path), 0); max(all, v) < 1 {
			bad = append(bad, fmt.Sprintf("%s=%d", s.key, v))
		}
	}
	if len(bad) > 0 {
		return fail, fmt.Sprintf("no reverse path filtering (all.rp_filter=%d): %s", all, strings.Join(bad, ", "))
	}
	if all < 1 {
		return pass, fmt.Sprintf("filtering on every interface through its own value; all.rp_filter=%d (literal CIS 3.3.7 wants 1)", all)
	}
	return pass, ""
}

// runIPv6RA checks the interface values, the only ones the kernel reads:
// 0, or 1 on a forwarding interface, ignores router advertisements.
// NetworkManager and systemd-networkd set 0 and handle them in userspace.
// all and default show up in the detail (literal CIS 3.3.11 reads them).
func runIPv6RA(*Agent) (string, string) {
	const allKey = "net.ipv6.conf.all.accept_ra"
	if !exists(sysctlPath(allKey)) {
		return na, "IPv6 disabled"
	}
	var bad []string
	for _, s := range ifaceSettings(allKey) {
		dir := filepath.Dir(s.path)
		if filepath.Base(dir) == "lo" || readTrim(filepath.Join(dir, "disable_ipv6")) == "1" {
			continue
		}
		v := readTrim(s.path)
		if v == "0" || (v == "1" && readTrim(filepath.Join(dir, "forwarding")) == "1") {
			continue
		}
		bad = append(bad, s.key+"="+v)
	}
	if len(bad) > 0 {
		return fail, "the kernel accepts router advertisements: " + strings.Join(bad, ", ")
	}
	all, def := readTrim(sysctlPath(allKey)), readTrim(sysctlPath("net.ipv6.conf.default.accept_ra"))
	if all != "0" || def != "0" {
		return pass, "no interface accepts them in the kernel; all.accept_ra=" + all + ", default.accept_ra=" + def + " (literal CIS 3.3.11 wants 0)"
	}
	return pass, ""
}

// ---- account defaults ----

// shellProfiles are the files login and interactive shells read for the
// umask and TMOUT, with the openSUSE vendor copies in /usr/etc.
func shellProfiles() []string {
	var files []string
	for _, m := range []string{"profile", "bashrc", "bash.bashrc"} {
		files = append(files, vendorConf(m, "", "")...)
	}
	files = append(files, vendorConf("", "profile.d", ".sh")...)
	return append(files, bashrcFiles()...)
}

// loginDefs parses /etc/login.defs, the last value of a key wins.
func loginDefs(content string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(content, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && !strings.HasPrefix(f[0], "#") {
			m[f[0]] = f[1]
		}
	}
	return m
}

// agingGaps checks the password aging new accounts get (CIS 5.4.1.1 to
// 5.4.1.3).
func agingGaps(defs map[string]string) []string {
	var gaps []string
	v := func(k string) string {
		if s, ok := defs[k]; ok {
			return s
		}
		return "unset"
	}
	if n := atoiOr(defs["PASS_MAX_DAYS"], -1); n < 1 || n > 365 {
		gaps = append(gaps, "PASS_MAX_DAYS="+v("PASS_MAX_DAYS")+" (want 1 to 365)")
	}
	if atoiOr(defs["PASS_MIN_DAYS"], 0) < 1 {
		gaps = append(gaps, "PASS_MIN_DAYS="+v("PASS_MIN_DAYS")+" (want at least 1)")
	}
	if atoiOr(defs["PASS_WARN_AGE"], 0) < 7 {
		gaps = append(gaps, "PASS_WARN_AGE="+v("PASS_WARN_AGE")+" (want at least 7)")
	}
	return gaps
}

var umaskLine = regexp.MustCompile(`(?m)^\s*umask\s+([0-7]{3,4})\b`)

// umaskStrict: the umask masks at least group write and every other bit
// (027).
func umaskStrict(s string) bool {
	n, err := strconv.ParseUint(s, 8, 32)
	return err == nil && n&0o027 == 0o027
}

// umaskGaps lists the default umask settings weaker than 027: UMASK of
// login.defs (pam_umask, useradd; defsFiles name where it comes from) and
// every umask line of the shell profiles (files maps path to content).
func umaskGaps(defs map[string]string, defsFiles []string, files map[string]string) (gaps []string, found bool) {
	if v, ok := defs["UMASK"]; ok {
		found = true
		if !umaskStrict(v) {
			gaps = append(gaps, "UMASK "+v+" in "+strings.Join(defsFiles, ", "))
		}
	}
	for _, f := range sortedKeys(files) {
		for _, m := range umaskLine.FindAllStringSubmatch(files[f], -1) {
			found = true
			if !umaskStrict(m[1]) {
				gaps = append(gaps, "umask "+m[1]+" in "+f)
			}
		}
	}
	return gaps, found
}

func readAll(paths []string) map[string]string {
	m := map[string]string{}
	for _, p := range paths {
		if c := readFile(p); c != "" {
			m[p] = c
		}
	}
	return m
}

// runUmask reports only: a stricter default umask changes the mode of
// every file users, admins and deploy scripts create, which can break
// services on servers.
func runUmask(a *Agent) (string, string) {
	defs, defsFiles := loginDefsMerged()
	gaps, found := umaskGaps(defs, defsFiles, readAll(shellProfiles()))
	gaps = append(gaps, pamUmaskGaps(defs, readAll(pamStackFiles(pamStackDirs)))...)
	// the umask sessions really run with (systemd user manager UMask=)
	if s := weakSessionUmasks("/proc", atoiOr(defs["UID_MIN"], 1000)); len(s) > 0 {
		gaps = append(gaps, "running sessions with umask "+strings.Join(capList(s, 5), ", ")+" (until the next login after a change)")
	}
	switch {
	case len(gaps) > 0:
		return fail, strings.Join(gaps, ", ") + " (want 027 or stricter)"
	case !found:
		return fail, "no default umask set (the kernel default is 022)"
	}
	return pass, ""
}

const tmoutFile = "/etc/profile.d/60-limdm-tmout.sh"

var tmoutLine = regexp.MustCompile(`(?m)^\s*(?:(?:readonly|export|declare|typeset)\s+(?:-\w+\s+)*)?TMOUT=(\d+)`)

// tmoutGaps: some profile sets TMOUT, none to 0 or above 900 seconds.
func tmoutGaps(files map[string]string) []string {
	var gaps []string
	found := false
	for _, f := range sortedKeys(files) {
		for _, m := range tmoutLine.FindAllStringSubmatch(files[f], -1) {
			found = true
			if n := atoiOr(m[1], 0); n < 1 || n > 900 {
				gaps = append(gaps, "TMOUT="+m[1]+" in "+f)
			}
		}
	}
	if !found {
		return []string{"no TMOUT set"}
	}
	return gaps
}

func runTmout(a *Agent) (string, string) {
	if gaps := tmoutGaps(readAll(shellProfiles())); len(gaps) > 0 {
		return fail, strings.Join(gaps, ", ") + " (want 1 to 900 seconds)"
	}
	return pass, ""
}

func fixTmout(a *Agent) error {
	if _, err := writeIfChanged(tmoutFile, managedHeader+"TMOUT=900\nreadonly TMOUT\nexport TMOUT\n", 0o644); err != nil {
		return err
	}
	if !exists(bashrcDir) { // Void, Gentoo: interactive non-login shells
		return nil
	}
	_, err := writeIfChanged(bashrcDir+"/60-limdm-tmout.sh", bashrcTmout, 0o644)
	return err
}

// faillockGaps checks pam_faillock in the shared stacks (content joined)
// with faillock.conf; arguments on the PAM line override the file. The
// defaults are deny=3 and unlock_time=600 (CIS 5.3.3.1.1 and 5.3.3.1.2).
func faillockGaps(stacks, conf string) []string {
	lines := pamLines(stacks, "pam_faillock.so")
	if len(lines) == 0 {
		return []string{"pam_faillock is not in the login stack"}
	}
	opts := map[string]string{"deny": "3", "unlock_time": "600"}
	for _, l := range strings.Split(conf, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(strings.TrimSpace(k), "#") {
			opts[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	for _, l := range lines {
		for _, f := range strings.Fields(l) {
			if k, v, ok := strings.Cut(f, "="); ok {
				opts[k] = v
			}
		}
	}
	var gaps []string
	if n := atoiOr(opts["deny"], -1); n < 1 || n > 5 {
		gaps = append(gaps, "deny="+opts["deny"]+" (want 1 to 5)")
	}
	if n := atoiOr(opts["unlock_time"], -1); n != 0 && n < 900 {
		gaps = append(gaps, "unlock_time="+opts["unlock_time"]+" (want 0 or at least 900)")
	}
	return gaps
}

// ---- file permissions ----

// permSpec: path owned by root, mode at most max; shadow files may belong
// to the shadow group (Debian), everything else to root.
type permSpec struct {
	path   string
	max    os.FileMode
	shadow bool
}

var cronPerms = []permSpec{{"/etc/crontab", 0o600, false}, {"/etc/cron.hourly", 0o700, false}, {"/etc/cron.daily", 0o700, false},
	{"/etc/cron.weekly", 0o700, false}, {"/etc/cron.monthly", 0o700, false}, {"/etc/cron.d", 0o700, false}}

var systemFilePerms = []permSpec{{"/etc/passwd", 0o644, false}, {"/etc/passwd-", 0o644, false}, {"/etc/group", 0o644, false},
	{"/etc/group-", 0o644, false}, {"/etc/shadow", 0o640, true}, {"/etc/shadow-", 0o640, true}, {"/etc/gshadow", 0o640, true},
	{"/etc/gshadow-", 0o640, true}, {"/etc/shells", 0o644, false}, {"/etc/security/opasswd", 0o600, false}}

// group is the group the file should have: root, or shadow where allowed
// and already set.
func (s permSpec) group(gid, shadowGID int) int {
	if s.shadow && gid == shadowGID {
		return gid
	}
	return 0
}

func shadowGID() int {
	if g, err := user.LookupGroup("shadow"); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			return n
		}
	}
	return 0
}

// permGap is why a file with this owner and mode breaks s, "" when it
// complies.
func permGap(s permSpec, uid, gid int, mode os.FileMode, shadowGID int) string {
	var gaps []string
	if uid != 0 || gid != s.group(gid, shadowGID) {
		gaps = append(gaps, fmt.Sprintf("owner %d:%d", uid, gid))
	}
	if mode.Perm()&^s.max != 0 {
		gaps = append(gaps, fmt.Sprintf("mode %04o (want at most %04o)", mode.Perm(), s.max))
	}
	if len(gaps) == 0 {
		return ""
	}
	return s.path + " " + strings.Join(gaps, ", ")
}

func statOwner(p string) (os.FileInfo, int, int, bool) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, 0, 0, false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, 0, 0, false
	}
	return st, int(s.Uid), int(s.Gid), true
}

// permGaps checks the files of specs that exist; found is false when none
// does.
func permGaps(specs []permSpec) (gaps []string, found bool) {
	sg := shadowGID()
	for _, s := range specs {
		st, uid, gid, ok := statOwner(s.path)
		if !ok {
			continue
		}
		found = true
		if g := permGap(s, uid, gid, st.Mode(), sg); g != "" {
			gaps = append(gaps, g)
		}
	}
	return gaps, found
}

// fixPerms sets owner root (keeping the shadow group where allowed) and
// clears the mode bits above the maximum.
func fixPerms(specs []permSpec) error {
	sg := shadowGID()
	var errs []error
	for _, s := range specs {
		st, uid, gid, ok := statOwner(s.path)
		if !ok {
			continue
		}
		if want := s.group(gid, sg); uid != 0 || gid != want {
			errs = append(errs, os.Chown(s.path, 0, want))
		}
		if st.Mode().Perm()&^s.max != 0 {
			errs = append(errs, os.Chmod(s.path, st.Mode().Perm()&s.max))
		}
	}
	return errors.Join(errs...)
}

func runCronPerms(a *Agent) (string, string) {
	gaps, found := permGaps(cronPerms)
	switch {
	case !cronInstalled():
		return na, "no cron daemon installed"
	case !found:
		return na, "no cron installed"
	case len(gaps) > 0:
		return fail, strings.Join(gaps, ", ")
	}
	return pass, ""
}

func runSystemFilePerms(a *Agent) (string, string) {
	if gaps, _ := permGaps(systemFilePerms); len(gaps) > 0 {
		return fail, strings.Join(gaps, ", ")
	}
	return pass, ""
}

// ---- GDM login banner ----

const gdmBanner = "/etc/dconf/db/gdm.d/61-limdm-banner"

func gdmInstalled() bool {
	return hasCmd("gdm") || hasCmd("gdm3") || exists("/usr/sbin/gdm") || exists("/usr/sbin/gdm3")
}

// gdmBannerFile shows the issue text of the banner declaration on the GDM
// login screen (CIS 1.7.2). strconv.Quote gives a valid GVariant string.
func gdmBannerFile(text string) string {
	return managedHeader + "[org/gnome/login-screen]\nbanner-message-enable=true\nbanner-message-text=" +
		strconv.Quote(strings.TrimRight(text, "\n")) + "\n"
}

// applyGDMBanner writes the GDM banner for an issue text and removes it
// once the text is gone.
func applyGDMBanner(issue string) error {
	if issue == "" || !gdmInstalled() || !hasCmd("dconf") {
		if !strings.Contains(readFile(gdmBanner), "Managed by LiMDM") {
			return nil
		}
		if err := os.Remove(gdmBanner); err != nil {
			return err
		}
		return dconfUpdate(true, false)
	}
	changed, err := writeIfChanged(gdmBanner, gdmBannerFile(issue), 0o644)
	if err != nil {
		return err
	}
	c, err := ensureGDMProfile()
	if err != nil {
		return err
	}
	return dconfUpdate(changed || c, false)
}

func runLoginBanner(a *Agent) (string, string) {
	if !gdmInstalled() {
		return na, "no GDM"
	}
	files, _ := filepath.Glob("/etc/dconf/db/gdm.d/*")
	for _, f := range files {
		if strings.Contains(readFile(f), "banner-message-enable=true") && gdmProfileOK() {
			return pass, "banner in " + f
		}
	}
	return fail, "GDM shows no login banner (declare com.limdm.banner with an issue text)"
}

// ---- rolling releases ----

// manjaroKernel matches Manjaro kernel series packages (linux612,
// linux73-rt); each leaves the repositories at its end of life.
var manjaroKernel = regexp.MustCompile(`^linux\d+(-rt)?$`)

// eolKernelPackage names the package of the running kernel when it is a
// Manjaro series no longer in the sync repositories, "" otherwise. AUR
// kernels have other names and never count.
func eolKernelPackage() string {
	vmlinuz := "/usr/lib/modules/" + readTrim("/proc/sys/kernel/osrelease") + "/vmlinuz"
	if !exists(vmlinuz) || !hasCmd("pacman") {
		return ""
	}
	out, err := sh("pacman", "-Qoq", vmlinuz)
	pkg := strings.TrimSpace(out)
	if err != nil || !manjaroKernel.MatchString(pkg) {
		return ""
	}
	// -Qm lists the installed packages no sync repository has (foreign);
	// unlike -S it does not wait for the pacman lock
	if out, err := sh("pacman", "-Qmq", pkg); err == nil && strings.TrimSpace(out) == pkg {
		return pkg
	}
	return ""
}

// voidKernelPkg reads the kernel series package (linux6.18) from
// "xbps-query -o" output ("linux6.18-6.18.66_1: /boot/vmlinuz-6.18.66_1
// (regular file)"); "" for other owners.
func voidKernelPkg(out string) string {
	pkgver, _, _ := strings.Cut(strings.TrimSpace(out), ":")
	i := strings.LastIndexByte(pkgver, '-') // xbps pkgver: name-version_revision
	if i < 0 || !voidKernel.MatchString(pkgver[:i]) {
		return ""
	}
	return pkgver[:i]
}

// voidEOLKernel names the series package of the running kernel when it is
// no longer in the repository index (Void drops end of life series and
// never moves a directly installed linuxX.Y on), "" otherwise.
func voidEOLKernel() string {
	vmlinuz := "/boot/vmlinuz-" + readTrim("/proc/sys/kernel/osrelease")
	if !exists(vmlinuz) || !hasCmd("xbps-query") {
		return ""
	}
	out, err := sh("xbps-query", "-o", vmlinuz)
	pkg := voidKernelPkg(out)
	if err != nil || pkg == "" {
		return ""
	}
	// the linux meta package found proves the index is there (synced)
	if _, err := sh("xbps-query", "-R", "linux"); err != nil {
		return ""
	}
	if _, err := sh("xbps-query", "-R", pkg); err == nil {
		return ""
	}
	return pkg
}
