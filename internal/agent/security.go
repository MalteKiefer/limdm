package agent

import (
	"bytes"
	"debug/pe"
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
	"time"
	"unicode/utf16"

	"github.com/maltekiefer/limdm/internal/api"
)

// ---- polkit ----

const polkitDir = "/etc/polkit-1/rules.d"

// polkitJS renders one rule. Every value was validated against strict patterns,
// strconv.Quote yields valid JavaScript string literals for them.
func polkitJS(r api.PolkitRule) string {
	var acts []string
	for _, a := range r.Actions {
		if p, ok := strings.CutSuffix(a, ".*"); ok {
			acts = append(acts, "action.id.indexOf("+strconv.Quote(p+".")+") == 0")
		} else {
			acts = append(acts, "action.id == "+strconv.Quote(a))
		}
	}
	cond := "(" + strings.Join(acts, " || ") + ")"
	if len(r.Groups) > 0 {
		var gs []string
		for _, g := range r.Groups {
			gs = append(gs, "subject.isInGroup("+strconv.Quote(g)+")")
		}
		cond += " && (" + strings.Join(gs, " || ") + ")"
	}
	if r.LocalActiveOnly {
		cond += " && subject.local && subject.active"
	}
	return "// " + strings.TrimSpace(managedHeader[2:]) + "\npolkit.addRule(function(action, subject) {\n\tif (" + cond +
		") {\n\t\treturn polkit.Result." + strings.ToUpper(r.Result) + ";\n\t}\n});\n"
}

// polkitPkla renders one rule for polkit 0.105 (local authority). Without
// local_active_only the result applies to every session; with it, only
// ResultActive is set and other sessions keep the action's defaults, like
// the JavaScript rule.
func polkitPkla(r api.PolkitRule) string {
	ids := []string{"unix-user:*"}
	if len(r.Groups) > 0 {
		ids = nil
		for _, g := range r.Groups {
			ids = append(ids, "unix-group:"+g)
		}
	}
	s := "# " + strings.TrimSpace(managedHeader[2:]) + "\n[LiMDM " + r.Name + "]\nIdentity=" + strings.Join(ids, ";") +
		"\nAction=" + strings.Join(r.Actions, ";") + "\n"
	if !r.LocalActiveOnly {
		s += "ResultAny=" + r.Result + "\nResultInactive=" + r.Result + "\n"
	}
	return s + "ResultActive=" + r.Result + "\n"
}

// pklaDir holds the .pkla files of polkit 0.105 (Ubuntu 22.04, Mint 21,
// Debian before 12), which ignores JavaScript rules.
const pklaDir = "/etc/polkit-1/localauthority/50-local.d"

func applyPolkit(rules []api.PolkitRule) error {
	legacy := exists(filepath.Dir(pklaDir))
	if !exists(polkitDir) && !legacy {
		if len(rules) == 0 {
			return nil
		}
		return errors.New("polkit is not installed")
	}
	desired, pkla := map[string]string{}, map[string]string{}
	for _, r := range rules {
		desired["60-limdm-"+r.Name+".rules"] = polkitJS(r)
		pkla["60-limdm-"+r.Name+".pkla"] = polkitPkla(r)
	}
	var errs []error
	if exists(polkitDir) {
		// the store lock rule shares the prefix and is the catalog's, not the polkit item's
		_, err := syncManaged(polkitDir, "60-limdm-", ".rules", desired, filepath.Base(storeReadOnly))
		errs = append(errs, err)
	}
	if legacy {
		if len(pkla) > 0 {
			errs = append(errs, mkdirReadable(pklaDir))
		}
		_, err := syncManaged(pklaDir, "60-limdm-", ".pkla", pkla, filepath.Base(storeReadOnlyPkla))
		errs = append(errs, err)
	}
	return errors.Join(errs...) // polkitd picks up changed rule files on its own
}

// ---- sudo ----

const sudoersDir = "/etc/sudoers.d"

func sudoLine(r api.SudoRule) string {
	runAs := r.RunAs
	if runAs == "" {
		runAs = "root"
	}
	tag := ""
	if r.NoPasswd {
		tag = "NOPASSWD: "
	}
	return strings.Join(r.Principals, ", ") + " ALL=(" + runAs + ") " + tag + strings.Join(r.Commands, ", ") + "\n"
}

// applySudo writes one sudoers drop in per rule (prefix 70-limdm-, the
// compliance defaults live in 60-limdm). Every new content is checked with
// visudo first; a rejected rule keeps its previous file. If the complete
// configuration fails afterwards although it was valid before, the managed
// files are restored to their previous state, so sudo keeps working.
func applySudo(s *api.Sudo) error {
	desired := map[string]string{}
	if s != nil {
		for _, r := range s.Rules {
			desired["70-limdm-"+r.Name] = managedHeader + sudoLine(r)
		}
		if s.TimestampTimeout != nil {
			desired["70-limdm-defaults"] = managedHeader + "Defaults timestamp_timeout=" + strconv.Itoa(*s.TimestampTimeout) + "\n"
		}
	}
	existing, _ := filepath.Glob(filepath.Join(sudoersDir, "70-limdm-*"))
	if len(desired) == 0 && len(existing) == 0 {
		return nil
	}
	_, baseErr := visudoCheck()
	previous := map[string]string{} // name -> content before this run ("" = did not exist)
	for _, f := range existing {
		previous[filepath.Base(f)] = readFile(f)
	}
	tmp, err := os.MkdirTemp("/run", "limdm-sudo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var errs []error
	keep := map[string]bool{}
	for name, content := range desired {
		f := filepath.Join(tmp, name)
		if err := os.WriteFile(f, []byte(content), 0o440); err != nil { //nolint:gosec // sudoers mode
			return err
		}
		if out, err := sh("visudo", "-c", "-q", "-f", f); err != nil {
			errs = append(errs, fmt.Errorf("sudo rule %s rejected by visudo, previous version kept: %s", name, lastLines(out, 2)))
			keep[name] = true
			continue
		}
		if _, err := writeIfChanged(filepath.Join(sudoersDir, name), content, 0o440); err != nil {
			errs = append(errs, err)
		}
	}
	for name := range previous {
		if _, ok := desired[name]; !ok && !keep[name] {
			errs = append(errs, os.Remove(filepath.Join(sudoersDir, name)))
		}
	}
	if baseErr != nil {
		return errors.Join(append(errs, fmt.Errorf("sudo configuration was already invalid before LiMDM changed it: %w", baseErr))...)
	}
	if out, err := visudoCheck(); err != nil {
		for name := range desired {
			if old, ok := previous[name]; ok {
				_, _ = writeIfChanged(filepath.Join(sudoersDir, name), old, 0o440)
			} else {
				os.Remove(filepath.Join(sudoersDir, name))
			}
		}
		for name, old := range previous {
			if _, ok := desired[name]; !ok {
				_, _ = writeIfChanged(filepath.Join(sudoersDir, name), old, 0o440)
			}
		}
		errs = append(errs, fmt.Errorf("sudo configuration invalid after the change, previous state restored: %s", lastLines(out, 2)))
	}
	return errors.Join(errs...)
}

// ---- boot loader password ----

const (
	grubDebianScript = "/etc/grub.d/01_limdm_password"
	grubFedoraUser   = "/boot/grub2/user.cfg"
	grubLinuxScript  = "/etc/grub.d/10_linux"
	// pacman replaces 10_linux on a grub upgrade and 98-install-grub.hook
	// regenerates grub.cfg right away; this hook runs before it (hooks run
	// in file name order) and puts --unrestricted back
	grubPacmanHook = "/etc/pacman.d/hooks/90-limdm-grub.hook"
	grubHookBody   = managedHeader + `[Trigger]
Type = Package
Operation = Install
Operation = Upgrade
Target = grub

[Action]
Description = Keeping the default GRUB entries bootable without the password (LiMDM)
When = PostTransaction
Exec = /usr/bin/sed -i '/^CLASS=/s/--class os"$/--class os --unrestricted"/' ` + grubLinuxScript + `
`
)

// applyBootloader turns the editors of systemd-boot, Limine and extlinux off
// and sets the GRUB password; a failing editor does not stop the GRUB part.
func (a *Agent) applyBootloader(b *api.Bootloader) error {
	editors, err := applyBootEditors(b != nil)
	if ukiSecure() {
		editors++ // the signed UKI fixes the command line, nothing to set
	}
	return errors.Join(err, a.applyGrub(b, editors))
}

// applyGrub sets or removes the GRUB password; editors counts the other
// loaders found, without which a missing GRUB is an error.
func (a *Agent) applyGrub(b *api.Bootloader, editors int) error {
	if a.host.family == "fedora" {
		if !exists("/boot/grub2") {
			if b == nil || editors > 0 {
				return nil
			}
			return errors.New("no supported boot loader found (GRUB, systemd-boot, Limine, extlinux)")
		}
		// grub2-setpassword format: the superuser is always root, BLS entries stay bootable
		content := ""
		if b != nil {
			content = managedHeader + "GRUB2_PASSWORD=" + b.PasswordPBKDF2 + "\n"
		} else if !strings.HasPrefix(readFile(grubFedoraUser), managedHeader) {
			return nil // set by an administrator, not ours to remove
		}
		if _, err := writeOrRemove(grubFedoraUser, content, 0o600); err != nil || b == nil {
			return err
		}
		return fedoraGrubUnsupported(b)
	}
	if _, err := os.Stat("/etc/grub.d"); err != nil {
		if b == nil || editors > 0 {
			return nil
		}
		return errors.New("no supported boot loader found (GRUB, systemd-boot, Limine, extlinux)")
	}
	content := ""
	if b != nil {
		content = "#!/bin/sh\n" + managedHeader + "cat <<'EOF'\nset superusers=\"" + b.Superuser + "\"\npassword_pbkdf2 " +
			b.Superuser + " " + b.PasswordPBKDF2 + "\nEOF\n"
	}
	changed, err := writeOrRemove(grubDebianScript, content, 0o700)
	if err != nil {
		return err
	}
	if b != nil {
		// unrestricted: default entries stay bootable without the password,
		// only editing and the console need it; otherwise booting needs it too
		const plain = `CLASS="--class gnu-linux --class gnu --class os"`
		const unres = `CLASS="--class gnu-linux --class gnu --class os --unrestricted"`
		from, to := unres, plain
		if b.Unrestricted {
			from, to = plain, unres
		}
		if cur := readFile(grubLinuxScript); strings.Contains(cur, from) {
			if err := os.WriteFile(grubLinuxScript, []byte(strings.Replace(cur, from, to, 1)), 0o755); err != nil { //nolint:gosec // grub.d scripts are executable
				return err
			}
			changed = true
		}
	}
	if a.host.family == "arch" {
		hook := ""
		if b != nil && b.Unrestricted {
			hook = grubHookBody
		}
		if _, err := writeOrRemove(grubPacmanHook, hook, 0o644); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	mkconfig, cfg := grubConfig(a.host.family)
	if out, err := sh(mkconfig, "-o", cfg); err != nil {
		os.Remove(grubDebianScript) // retried on the next cycle
		return fmt.Errorf("%s: %s", mkconfig, lastLines(out, 3))
	}
	if err := os.Chmod(cfg, 0o600); err != nil { // contains the password hash
		return err
	}
	a.event("boot loader password configuration updated")
	return nil
}

// grubConfig is the config generator and its output: SUSE names them grub2.
func grubConfig(family string) (mkconfig, cfg string) {
	if family == "suse" {
		return "grub2-mkconfig", "/boot/grub2/grub.cfg"
	}
	return "grub-mkconfig", "/boot/grub/grub.cfg"
}

// runBootPassword checks GRUB and the editors of the other loaders first:
// one of them failing fails the check, also under a signed UKI, since their
// other entries may start a kernel with any command line. The UKI counts
// only where no other loader is found.
func runBootPassword(a *Agent) (string, string) {
	st, detail := grubResult(a)
	if st != fail {
		est, edetail := bootEditorResult(bootEditors())
		switch {
		case est == fail || est == pass && st == na:
			st, detail = est, edetail
		case est == pass:
			detail += "; " + edetail
		}
	}
	if st == na && ukiSecure() { // systemd-stub ignores a passed command line under Secure Boot
		return pass, "unified kernel image with Secure Boot: the kernel command line is signed"
	}
	return st, detail
}

// grubResult is the GRUB part of runBootPassword, na without GRUB. The
// configuration holds the password hash: it must be root's alone (CIS
// 1.4.2).
func grubResult(a *Agent) (string, string) {
	perms, _ := permGaps(grubPerms(a.host.family))
	result := func(ok bool, where string) (string, string) {
		switch {
		case !ok:
			return fail, strings.Join(append([]string{"no GRUB password (declare a boot loader item)"}, perms...), ", ")
		case len(perms) > 0:
			return fail, strings.Join(perms, ", ")
		}
		return pass, where
	}
	if a.host.family == "fedora" && exists("/boot/grub2") {
		return result(strings.Contains(readFile(grubFedoraUser), "GRUB2_PASSWORD=grub.pbkdf2."),
			"GRUB password set in "+grubFedoraUser+" (superuser root, protects editing, the boot entries start without it)")
	}
	_, path := grubConfig(a.host.family)
	if cfg := readFile(path); cfg != "" && a.host.family != "fedora" {
		return result(grubPasswordSet(cfg), "GRUB superuser with PBKDF2 password")
	}
	return na, ""
}

// grubPasswordSet: an active (not commented) superuser and PBKDF2 password.
func grubPasswordSet(cfg string) bool {
	superusers, password := false, false
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
		case f[0] == "set" && len(f) >= 2 && strings.HasPrefix(f[1], "superusers="):
			superusers = true
		case f[0] == "password_pbkdf2" && len(f) >= 3:
			password = true
		}
	}
	return superusers && password
}

// grubPerms are the GRUB files holding the password hash.
func grubPerms(family string) []permSpec {
	if family == "fedora" {
		return []permSpec{{"/boot/grub2/grub.cfg", 0o600, false}, {grubFedoraUser, 0o600, false}}
	}
	_, cfg := grubConfig(family)
	return []permSpec{{cfg, 0o600, false}}
}

func fixGrubPerms(a *Agent) error { return fixPerms(grubPerms(a.host.family)) }

// ---- systemd-boot and Limine ----
//
// Neither has a password. What the GRUB password protects, changing the
// kernel command line at boot (init=/bin/sh), is closed by turning their
// editor off; a boot loader item does that, and the check passes when the
// editor of every loader found is off.

const bootEditorMark = "# LiMDM: editing off (boot loader item)"

var (
	sdbootConfs = []string{"/boot/loader/loader.conf", "/efi/loader/loader.conf", "/boot/efi/loader/loader.conf"}
	limineConfs = []string{"/boot/limine.conf", "/boot/limine/limine.conf", "/boot/EFI/limine/limine.conf", "/boot/EFI/BOOT/limine.conf",
		"/efi/limine.conf", "/efi/limine/limine.conf", "/efi/EFI/limine/limine.conf", "/efi/EFI/BOOT/limine.conf",
		"/boot/efi/limine.conf", "/boot/efi/EFI/limine/limine.conf", "/boot/efi/EFI/BOOT/limine.conf"}
	extlinuxConfs = []string{"/boot/extlinux.conf", "/boot/extlinux/extlinux.conf", "/boot/syslinux/syslinux.cfg", "/boot/syslinux.cfg"}
	extlinuxOpts  = regexp.MustCompile(`(?mi)^[ \t]*allowoptions[ \t]+(\S+)[ \t]*\n?`)
	sdbootEditor  = regexp.MustCompile(`(?m)^[ \t]*editor[ \t]+(\S+)[ \t]*\n?`)
	limineEditor  = regexp.MustCompile(`(?mi)^[ \t]*editor_enabled[ \t]*[:=][ \t]*(\S+)[ \t]*\n?`)
)

type bootEditor struct {
	name, path, off string // off: the line that turns the editor off
	key             *regexp.Regexp
}

// bootEditors lists the systemd-boot and Limine configs present (Limine
// 8 and later: limine.conf).
func bootEditors() []bootEditor {
	var list []bootEditor
	for _, p := range limineConfs {
		if exists(p) {
			list = append(list, bootEditor{"Limine", p, "editor_enabled: no", limineEditor})
		}
	}
	for _, p := range sdbootConfs {
		if exists(p) {
			list = append(list, bootEditor{"systemd-boot", p, "editor no", sdbootEditor})
		}
	}
	for _, p := range extlinuxConfs { // Alpine with BIOS; update-extlinux rewrites it, the next cycle sets it again
		if exists(p) {
			list = append(list, bootEditor{"extlinux", p, "ALLOWOPTIONS 0", extlinuxOpts})
		}
	}
	return list
}

// ukiSecure: booted through systemd-stub (a unified kernel image) with
// Secure Boot on, from an image with a .cmdline section; the stub then uses
// only that signed section. Without one it takes the command line the loader
// passes, so an image that cannot be found and read does not count.
func ukiSecure() bool {
	return exists(efiVars+"StubInfo-"+loaderGUID) && secureBootOn() && ukiHasCmdline()
}

const (
	efiVars    = "/sys/firmware/efi/efivars/"
	loaderGUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
)

// ukiHasCmdline opens the running image on the ESP: systemd-stub names it
// in StubImageIdentifier (recent systemd); started straight by the
// firmware, LoaderImageIdentifier names it too. A path naming systemd-boot
// has no .linux section and does not count.
func ukiHasCmdline() bool {
	for _, name := range []string{"StubImageIdentifier-", "LoaderImageIdentifier-"} {
		p := efiPath(readFile(efiVars + name + loaderGUID))
		if p == "" {
			continue
		}
		for _, esp := range []string{"/efi", "/boot", "/boot/efi"} {
			f, err := pe.Open(filepath.Join(esp, p))
			if err != nil {
				continue
			}
			ok := f.Section(".linux") != nil && f.Section(".cmdline") != nil
			_ = f.Close()
			if ok {
				return true
			}
		}
	}
	return false
}

// efiPath decodes an EFI path variable (four attribute bytes, then UTF-16LE
// up to a NUL, backslashes) into a path relative to the ESP.
func efiPath(v string) string {
	var u []uint16
	for i := 4; i+1 < len(v); i += 2 {
		c := uint16(v[i]) | uint16(v[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	p := filepath.Clean("/" + strings.ReplaceAll(string(utf16.Decode(u)), `\`, "/"))
	return strings.TrimPrefix(p, "/")
}

func secureBootOn() bool {
	b, err := os.ReadFile("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	return err == nil && len(b) >= 5 && b[4] == 1
}

// editorOff: the loaders allow editing unless it is set to no (extlinux:
// ALLOWOPTIONS 0).
func editorOff(e bootEditor, cfg string) bool {
	m := e.key.FindAllStringSubmatch(cfg, -1)
	if len(m) == 0 {
		return false
	}
	switch strings.ToLower(m[len(m)-1][1]) {
	case "no", "false", "0", "off":
		return true
	}
	return false
}

func bootEditorResult(eds []bootEditor) (string, string) {
	if len(eds) == 0 {
		return na, "no GRUB, systemd-boot, Limine, extlinux or signed unified kernel image found"
	}
	var on, off []string
	for _, e := range eds {
		if editorOff(e, readFile(e.path)) {
			off = append(off, e.name+" ("+e.path+")")
		} else {
			on = append(on, e.name+" ("+e.path+")")
		}
	}
	if len(on) > 0 {
		return fail, "boot entries editable in " + strings.Join(on, ", ") + " (declare a boot loader item)"
	}
	return pass, "editor off in " + strings.Join(off, ", ") + " (these loaders have no password)"
}

// applyBootEditors turns the editors off (on: a boot loader item is
// assigned) or removes the lines it added; it returns how many loaders
// were found. The line goes first: Limine reads global options only
// before the first entry.
func applyBootEditors(on bool) (int, error) {
	eds := bootEditors()
	var errs []error
	for _, e := range eds {
		info, err := os.Stat(e.path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		b, err := os.ReadFile(e.path)
		if err != nil { // an empty read would replace the config with two lines
			errs = append(errs, err)
			continue
		}
		cur := string(b)
		next := editorConf(e, cur, on)
		if next == cur {
			continue
		}
		if e.name == "Limine" { // reads the EFI binaries: only when a change is due
			if bin := limineEnrolled(); bin != "" {
				errs = append(errs, fmt.Errorf("%s left unchanged: %s carries an enrolled config hash (limine enroll-config) and would refuse to boot; turn the editor off there and enroll the config again", e.path, bin))
				continue
			}
		}
		// atomic: a loader update (limine-update) may rewrite the file meanwhile
		if _, err := writeIfChanged(e.path, next, info.Mode().Perm()); err != nil {
			errs = append(errs, err)
		}
	}
	return len(eds), errors.Join(errs...)
}

// limineSig marks the config hash in a Limine EFI binary: 128 zeros
// unless limine enroll-config stored the BLAKE2B hash of limine.conf, which
// Limine then checks at boot.
const limineSig = "++CONFIG_B2SUM_SIGNATURE++"

// limineEnrolled names a Limine EFI binary on the ESP with an enrolled
// config hash, "" when there is none. One binary is enough to leave every
// Limine config alone: which binary reads which config is not known here.
func limineEnrolled() string {
	for _, esp := range []string{"/boot", "/efi", "/boot/efi"} {
		files, _ := filepath.Glob(filepath.Join(esp, "EFI", "*", "*"))
		for _, f := range files {
			if !strings.EqualFold(filepath.Ext(f), ".efi") {
				continue
			}
			if b, err := os.ReadFile(f); err == nil && hashEnrolled(b) {
				return f
			}
		}
	}
	return ""
}

// hashEnrolled: the binary is Limine and its config hash is not zeros.
func hashEnrolled(bin []byte) bool {
	i := bytes.Index(bin, []byte(limineSig))
	if i < 0 || len(bin) < i+len(limineSig)+128 {
		return false
	}
	return strings.Trim(string(bin[i+len(limineSig):i+len(limineSig)+128]), "0") != ""
}

// editorConf is cfg with the editor turned off (on) or without the lines
// the agent added.
func editorConf(e bootEditor, cfg string, on bool) string {
	next := strings.Replace(cfg, bootEditorMark+"\n"+e.off+"\n", "", 1)
	switch {
	case on && editorOff(e, next):
		return cfg // already off, by us or the administrator
	case on:
		return bootEditorMark + "\n" + e.off + "\n" + e.key.ReplaceAllString(next, "")
	}
	return next
}

// ---- LUKS recovery key escrow ----

const escrowRequest = stateDir + "/escrow-request.json"

var userRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

type pendingKey struct {
	api.RecoveryKey
	OldKey string `json:"old_key,omitempty"` // removed from the header once the new key is escrowed
}

type luksVolume struct{ Path, UUID string }

func luksVolumes() []luksVolume {
	out, err := sh("lsblk", "-nrpo", "PATH,FSTYPE,UUID")
	if err != nil {
		return nil
	}
	var vs []luksVolume
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[1] == "crypto_LUKS" {
			vs = append(vs, luksVolume{f[0], strings.ToLower(f[2])})
		}
	}
	return vs
}

// withKeyFiles writes keys to a private tmpfs directory for cryptsetup.
func withKeyFiles(keys []string, fn func(files []string) error) error {
	dir, err := os.MkdirTemp("/run", "limdm-luks-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var files []string
	for i, k := range keys {
		f := filepath.Join(dir, strconv.Itoa(i))
		if err := os.WriteFile(f, []byte(k), 0o600); err != nil {
			return err
		}
		files = append(files, f)
	}
	return fn(files)
}

// errPassphraseRejected: cryptsetup refused the unlocking passphrase (exit
// code 2, "No key available with this passphrase"), unlike a full header,
// missing memory or a busy device.
var errPassphraseRejected = errors.New("passphrase not accepted")

// luksAddKey adds newKey using unlock and verifies the new key opens the
// header. When the check fails, the new key slot is killed again: nobody
// holds its key, and every retry would add another one.
func luksAddKey(dev, unlock, newKey string) error {
	return withKeyFiles([]string{unlock, newKey}, func(f []string) error {
		before, beforeErr := activeSlots(dev)
		args := []string{"luksAddKey", "--batch-mode", "--key-file", f[0]}
		if dump, err := sh("cryptsetup", "luksDump", dev); err == nil && argon2Slot(dump) && !grubCryptodisk() {
			// openSUSE defaults to PBKDF2 for GRUB; a volume that already
			// has an Argon2 slot is not one GRUB unlocks
			args = append(args, "--pbkdf", "argon2id")
		}
		if out, err := sh("cryptsetup", append(args, dev, f[1])...); err != nil {
			if exitCode(err) == 2 {
				return errPassphraseRejected
			}
			return fmt.Errorf("cryptsetup luksAddKey: %s", lastLines(out, 2))
		}
		if out, err := sh("cryptsetup", "open", "--test-passphrase", "--key-file", f[1], dev); err != nil {
			err = fmt.Errorf("new key does not open %s: %s", dev, lastLines(out, 2))
			after, afterErr := activeSlots(dev)
			if added := newSlots(before, after); beforeErr == nil && afterErr == nil && len(added) == 1 {
				if out, kerr := sh("cryptsetup", "luksKillSlot", "--batch-mode", "--key-file", f[0], dev, strconv.Itoa(added[0])); kerr != nil {
					err = fmt.Errorf("%w; removing its key slot %d failed: %s", err, added[0], lastLines(out, 1))
				}
			}
			return err
		}
		return nil
	})
}

// newSlots lists the slots in after that are not in before.
func newSlots(before, after []int) []int {
	var added []int
	for _, n := range after {
		if !slices.Contains(before, n) {
			added = append(added, n)
		}
	}
	return added
}

// luksKeyOpens: key opens a key slot of dev.
func luksKeyOpens(dev, key string) error {
	return withKeyFiles([]string{key}, func(f []string) error {
		if out, err := sh("cryptsetup", "open", "--test-passphrase", "--key-file", f[0], dev); err != nil {
			return fmt.Errorf("the new recovery key does not open %s, previous key kept: %s", dev, lastLines(out, 1))
		}
		return nil
	})
}

func luksRemoveKey(dev, key string) error {
	return withKeyFiles([]string{key}, func(f []string) error {
		if out, err := sh("cryptsetup", "luksRemoveKey", "--batch-mode", dev, f[0]); err != nil {
			return fmt.Errorf("cryptsetup luksRemoveKey: %s", lastLines(out, 2))
		}
		return nil
	})
}

// takeEscrowRequests moves keys created by "limdm-agent recovery-key" into state.
func (a *Agent) takeEscrowRequests() {
	err := withEscrowRequests(func(ks []pendingKey) ([]pendingKey, error) {
		if len(ks) == 0 {
			return nil, nil
		}
		a.state.PendingKeys = append(a.state.PendingKeys, ks...)
		if err := a.saveStateErr(); err != nil {
			a.state.PendingKeys = a.state.PendingKeys[:len(a.state.PendingKeys)-len(ks)]
			return ks, err // keep the file: the keys exist only there
		}
		return nil, nil
	})
	if err != nil {
		a.event("escrow requests: %v", err)
	}
}

// withEscrowRequests gives exclusive access to the escrow request file, which
// the agent, the desktop socket and the recovery-key command share. fn returns
// the remaining entries; the file is replaced atomically or removed.
func withEscrowRequests(fn func([]pendingKey) ([]pendingKey, error)) error {
	lock, err := os.OpenFile(escrowRequest+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }() // closing the file releases it too
	var ks []pendingKey
	if b, err := os.ReadFile(escrowRequest); err == nil {
		if err := json.Unmarshal(b, &ks); err != nil {
			return fmt.Errorf("%s is corrupt, left in place: %w", escrowRequest, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	rest, ferr := fn(ks)
	if len(rest) == 0 {
		if err := os.Remove(escrowRequest); err != nil && !os.IsNotExist(err) {
			return errors.Join(ferr, err)
		}
		return ferr
	}
	b, err := json.Marshal(rest)
	if err != nil {
		return errors.Join(ferr, err)
	}
	_, err = writeIfChanged(escrowRequest, string(b), 0o600)
	return errors.Join(ferr, err)
}

// rotateRecovery replaces keys the server marked as viewed. The old key stays
// valid until the server confirmed the new one.
func (a *Agent) rotateRecovery(keys []api.RecoveryKey) {
	vols := luksVolumes()
	for _, k := range keys {
		if !k.Valid() || hasPending(a.state.PendingKeys, k.UUID) {
			continue
		}
		dev := ""
		for _, v := range vols {
			if v.UUID == k.UUID {
				dev = v.Path
			}
		}
		if dev == "" {
			continue
		}
		nk := api.NewRecoveryKey()
		if err := luksAddKey(dev, k.Key, nk); err != nil {
			a.problem(api.TypeDiskEncryption, "recovery key rotation for %s: %v", dev, err)
			continue
		}
		a.state.PendingKeys = append(a.state.PendingKeys, pendingKey{RecoveryKey: api.RecoveryKey{UUID: k.UUID, Device: dev, Key: nk}, OldKey: k.Key})
		a.event("recovery key for %s rotated, waiting for escrow", dev)
		a.syncNow = true
	}
}

// escrowConfirmed runs after the server stored the pending keys.
func (a *Agent) escrowConfirmed(sent []pendingKey) {
	if a.state.Escrowed == nil {
		a.state.Escrowed = map[string]time.Time{}
	}
	for _, k := range sent {
		if k.OldKey != "" && k.OldKey != k.Key {
			// the new key must still open the volume: removing the old one
			// could otherwise leave no key slot at all
			if err := luksKeyOpens(k.Device, k.Key); err != nil {
				a.event("removing previous recovery key of %s: %v", k.Device, err)
			} else if err := luksRemoveKey(k.Device, k.OldKey); err != nil {
				a.event("removing previous recovery key of %s: %v", k.Device, err)
			}
		}
		a.state.Escrowed[k.UUID] = time.Now().UTC()
		a.event("recovery key for %s escrowed", k.Device)
	}
	a.bindEscrowed(sent)
	a.state.PendingKeys = a.state.PendingKeys[len(sent):]
}

func hasPending(ks []pendingKey, uuid string) bool {
	for _, k := range ks {
		if k.UUID == uuid {
			return true
		}
	}
	return false
}

// missingEscrow lists LUKS volumes without an escrowed or pending key. A
// wiped device has none to ask for: its key slots are erased on purpose, and
// asking the user would offer to escrow a disk that no longer opens.
func (a *Agent) missingEscrow() []luksVolume {
	if exists(wipedFile) {
		return nil
	}
	var out []luksVolume
	for _, v := range escrowVolumes() {
		if _, ok := a.state.Escrowed[v.UUID]; !ok && !hasPending(a.state.PendingKeys, v.UUID) {
			out = append(out, v)
		}
	}
	return out
}

// escrowVolumes are the LUKS volumes recovery key escrow is about: those
// the system opens at boot (crypttab) and those below / and /home. An
// encrypted USB stick stays the user's own; wipe and lost mode still act on
// every LUKS volume.
func escrowVolumes() []luksVolume {
	vols := luksVolumes()
	if len(vols) == 0 {
		return nil
	}
	sys := map[string]bool{}
	for _, p := range []string{"/", "/home"} {
		if v, err := luksBacking(p); err == nil && v != "" {
			sys[v] = true
		}
	}
	tab := readFile("/etc/crypttab")
	return slices.DeleteFunc(vols, func(v luksVolume) bool { return !sys[v.Path] && !inCrypttab(tab, v) })
}

// specLink is the udev link of a device spec (UUID=, PARTUUID=, LABEL=,
// PARTLABEL=, quoted or not, or a /dev path), "" when it names none. udev
// encodes characters outside [A-Za-z0-9#+-.:=@_] in link names as \xNN.
func specLink(spec string) string {
	if strings.HasPrefix(spec, "/dev/") {
		return spec
	}
	k, v, ok := strings.Cut(spec, "=")
	dir := map[string]string{"UUID": "by-uuid", "PARTUUID": "by-partuuid", "LABEL": "by-label", "PARTLABEL": "by-partlabel"}[strings.ToUpper(k)]
	if v = strings.Trim(v, `"'`); !ok || dir == "" || v == "" {
		return ""
	}
	if dir == "by-uuid" || dir == "by-partuuid" {
		v = strings.ToLower(v)
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if c := v[i]; c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("#+-.:=@_", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return "/dev/disk/" + dir + "/" + b.String()
}

// specDevice resolves a device spec through the udev links to its kernel
// device path, "" when it cannot. No blkid scan: escrowVolumes runs several
// times per cycle.
func specDevice(spec string) string {
	link := specLink(spec)
	if link == "" {
		return ""
	}
	p, err := filepath.EvalSymlinks(link)
	if err != nil {
		return ""
	}
	return p
}

// crypttabDevice resolves a crypttab source (specDevice). A variable for
// tests.
var crypttabDevice = specDevice

// inCrypttab: the volume is the source device of a crypttab line (path,
// UUID=, /dev/disk/by-uuid/, or anything crypttabDevice resolves to the same
// kernel device: lsblk names dm devices /dev/mapper/x, links end at /dev/dm-N).
func inCrypttab(tab string, v luksVolume) bool {
	dev := v.Path
	if p, err := filepath.EvalSymlinks(v.Path); err == nil {
		dev = p
	}
	for _, l := range strings.Split(tab, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		src := f[1]
		if src == v.Path || strings.EqualFold(src, "UUID="+v.UUID) || strings.EqualFold(src, "/dev/disk/by-uuid/"+v.UUID) {
			return true
		}
		if r := crypttabDevice(src); r != "" && (r == dev || r == v.Path) {
			return true
		}
	}
	return false
}

func runRecoveryEscrow(a *Agent) (string, string) {
	if de := a.pol.Extra.DiskEncryption; de == nil || !de.Escrow {
		return na, "recovery key escrow not declared"
	}
	if exists(wipedFile) {
		return na, "device wiped by IT, it restarts"
	}
	vols := escrowVolumes()
	if len(vols) == 0 {
		return na, "no LUKS volumes"
	}
	if m := a.missingEscrow(); len(m) > 0 {
		var p []string
		for _, v := range m {
			p = append(p, v.Path)
		}
		return fail, "no recovery key escrowed for " + strings.Join(p, ", ") + "; the user is asked on the desktop"
	}
	return pass, strconv.Itoa(len(vols)) + " LUKS volume(s) with escrowed recovery key"
}

// notifyEscrow reminds logged in desktop users, at most once a day, to create
// a recovery key: only the user knows a current passphrase. The dialog that
// asks for it comes from the desktop helper (ensureHelpers keeps it running
// in every graphical session), which polls the socket and opens it by itself.
func (a *Agent) notifyEscrow() {
	if de := a.pol.Extra.DiskEncryption; de == nil || !de.Escrow || len(a.missingEscrow()) == 0 ||
		time.Since(a.state.EscrowNotified) < 24*time.Hour {
		return
	}
	sent := a.notifyUsers(urgent, "Disk recovery key required",
		"%s needs a recovery key for your disk encryption. A dialog asks for your disk passphrase; the LiMDM app has it on the page Disk Encryption too.", a.company())
	// the attempt counts too: without a notification tool or a session that
	// takes it, the next try comes in an hour, not every cycle (the helper
	// opens the dialog by itself anyway)
	a.state.EscrowNotified = time.Now().Round(0)
	if !sent {
		a.state.EscrowNotified = a.state.EscrowNotified.Add(-23 * time.Hour)
	}
}

// CreateRecoveryKeys is the "recovery-key" command: it asks for the current
// passphrase of every LUKS volume without an escrowed key, adds a generated
// recovery key and hands it to the agent for escrow.
func CreateRecoveryKeys(readPass func(prompt string) (string, error), all bool) error {
	if exists(wipedFile) {
		return errors.New("this device was wiped by IT and restarts or shuts down now")
	}
	var st State
	if b, err := os.ReadFile(stateFile); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			return fmt.Errorf("agent state: %w", err)
		}
	}
	var req []pendingKey
	if err := withEscrowRequests(func(ks []pendingKey) ([]pendingKey, error) { req = ks; return ks, nil }); err != nil {
		return err
	}
	vols := escrowVolumes()
	if len(vols) == 0 {
		return errors.New("no LUKS volumes found")
	}
	done := 0
	for _, v := range vols {
		if _, ok := st.Escrowed[v.UUID]; ok || hasPending(st.PendingKeys, v.UUID) || hasPending(req, v.UUID) {
			// a second recovery key would replace the escrowed one on the
			// server while it keeps opening the disk, never rotated out:
			// --all binds the TPM with the passphrase instead
			pol, _ := api.Compose(st.Declarations)
			if de := pol.Extra.DiskEncryption; !all || de == nil || de.TPM2 == nil {
				fmt.Printf("%s: recovery key already escrowed\n", v.Path)
				continue
			}
			pw, err := readPass(fmt.Sprintf("Current passphrase for %s: ", v.Path))
			if err != nil {
				return err
			}
			if err := bindWithPIN(st.Declarations, v.Path, pw, readPass, true); err != nil {
				fmt.Printf("%s: TPM binding failed: %v\n", v.Path, err)
			}
			continue
		}
		pw, err := readPass(fmt.Sprintf("Current passphrase for %s: ", v.Path))
		if err != nil {
			return err
		}
		k := api.NewRecoveryKey()
		if err := luksAddKey(v.Path, pw, k); err != nil {
			return err
		}
		if err := queueEscrow(pendingKey{RecoveryKey: api.RecoveryKey{UUID: v.UUID, Device: v.Path, Key: k}}); err != nil {
			return err
		}
		done++
		fmt.Printf("%s: recovery key added\n", v.Path)
		if err := bindWithPIN(st.Declarations, v.Path, k, readPass, false); err != nil {
			fmt.Printf("%s: TPM binding failed: %v\n", v.Path, err)
		}
	}
	if done > 0 {
		fmt.Println("The agent sends the new keys to your IT department with its next check in. Your passphrase stays unchanged.")
		if err := wakeAgent(); err != nil {
			fmt.Println("(the agent is not running; the keys stay queued until it starts)")
		}
	}
	return nil
}
