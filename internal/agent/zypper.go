package agent

import (
	"crypto/sha1" //nolint:gosec // OpenPGP v4 key IDs (pgpKeyIDs)
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SUSE family: openSUSE Leap, Tumbleweed, SLES and SLED, all with zypper.
// Transactional systems (MicroOS, Aeon, Kalpa, SL Micro) are not supported:
// their root file system is read only and needs transactional-update;
// update runs and installs report them as unsupported (transactional).

const (
	zypperRebootNeeded  = 102 // ZYPPER_EXIT_INF_REBOOT_NEEDED: success, reboot required
	zypperRestartNeeded = 103 // ZYPPER_EXIT_INF_RESTART_NEEDED: zypper updated itself first
	zypperReposSkipped  = 106 // ZYPPER_EXIT_INF_REPOS_SKIPPED: done with the other repositories
	zypperScriptFailed  = 107 // ZYPPER_EXIT_INF_RPM_SCRIPT_FAILED: installed, a package script failed
)

// rolling reports a rolling release, which has no separate security channel.
func (h *host) rolling() bool {
	return h.ID == "opensuse-tumbleweed" || h.ID == "opensuse-slowroll"
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 0
}

// zypper runs one non interactive zypper command. Exit 103 means zypper
// updated itself and stopped; the command then runs a second time. 102,
// 103, 106 and 107 are successful outcomes (zypperOK).
func zypper(timeout time.Duration, args ...string) (string, error) {
	out, _, err := zypperCode(timeout, args...)
	return out, err
}

// zypperCode is zypper with the exit code, for the callers that tell the
// successful outcomes apart (107: a package script failed).
func zypperCode(timeout time.Duration, args ...string) (string, int, error) {
	full := append([]string{"--non-interactive"}, args...)
	out, err := run(timeout, "zypper", full...)
	if exitCode(err) == zypperRestartNeeded {
		var more string
		more, err = run(timeout, "zypper", full...)
		out += more
	}
	code := exitCode(err)
	if zypperOK(code) {
		err = nil
	}
	return out, code, plainZypperError(err)
}

// zypperOK: exit codes of a command that did its work. 106 and 107 are
// warnings (one unreachable repository, a failing package script); taken
// as errors, one dead repository would block every update and install.
func zypperOK(code int) bool {
	switch code {
	case zypperRebootNeeded, zypperRestartNeeded, zypperReposSkipped, zypperScriptFailed:
		return true
	}
	return false
}

// zypperInstallArgs builds the install command; recommends stay out like
// apt's --no-install-recommends.
func zypperInstallArgs(pkgs []string) []string {
	return append([]string{"install", "--no-recommends", "--auto-agree-with-licenses", "--"}, pkgs...)
}

// zypperUpgradeArgs: security patches only, or every update. Rolling
// releases always do a distribution upgrade (zypper dup), as zypper update
// is not supported there. Without --with-interactive a non interactive run
// skips the patches that suggest a reboot (kernel, glibc) and still exits 0.
func zypperUpgradeArgs(securityOnly, rolling bool) []string {
	switch {
	case rolling:
		return []string{"dup", "--auto-agree-with-licenses"}
	case securityOnly:
		return []string{"patch", "--with-interactive", "--category", "security", "--auto-agree-with-licenses"}
	}
	return []string{"update", "--auto-agree-with-licenses"}
}

// zypperInstall installs packages. A failed refresh does not stop it: like
// apt with one dead repository (aptPartial), the other repositories still
// serve; the refresh is tried again next time.
func (h *host) zypperInstall(pkgs []string) error {
	if h.transactional() {
		return errTransactional
	}
	if h.aptStale.Swap(false) { // new or changed sources: fetch their metadata first
		if _, err := zypper(10*time.Minute, "refresh"); err != nil {
			h.aptStale.Store(true)
		}
	}
	_, err := zypper(30*time.Minute, zypperInstallArgs(pkgs)...)
	return err
}

// zypperUpgrade installs updates, limited to the packages pkgs when given.
// A refresh that failed for some repositories goes on (zypperInstall); the
// output says so.
func (h *host) zypperUpgrade(securityOnly bool, pkgs []string) (string, error) {
	note := ""
	if out, err := zypper(10*time.Minute, "refresh"); err != nil {
		note = "zypper refresh failed, continuing with the cached metadata: " + lastLines(out, 2) + "\n"
	}
	out, code, err := zypperCode(2*time.Hour, append(zypperUpgradeArgs(securityOnly, h.rolling()), pkgs...)...)
	if code == zypperScriptFailed {
		out += "\n" + zypperScriptNote(out)
	}
	return note + out, err
}

// zypperRebootRequired: libzypp marks /run/reboot-needed after updates that
// need one; zypper needs-rebooting exits 102 when core libraries changed.
func zypperRebootRequired() bool {
	if exists("/run/reboot-needed") {
		return true
	}
	_, err := run(5*time.Minute, "zypper", "needs-rebooting")
	return exitCode(err) == zypperRebootNeeded
}

// rpmRun runs rpm (keys, removal checks); replaced in tests.
var rpmRun = func(args ...string) (string, error) { return sh("rpm", args...) }

// trustKeys imports repository signing keys into the rpm database. zypper
// would otherwise ask whether to trust a new key, which a non interactive
// run answers with no. Callers pass their keys every cycle: a key is
// imported again when its file changed or its last import failed.
func (h *host) trustKeys(paths ...string) error {
	if h.family != "suse" {
		return nil
	}
	var errs []error
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sum := contentSum(b)
		if v, ok := h.trusted.Load(p); ok && v == sum {
			continue
		}
		if out, err := rpmRun("--import", p); err != nil {
			errs = append(errs, errors.New("rpm --import "+p+": "+lastLines(out, 2)))
			continue
		}
		h.trusted.Store(p, sum)
	}
	return errors.Join(errs...)
}

// rpmKeyDirs hold the key files rpm based repositories point to.
var rpmKeyDirs = []string{"/etc/pki/rpm-gpg", "/usr/lib/rpm/gnupg/keys"}

// untrustKeys removes the keys of deleted managed key files from the rpm
// database (rpm --import on SUSE, dnf on first use), where they are trusted
// for every repository, unless a key file still on disk carries them.
func (h *host) untrustKeys(removed []string) {
	if (h.family != "fedora" && h.family != "suse") || len(removed) == 0 {
		return
	}
	inUse := map[string]bool{}
	for _, dir := range rpmKeyDirs {
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		for _, f := range files {
			for _, id := range pgpKeyIDs(readFile(f)) {
				inUse[id] = true
			}
		}
	}
	for _, key := range removed {
		for _, id := range pgpKeyIDs(key) {
			if !inUse[id] {
				if _, err := rpmRun("-q", "--quiet", id); err == nil {
					_, _ = rpmRun("-e", "--allmatches", id)
				}
			}
		}
	}
}

// pgpKeyIDs names the OpenPGP v4 primary keys in armored key blocks the
// way rpm names them: gpg-pubkey-<short key ID>-<creation time>, in hex.
func pgpKeyIDs(armored string) []string {
	var ids []string
	for _, block := range strings.Split(armored, "-----BEGIN PGP PUBLIC KEY BLOCK-----")[1:] {
		block, _, _ = strings.Cut(block, "-----END PGP PUBLIC KEY BLOCK-----")
		_, body, ok := strings.Cut(strings.ReplaceAll(block, "\r", ""), "\n\n") // armor headers end at a blank line
		if !ok {
			continue
		}
		var b64 strings.Builder
		for _, l := range strings.Split(body, "\n") {
			if l = strings.TrimSpace(l); !strings.HasPrefix(l, "=") {
				b64.WriteString(l)
			}
		}
		data, err := base64.StdEncoding.DecodeString(b64.String())
		if err != nil {
			continue
		}
		for len(data) > 0 {
			tag, pkt, rest, ok := pgpPacket(data)
			if !ok {
				break
			}
			if tag == 6 && len(pkt) >= 5 && len(pkt) <= 0xffff && pkt[0] == 4 {
				h := sha1.New()                                                        //nolint:gosec // the OpenPGP v4 key ID is defined by SHA-1
				h.Write(binary.BigEndian.AppendUint16([]byte{0x99}, uint16(len(pkt)))) //nolint:gosec // bounded to 0xffff above
				h.Write(pkt)
				sum := h.Sum(nil)
				ids = append(ids, fmt.Sprintf("gpg-pubkey-%x-%08x", sum[16:20], binary.BigEndian.Uint32(pkt[1:5])))
			}
			data = rest
		}
	}
	return ids
}

// pgpPacket splits off one OpenPGP packet (RFC 4880 section 4.2).
func pgpPacket(b []byte) (tag int, body, rest []byte, ok bool) {
	if len(b) < 2 || b[0]&0x80 == 0 {
		return 0, nil, nil, false
	}
	var n, hdr int
	if b[0]&0x40 != 0 { // new format
		tag = int(b[0] & 0x3f)
		switch l := int(b[1]); {
		case l < 192:
			n, hdr = l, 2
		case l < 224 && len(b) >= 3:
			n, hdr = (l-192)<<8+int(b[2])+192, 3
		case l == 255 && len(b) >= 6:
			n, hdr = int(binary.BigEndian.Uint32(b[2:6])), 6
		default:
			return 0, nil, nil, false // partial lengths do not occur in keys
		}
	} else {
		tag = int(b[0]>>2) & 0xf
		switch b[0] & 3 {
		case 0:
			n, hdr = int(b[1]), 2
		case 1:
			if len(b) < 3 {
				return 0, nil, nil, false
			}
			n, hdr = int(binary.BigEndian.Uint16(b[1:3])), 3
		case 2:
			if len(b) < 5 {
				return 0, nil, nil, false
			}
			n, hdr = int(binary.BigEndian.Uint32(b[1:5])), 5
		default:
			return 0, nil, nil, false
		}
	}
	if n < 0 || hdr+n > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[hdr : hdr+n], b[hdr+n:], true
}
