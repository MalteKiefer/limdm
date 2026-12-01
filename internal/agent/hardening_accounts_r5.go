package agent

import (
	"slices"
	"strings"
)

// suRestricted reports whether a PAM su file lets only a group use su:
// pam_wheel.so with use_uid in a required or requisite auth line (CIS).
func suRestricted(content string) bool {
	for _, l := range pamLines(content, "pam_wheel.so") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "auth" && (f[1] == "required" || f[1] == "requisite") && slices.Contains(f, "use_uid") {
			return true
		}
	}
	return false
}

// runSuRestricted reports only: restricting su to a group can lock out
// admins who rely on it.
func runSuRestricted(a *Agent) (string, string) {
	for _, d := range pamStackDirs {
		f := d + "/su"
		if !exists(f) {
			continue
		}
		if suRestricted(readFile(f)) {
			return pass, ""
		}
		return fail, "no auth required pam_wheel.so use_uid in " + f + " (anyone who knows the root password can use su)"
	}
	return na, "no PAM su configuration"
}

// sharedRootGap: root has a password and sudo asks for the target's
// password (Defaults targetpw, openSUSE) with a rule for ALL users, so the
// root password is a shared admin secret for sudo, su and polkit. files
// maps sudoers path to content in the order sudo reads them.
func sharedRootGap(rootHash string, paths []string, files map[string]string) string {
	if rootHash == "" || strings.HasPrefix(rootHash, "!") || strings.HasPrefix(rootHash, "*") {
		return ""
	}
	texts := make([]string, len(paths))
	var all []string
	for i, p := range paths {
		texts[i] = files[p]
		if sudoersAllUsers(files[p]) {
			all = append(all, p)
		}
	}
	if len(all) == 0 || !sudoersTargetPW(texts...) {
		return ""
	}
	return "root has a password and sudo asks for it for every user (Defaults targetpw with an ALL rule in " + strings.Join(all, ", ") +
		"): whoever knows it is admin; grant named admins and lock it with passwd -l root"
}

// runSharedRoot reports only: locking root or removing the ALL rule can
// leave a device without any admin.
func runSharedRoot(a *Agent) (string, string) {
	root := ""
	for _, f := range shadowEntries() {
		if f[0] == "root" {
			root = f[1]
		}
	}
	paths := sudoersAll()
	if gap := sharedRootGap(root, paths, readAll(paths)); gap != "" {
		return fail, gap
	}
	return pass, ""
}

// cryptoPolicySHA1Free: FUTURE or a NO-SHA1 subpolicy drop SHA1 MACs and
// signatures from OpenSSL, GnuTLS, NSS, libssh and OpenSSH at once.
func cryptoPolicySHA1Free(p string) bool {
	parts := strings.Split(strings.TrimSpace(p), ":")
	return parts[0] == "FUTURE" || slices.Contains(parts[1:], "NO-SHA1")
}

// runCryptoPolicy reports only: dropping SHA1 system wide can break old
// repository keys and TLS peers.
func runCryptoPolicy(a *Agent) (string, string) {
	if !hasCmd("update-crypto-policies") {
		return na, "no system crypto policy"
	}
	out, err := sh("update-crypto-policies", "--show")
	p := strings.TrimSpace(out)
	if err != nil || p == "" {
		return fail, "update-crypto-policies --show failed"
	}
	if cryptoPolicySHA1Free(p) {
		return pass, p
	}
	return fail, p + " allows SHA1 (MACs, signatures); update-crypto-policies --set " + p + ":NO-SHA1 after checking old repository keys and TLS peers"
}
