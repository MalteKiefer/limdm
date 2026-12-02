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

// cryptoSHA1Modules drop SHA1 hashes and signatures (NO-SHA1) and HMAC-SHA1
// (NO-HMAC-SHA1, NO-SHA1 leaves the MACs) from OpenSSL, GnuTLS, NSS,
// libssh and OpenSSH at once.
var cryptoSHA1Modules = []string{"NO-SHA1", "NO-HMAC-SHA1"}

// cryptoSHA1Missing lists the subpolicies p still needs to be SHA1 free:
// none for FUTURE and BSI (BSI TR-02102), which have no SHA1 apart from
// DNSSEC.
func cryptoSHA1Missing(p string) []string {
	parts := strings.Split(strings.TrimSpace(p), ":")
	if parts[0] == "FUTURE" || parts[0] == "BSI" {
		return nil
	}
	var miss []string
	for _, m := range cryptoSHA1Modules {
		if !slices.Contains(parts[1:], m) {
			miss = append(miss, m)
		}
	}
	return miss
}

func cryptoPolicySHA1Free(p string) bool { return len(cryptoSHA1Missing(p)) == 0 }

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
	return fail, p + " allows SHA1 (MACs, signatures); update-crypto-policies --set " + p + ":" + strings.Join(cryptoSHA1Missing(p), ":") +
		" (or BSI) after checking old repository keys and TLS peers"
}

// cryptoPolicyLegacy: the LEGACY base policy allows TLS 1.0 and 1.1, SHA1
// signatures and 1024 bit RSA (CIS RHEL 1.6.1).
func cryptoPolicyLegacy(p string) bool {
	return strings.Split(strings.TrimSpace(p), ":")[0] == "LEGACY"
}

// runCryptoLegacy reports only: a LEGACY policy is usually set for an old
// peer, switching back could cut that connection.
func runCryptoLegacy(a *Agent) (string, string) {
	if !hasCmd("update-crypto-policies") {
		return na, "no system crypto policy"
	}
	out, err := sh("update-crypto-policies", "--show")
	p := strings.TrimSpace(out)
	if err != nil || p == "" {
		return fail, "update-crypto-policies --show failed"
	}
	if cryptoPolicyLegacy(p) {
		return fail, p + " allows TLS 1.0 and 1.1, SHA1 signatures and 1024 bit RSA; update-crypto-policies --set DEFAULT after checking the peers it was set for"
	}
	return pass, p
}
