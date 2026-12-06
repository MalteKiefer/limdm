package agent

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

const (
	pass = "pass"
	fail = "fail"
	na   = "na"
)

// check is one entry of the compliance catalog. Checks with a kv map belong to
// a drop-in group (sysctl, sshd, modprobe): their fix writes one managed file
// covering every active check of that group, so exclusions are honoured.
type check struct {
	ID, Title string
	Level     int
	Refs      api.Refs
	Group     string            // sysctl | sshd | modprobe
	KV        map[string]string // desired values for the group
	Run       func(a *Agent) (status, detail string)
	Fix       func(a *Agent) error
}

// CatalogVersion identifies the check catalog and its framework mapping. It
// is reported with every result; raise it whenever a check, its level or a
// reference changes, so evidence can be tied to the mapping it was made with.
const CatalogVersion = "2026.12.6"

// cisBenchmark is the benchmark edition the CIS recommendation numbers refer
// to. The titles are shared by the Debian and RHEL family benchmarks, whose
// numbers differ.
const cisBenchmark = "CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0"

// Framework references. BSI: IT-Grundschutz-Kompendium Edition 2023, the
// module and, where one fits, the requirement; CIS: recommendation number and
// title of cisBenchmark (number omitted where the benchmark has none for the
// exact setting); ISO: 27001:2022 Annex A.
const (
	bsiClient  = "SYS.2.1"
	bsiLinux   = "SYS.2.3"
	bsiPatch   = "OPS.1.1.3"
	bsiLog     = "OPS.1.1.5"
	bsiCrypto  = "CON.1"
	bsiIAM     = "ORP.4"
	bsiNTP     = "OPS.1.2.6"
	bsiLinuxSv = "SYS.1.3"
)

// BSI requirements (Edition 2023) the checks give evidence for.
const (
	bsiUpdatesAuto = "SYS.2.1.A3"    // enable automatic updates
	bsiAdminAuth   = "SYS.2.3.A1"    // authentication of administrators
	bsiUpdates     = "SYS.2.3.A4"    // installing updates and patches
	bsiMAC         = "SYS.2.3.A8"    // security extensions (AppArmor, SELinux)
	bsiPasswords   = "SYS.2.3.A9"    // secure use of passwords
	bsiPatchRegul  = "OPS.1.1.3.A15" // regular updates of systems and software
	bsiLogConfig   = "OPS.1.1.5.A3"  // logging configuration on system and network level
	bsiCryptoAlgo  = "CON.1.A1"      // choice of suitable cryptographic methods
)

func refs(bsi, iso []string, cis ...string) api.Refs {
	r := api.Refs{BSI: bsi, ISO: iso, CIS: cis}
	if len(cis) > 0 {
		r.CISBenchmark = cisBenchmark
	}
	return r
}
func l(s ...string) []string { return s }

// cisEdition is the benchmark label of a result on this host. The numbers
// are those of cisBenchmark; on another release or distribution they are
// the closest edition and the auditor maps the recommendation by title.
func cisEdition(osID, version string) string {
	if osID == "ubuntu" && version == "24.04" {
		return cisBenchmark
	}
	return "closest: " + cisBenchmark + ", map by title on " + strings.TrimSpace(osID+" "+version)
}

var catalog = []check{
	{ID: "agent.osquery", Title: "osquery inventory source installed", Level: 1,
		Refs: refs(l(bsiClient), l("A.5.9", "A.8.9")),
		Run: func(a *Agent) (string, string) {
			if v := osqueryVersion(); v != "" {
				return pass, "osquery " + v
			}
			if a.host.noOsquery() {
				return na, "osquery is not packaged for " + a.host.family + "; the native inventory is used"
			}
			return fail, "osquery missing, inventory incomplete (installed by the agent, retried hourly)"
		}},
	{ID: "os.supported", Title: "Operating system version is supported", Level: 1,
		Refs: refs(l(bsiClient, bsiPatch, bsiUpdates), l("A.8.8"), "1.2.2.1 Ensure updates, patches, and additional security software are installed"),
		Run:  runOSSupported},
	{ID: "updates.auto", Title: "Automatic updates are declared", Level: 1,
		Refs: refs(l(bsiClient, bsiPatch, bsiUpdatesAuto, bsiPatchRegul), l("A.8.8", "A.8.32")),
		Run: func(a *Agent) (string, string) {
			if !a.pol.Updates.Installs() {
				return fail, "no rule installs OS updates, or updates are not declared"
			}
			return pass, rulesSummary(a.pol.Updates)
		}},
	{ID: "updates.security", Title: "Security updates are installed", Level: 1,
		Refs: refs(l(bsiClient, bsiLinux, bsiPatch, bsiUpdates, bsiPatchRegul), l("A.8.8"), "1.2.2.1 Ensure updates, patches, and additional security software are installed"),
		Run:  runSecurityUpdates},
	{ID: "updates.security_age", Title: "No security update pending longer than allowed", Level: 1,
		Refs: refs(l(bsiPatch, bsiPatchRegul), l("A.8.8")),
		Run:  runSecurityAge},
	{ID: "packages.signatures", Title: "Package sources verify signatures", Level: 1,
		Refs: refs(l(bsiLinux, bsiPatch), l("A.8.19"), "1.2.1.1 Ensure GPG keys are configured", "1.2.1.2 Ensure package manager repositories are configured"),
		Run:  runPackageSignatures},
	{ID: "updates.reboot", Title: "No pending reboot older than 7 days", Level: 1,
		Refs: refs(l(bsiPatch, bsiPatchRegul), l("A.8.8")),
		Run:  runRebootPending},
	{ID: "disk.encryption", Title: "System disk is encrypted", Level: 1,
		Refs: refs(l(bsiClient, bsiCrypto), l("A.8.1", "A.8.24", "A.7.10")),
		Run:  runDiskEncryption},
	{ID: "disk.kdf", Title: "LUKS key slots use a memory hard key derivation (Argon2)", Level: 2,
		Refs: refs(l(bsiCrypto, bsiCryptoAlgo), l("A.8.24")),
		Run:  runDiskKDF},
	{ID: "storage.free", Title: "File systems have free space and are writable", Level: 1,
		Refs: refs(l(bsiClient), l("A.8.6")),
		Run:  runStorageFree},
	{ID: "fs.tmp", Title: "/tmp and /dev/shm are mounted nodev, nosuid, noexec", Level: 1,
		Refs: refs(l(bsiLinux), l("A.8.9"), "1.1.2.1.1 Ensure /tmp is a separate partition", "1.1.2.1.2-1.1.2.1.4 Ensure nodev, nosuid, noexec option set on /tmp partition",
			"1.1.2.2.2-1.1.2.2.4 Ensure nodev, nosuid, noexec option set on /dev/shm partition"),
		Run: runTmpMounts},
	{ID: "firewall.active", Title: "Host firewall is active", Level: 1,
		Refs: refs(l(bsiClient, bsiLinux), l("A.8.20"), "4.1.1 Ensure a single firewall configuration utility is in use", "4.2.3 Ensure ufw service is enabled"),
		Run:  runFirewall, Fix: fixFirewall},
	{ID: "mac.enabled", Title: "Mandatory access control is enabled (AppArmor/SELinux)", Level: 1,
		Refs: refs(l(bsiLinux, bsiLinuxSv, bsiMAC), l("A.8.7", "A.8.9"), "1.3.1.1 Ensure AppArmor is installed", "1.3.1.2 Ensure AppArmor is enabled in the bootloader configuration",
			"1.3.1.3 Ensure all AppArmor Profiles are in enforce or complain mode",
			"1.3.1.2 Ensure SELinux is not disabled in bootloader configuration", "1.3.1.3 Ensure SELinux policy is configured", "1.3.1.4 Ensure the SELinux mode is not disabled"),
		Run: runMACEnabled},
	{ID: "mac.enforcing", Title: "Mandatory access control is enforcing", Level: 2,
		Refs: refs(l(bsiLinux, bsiLinuxSv, bsiMAC), l("A.8.7", "A.8.9"), "1.3.1.4 Ensure all AppArmor profiles are enforcing", "1.3.1.5 Ensure the SELinux mode is enforcing"),
		Run:  runMACEnforcing},
	{ID: "disk.recovery", Title: "Disk encryption recovery keys are escrowed", Level: 1,
		Refs: refs(l(bsiCrypto), l("A.8.24", "A.8.13")),
		Run:  runRecoveryEscrow},
	{ID: "disk.tpm", Title: "LUKS volumes are bound to the TPM", Level: 1,
		Refs: refs(l(bsiCrypto, bsiClient), l("A.8.24", "A.7.10")),
		Run:  runTPMBinding},
	{ID: "agent.tpm_key", Title: "Device key is held in the TPM", Level: 2,
		Refs: refs(l(bsiCrypto, bsiCryptoAlgo), l("A.8.24", "A.5.17")),
		Run:  runTPMKey},
	{ID: "boot.password", Title: "Boot loader is password protected", Level: 1,
		Refs: refs(l(bsiClient, bsiLinux), l("A.8.2", "A.8.9"), "1.4.1 Ensure bootloader password is set", "1.4.2 Ensure access to bootloader config is configured"),
		Run:  runBootPassword, Fix: fixGrubPerms},
	{ID: "boot.secureboot", Title: "Secure Boot is enabled", Level: 2,
		Refs: refs(l(bsiClient), l("A.8.1", "A.8.9")),
		Run:  runSecureBoot},
	{ID: "boot.snapshots", Title: "Boot menu offers no snapshot without the agent", Level: 2,
		Refs: refs(l(bsiClient, bsiLinux), l("A.8.9", "A.8.19")),
		Run:  runBootSnapshots}, // boot_snapshot.go, report only
	{ID: "firmware.hsi", Title: "Firmware meets the fwupd Host Security ID level 1", Level: 2,
		Refs: refs(l(bsiClient), l("A.8.8", "A.8.9")),
		Run:  runFirmwareHSI},
	{ID: "firmware.updates", Title: "No firmware update is pending", Level: 2,
		Refs: refs(l(bsiClient, bsiPatch, bsiUpdatesAuto, bsiPatchRegul), l("A.8.8")),
		Run:  runFirmwareUpdates, Fix: fixFirmwareUpdates},
	{ID: "kernel.lockdown", Title: "Kernel lockdown is active", Level: 2,
		Refs: refs(l(bsiLinux), l("A.8.9")),
		Run:  runLockdown},

	{ID: "kernel.aslr", Title: "Full ASLR is enabled", Level: 1, Group: "sysctl",
		KV:   map[string]string{"kernel.randomize_va_space": "2"},
		Refs: refs(l(bsiLinux), l("A.8.9"), "1.5.1 Ensure address space layout randomization is enabled")},
	{ID: "kernel.ptrace", Title: "ptrace is restricted", Level: 1, Group: "sysctl",
		KV:   map[string]string{"kernel.yama.ptrace_scope": "1"},
		Refs: refs(l(bsiLinux), l("A.8.9"), "1.5.2 Ensure ptrace_scope is restricted")},
	{ID: "kernel.coredumps", Title: "Core dumps are restricted", Level: 1, Group: "sysctl",
		KV:   map[string]string{"fs.suid_dumpable": "0"},
		Refs: refs(l(bsiLinux), l("A.8.9", "A.8.12"), "1.5.3 Ensure core dumps are restricted", "1.5.5 Ensure Automatic Error Reporting is not enabled")},
	{ID: "kernel.dmesg", Title: "Kernel log and pointers are restricted", Level: 2, Group: "sysctl",
		KV:   map[string]string{"kernel.dmesg_restrict": "1", "kernel.kptr_restrict": "2"},
		Refs: refs(l(bsiLinux), l("A.8.9"))},
	// kernel.kexec_load_disabled is left out: it holds until reboot and
	// blocks kdump; user namespaces stay too, Flatpak and browsers need them.
	// Ubuntu's AppArmor mediation of unprivileged user namespaces keeps
	// those working through profiles; the keys exist only on its kernels
	// and are skipped elsewhere.
	{ID: "kernel.selfprotect", Title: "Kernel self protection settings are enabled", Level: 2, Group: "sysctl",
		KV: map[string]string{
			"dev.tty.ldisc_autoload": "0", "net.core.bpf_jit_harden": "2", "kernel.unprivileged_bpf_disabled": "1",
			"fs.protected_fifos": "1", "fs.protected_regular": "2", "fs.protected_symlinks": "1", "fs.protected_hardlinks": "1",
			"kernel.sysrq": "0",
			"kernel.apparmor_restrict_unprivileged_userns": "1", "kernel.apparmor_restrict_unprivileged_unconfined": "1",
		},
		Refs: refs(l(bsiLinux), l("A.8.9"))},
	{ID: "net.forwarding", Title: "IP forwarding is disabled", Level: 1, Group: "sysctl",
		KV:   map[string]string{"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"},
		Refs: refs(l(bsiLinux), l("A.8.20"), "3.3.1 Ensure ip forwarding is disabled")},
	{ID: "net.redirects", Title: "ICMP redirects and source routing are disabled", Level: 1, Group: "sysctl",
		KV: map[string]string{
			"net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.default.accept_redirects": "0",
			"net.ipv6.conf.all.accept_redirects": "0", "net.ipv6.conf.default.accept_redirects": "0",
			"net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.default.send_redirects": "0",
			"net.ipv4.conf.all.secure_redirects": "0", "net.ipv4.conf.default.secure_redirects": "0",
			"net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.default.accept_source_route": "0",
			"net.ipv6.conf.all.accept_source_route": "0", "net.ipv6.conf.default.accept_source_route": "0",
		},
		Refs: refs(l(bsiLinux), l("A.8.20"), "3.3.5 Ensure ICMP redirects are not accepted", "3.3.2 Ensure packet redirect sending is disabled", "3.3.8 Ensure source routed packets are not accepted")},
	{ID: "net.tcp", Title: "TCP SYN cookies, martian logging, broadcast ICMP ignored", Level: 1, Group: "sysctl",
		KV: map[string]string{
			"net.ipv4.tcp_syncookies": "1", "net.ipv4.icmp_echo_ignore_broadcasts": "1",
			"net.ipv4.icmp_ignore_bogus_error_responses": "1",
			"net.ipv4.conf.all.log_martians":             "1", "net.ipv4.conf.default.log_martians": "1",
		},
		Refs: refs(l(bsiLinux), l("A.8.20"), "3.3.10 Ensure tcp syn cookies is enabled", "3.3.9 Ensure suspicious packets are logged", "3.3.4 Ensure broadcast ICMP requests are ignored")},
	// reported only: strict reverse path filtering and turning off kernel
	// router advertisements can cut multihomed, VPN or SLAAC only hosts off;
	// both check the value the kernel applies per interface
	{ID: "net.rpfilter", Title: "Reverse path filtering is enabled", Level: 1,
		Refs: refs(l(bsiLinux), l("A.8.20"), "3.3.7 Ensure reverse path filtering is enabled"),
		Run:  runRPFilter},
	{ID: "net.ipv6ra", Title: "IPv6 router advertisements are not accepted by the kernel", Level: 1,
		Refs: refs(l(bsiLinux), l("A.8.20"), "3.3.11 Ensure ipv6 router advertisements are not accepted"),
		Run:  runIPv6RA},

	{ID: "modules.filesystems", Title: "Unused filesystems are disabled", Level: 1, Group: "modprobe",
		KV:   map[string]string{"cramfs": "", "freevxfs": "", "hfs": "", "hfsplus": "", "jffs2": ""},
		Refs: refs(l(bsiLinux), l("A.8.9"), "1.1.1.1-1.1.1.5 Ensure cramfs, freevxfs, hfs, hfsplus, jffs2 kernel modules are not available")},
	{ID: "modules.udf", Title: "UDF is disabled", Level: 2, Group: "modprobe",
		KV:   map[string]string{"udf": ""},
		Refs: refs(l(bsiLinux), l("A.8.9"), "1.1.1.8 Ensure udf kernel module is not available")},
	{ID: "modules.usbstorage", Title: "USB mass storage is blocked", Level: 2, Group: "modprobe",
		KV:   map[string]string{"usb-storage": "", "uas": ""},
		Refs: refs(l(bsiClient, bsiLinux), l("A.7.10", "A.8.12"), "1.1.1.9 Ensure usb-storage kernel module is not available")},
	{ID: "modules.netproto", Title: "Unused network protocols are disabled", Level: 2, Group: "modprobe",
		KV:   map[string]string{"dccp": "", "sctp": "", "rds": "", "tipc": ""},
		Refs: refs(l(bsiLinux), l("A.8.20"), "3.2.1-3.2.4 Ensure dccp, sctp, rds, tipc kernel modules are not available")},

	{ID: "ssh.baseline", Title: "SSH server is hardened", Level: 1, Group: "sshd",
		KV: map[string]string{
			"permitrootlogin": "no", "permitemptypasswords": "no", "maxauthtries": "<=4", "logingracetime": "<=60",
			"hostbasedauthentication": "no", "ignorerhosts": "yes", "permituserenvironment": "no", "x11forwarding": "no",
			"clientaliveinterval": "<=300", "clientalivecountmax": "<=3", "maxstartups": "<=10:30:60", "maxsessions": "<=10",
			"loglevel": "info|verbose", "usepam": "yes",
		},
		Refs: refs(l(bsiLinux, bsiLinuxSv), l("A.8.5", "A.8.20"), "5.1.20 Ensure sshd PermitRootLogin is disabled", "5.1.19 Ensure sshd PermitEmptyPasswords is disabled",
			"5.1.16 Ensure sshd MaxAuthTries is configured", "5.1.13 Ensure sshd LoginGraceTime is configured", "5.1.10 Ensure sshd HostbasedAuthentication is disabled",
			"5.1.11 Ensure sshd IgnoreRhosts is enabled", "5.1.21 Ensure sshd PermitUserEnvironment is disabled", "5.1.7 Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured",
			"5.1.18 Ensure sshd MaxStartups is configured", "5.1.17 Ensure sshd MaxSessions is configured",
			"5.1.14 Ensure sshd LogLevel is configured", "5.1.22 Ensure sshd UsePAM is enabled")},
	// reported only: an access list written by the agent could lock out
	// accounts the admin relies on
	{ID: "ssh.access", Title: "SSH login is limited to listed users or groups", Level: 1,
		Refs: refs(l(bsiLinux, bsiLinuxSv), l("A.5.15", "A.8.5"), "5.1.4 Ensure sshd access is configured"),
		Run:  runSSHAccess},
	{ID: "ssh.crypto", Title: "SSH offers no weak algorithms or host keys", Level: 1,
		Refs: refs(l(bsiLinux, bsiLinuxSv, bsiCrypto, bsiCryptoAlgo), l("A.8.24"), "5.1.6 Ensure sshd Ciphers are configured", "5.1.15 Ensure sshd MACs are configured", "5.1.12 Ensure sshd KexAlgorithms is configured"),
		Run:  runSSHCrypto, Fix: fixSSHCrypto},
	{ID: "ssh.perms", Title: "SSH server configuration and host keys are protected", Level: 1,
		Refs: refs(l(bsiLinux, bsiLinuxSv), l("A.8.5", "A.8.24"), "5.1.1 Ensure permissions on /etc/ssh/sshd_config are configured", "5.1.2 Ensure permissions on SSH private host key files are configured"),
		Run:  runSSHPerms, Fix: fixSSHPerms},
	{ID: "ssh.client_crypto", Title: "SSH client offers no weak algorithms and hashes known hosts", Level: 2,
		Refs: refs(l(bsiLinux, bsiCrypto, bsiCryptoAlgo), l("A.8.24")),
		Run:  runSSHClientCrypto, Fix: fixSSHClientCrypto},
	// reported only: a LEGACY policy is usually set for an old peer
	{ID: "crypto.legacy", Title: "System crypto policy is not LEGACY", Level: 1,
		Refs: refs(l(bsiCrypto, bsiCryptoAlgo), l("A.8.24"), "1.6.1 Ensure system wide crypto policy is not legacy"),
		Run:  runCryptoLegacy},
	// reported only: dropping SHA1 system wide can break old repository keys and TLS peers
	{ID: "crypto.policy", Title: "System crypto policy excludes SHA1", Level: 2,
		Refs: refs(l(bsiCrypto, bsiCryptoAlgo), l("A.8.24")),
		Run:  runCryptoPolicy},
	{ID: "ssh.strict", Title: "SSH allows keys only and no forwarding", Level: 2, Group: "sshd",
		// the single options instead of DisableForwarding: OpenSSH before 8.4 (RHEL 8) rejects it
		KV: map[string]string{"passwordauthentication": "no", "kbdinteractiveauthentication": "no", "allowtcpforwarding": "no",
			"allowagentforwarding": "no", "allowstreamlocalforwarding": "no", "gssapiauthentication": "no"},
		Refs: refs(l(bsiLinux, bsiLinuxSv), l("A.8.5"), "5.1.8 Ensure sshd DisableForwarding is enabled", "5.1.9 Ensure sshd GSSAPIAuthentication is disabled")},

	{ID: "accounts.empty_passwords", Title: "No accounts with empty passwords", Level: 1,
		Refs: refs(l(bsiIAM, bsiLinux, bsiPasswords), l("A.5.17", "A.8.5"), "7.2.2 Ensure /etc/shadow password fields are not empty"),
		Run:  runEmptyPasswords, Fix: fixEmptyPasswords},
	{ID: "accounts.uid0", Title: "Only root has UID 0", Level: 1,
		Refs: refs(l(bsiIAM, bsiLinux), l("A.8.2"), "5.4.2.1 Ensure root is the only UID 0 account"),
		Run:  runUID0},
	// reported only: renumbering accounts and changing homes are admin decisions
	{ID: "accounts.integrity", Title: "Account and group databases are consistent", Level: 1,
		Refs: refs(l(bsiIAM, bsiLinux), l("A.5.16", "A.8.2"), "7.2.1 Ensure accounts in /etc/passwd use shadowed passwords", "7.2.3 Ensure all groups in /etc/passwd exist in /etc/group",
			"7.2.4-7.2.7 Ensure no duplicate UIDs, GIDs, user or group names exist", "7.2.8 Ensure shadow group is empty", "7.2.9-7.2.10 Ensure local interactive user home directories are configured"),
		Run: runIntegrity},
	{ID: "accounts.admins", Title: "Admin rights only for centrally approved users", Level: 1,
		Refs: refs(l(bsiIAM, bsiClient, bsiAdminAuth), l("A.5.15", "A.5.18", "A.8.2")),
		Run:  runAdmins},
	{ID: "store.sudo", Title: "No sudo for users while the store lock is on", Level: 1,
		Refs: refs(l(bsiIAM, bsiClient, bsiAdminAuth), l("A.5.15", "A.8.2", "A.8.19")),
		Run:  runStoreSudo},
	{ID: "accounts.pwquality", Title: "Password quality (minimum length 14)", Level: 1,
		Refs: refs(l(bsiIAM, bsiPasswords), l("A.5.17"), "5.3.3.2.2 Ensure minimum password length is configured", "5.3.3.2.3 Ensure password complexity is configured"),
		Run:  runPWQuality, Fix: fixPWQuality},
	{ID: "accounts.nullok", Title: "pam_unix does not accept empty passwords (nullok)", Level: 1,
		Refs: refs(l(bsiIAM, bsiLinux, bsiPasswords), l("A.5.17", "A.8.5"), "5.3.3.4.1 Ensure pam_unix does not include nullok"),
		Run:  runNullok},
	{ID: "accounts.aging", Title: "Password aging is configured", Level: 1,
		Refs: refs(l(bsiIAM, bsiPasswords), l("A.5.17"), "5.4.1.1 Ensure password expiration is configured", "5.4.1.2 Ensure minimum password days is configured",
			"5.4.1.3 Ensure password expiration warning days is configured", "5.4.1.5 Ensure inactive password lock is configured"),
		Run: runAging},
	{ID: "accounts.hash", Title: "Passwords are hashed with SHA512 or yescrypt", Level: 1,
		Refs: refs(l(bsiIAM, bsiPasswords), l("A.5.17", "A.8.24"), "5.4.1.4 Ensure strong password hashing algorithm is configured",
			"5.3.3.4.3 Ensure pam_unix includes a strong password hashing algorithm"),
		Run: runPasswordHash},
	{ID: "accounts.umask", Title: "Default umask is 027 or stricter", Level: 1,
		Refs: refs(l(bsiLinux), l("A.8.3", "A.8.9"), "5.4.3.3 Ensure default user umask is configured"),
		Run:  runUmask},
	{ID: "accounts.tmout", Title: "Idle shells end after at most 15 minutes", Level: 2,
		Refs: refs(l(bsiLinux, bsiClient), l("A.8.1", "A.8.5"), "5.4.3.2 Ensure default user shell timeout is configured"),
		Run:  runTmout, Fix: fixTmout},
	// reported only: restricting su or locking root can lock admins out
	{ID: "accounts.su", Title: "Access to su is restricted (pam_wheel)", Level: 1,
		Refs: refs(l(bsiIAM, bsiLinux, bsiAdminAuth), l("A.8.2", "A.8.5"), "5.2.7 Ensure access to the su command is restricted"),
		Run:  runSuRestricted},
	{ID: "accounts.shared_root", Title: "No shared root password grants admin rights", Level: 1,
		Refs: refs(l(bsiIAM, bsiLinux, bsiAdminAuth), l("A.5.16", "A.5.17", "A.8.2")),
		Run:  runSharedRoot},
	{ID: "accounts.faillock", Title: "Failed logins lock the account (pam_faillock)", Level: 1,
		Refs: refs(l(bsiIAM, bsiPasswords), l("A.5.17", "A.8.5"), "5.3.2.2 Ensure pam_faillock module is enabled", "5.3.3.1.1 Ensure password failed attempts lockout is configured",
			"5.3.3.1.2 Ensure password unlock time is configured"),
		Run: runFaillock},
	{ID: "cron.perms", Title: "cron configuration is accessible to root only", Level: 1,
		Refs: refs(l(bsiLinux), l("A.8.2", "A.8.9"), "2.4.1.2-2.4.1.7 Ensure permissions on /etc/crontab and the cron directories are configured"),
		Run:  runCronPerms, Fix: func(*Agent) error { return fixPerms(cronPerms) }},
	{ID: "files.system_perms", Title: "Account and group files have safe permissions", Level: 1,
		Refs: refs(l(bsiLinux, bsiIAM), l("A.8.2", "A.8.9"), "7.1.1-7.1.10 Ensure permissions on /etc/passwd, /etc/group, /etc/shadow, /etc/gshadow, their backups, /etc/shells and /etc/security/opasswd are configured"),
		Run:  runSystemFilePerms, Fix: func(*Agent) error { return fixPerms(systemFilePerms) }},
	// reported only: the texts come from the banner declaration
	{ID: "files.banner", Title: "Login banners reveal no system details and are protected", Level: 1,
		Refs: refs(l(bsiLinux, bsiClient), l("A.5.10", "A.8.9"), "1.6.1-1.6.3 Ensure message of the day and the local and remote login warning banners are configured properly",
			"1.6.4-1.6.6 Ensure access to /etc/motd, /etc/issue and /etc/issue.net is configured", "5.1.5 Ensure sshd Banner is configured"),
		Run: runBanners},
	{ID: "accounts.sudo_auth", Title: "sudo reauthentication is not disabled, expires within 15 minutes", Level: 1,
		Refs: refs(l(bsiIAM, bsiLinux, bsiAdminAuth), l("A.8.2", "A.8.5"), "5.2.5 Ensure re-authentication for privilege escalation is not disabled globally", "5.2.6 Ensure sudo authentication timeout is configured correctly"),
		Run:  runSudoAuth},
	{ID: "accounts.sudo_nopasswd", Title: "sudo rules require a password", Level: 2,
		Refs: refs(l(bsiIAM, bsiLinux, bsiAdminAuth), l("A.8.2", "A.8.5"), "5.2.4 Ensure users must provide password for privilege escalation"),
		Run:  runSudoNopasswd},
	// reported only: polkit rules belong to the admin
	{ID: "accounts.polkit", Title: "polkit grants no root rights without a password", Level: 2,
		Refs: refs(l(bsiIAM, bsiLinux, bsiAdminAuth), l("A.8.2", "A.8.5"), "5.2.4 Ensure users must provide password for privilege escalation"),
		Run:  runPolkit},
	{ID: "auth.sso", Title: "Desktop login through the central identity provider", Level: 1,
		Refs: refs(l(bsiIAM), l("A.5.16", "A.8.5")),
		Run:  runSSO, Fix: func(a *Agent) error { return errors.Join(a.installPAM(), disableAutologin()) }},

	{ID: "time.sync", Title: "Time synchronisation is active", Level: 1,
		Refs: refs(l(bsiNTP, bsiLog), l("A.8.17"), "2.3.1.1 Ensure a single time synchronization daemon is in use"),
		Run:  runTimeSync, Fix: fixTimeSync},
	{ID: "logging.journald", Title: "System log is persistent", Level: 1,
		Refs: refs(l(bsiLog, bsiLinux, bsiLogConfig), l("A.8.15"), "Ensure journald is configured to write logfiles to persistent disk"),
		Run:  runJournald, Fix: fixJournald},
	{ID: "logging.sudo", Title: "sudo logs and uses a PTY", Level: 1,
		Refs: refs(l(bsiLog, bsiIAM, bsiLogConfig), l("A.8.2", "A.8.15"), "5.2.2 Ensure sudo commands use pty", "5.2.3 Ensure sudo log file exists"),
		Run:  runSudoLog, Fix: fixSudoLog},
	{ID: "logging.auditd", Title: "auditd is active with LiMDM rules", Level: 2,
		Refs: refs(l(bsiLog, bsiLinux, bsiLogConfig), l("A.8.15", "A.8.16"), "6.2.1.2 Ensure auditd service is enabled and active", "6.2.3.1 Ensure changes to system administration scope (sudoers) is collected",
			"6.2.3.8 Ensure events that modify user/group information are collected", "6.2.3.4 Ensure events that modify date and time information are collected", "6.2.3.19 Ensure kernel module loading unloading and modification is collected"),
		Run: runAuditd, Fix: fixAuditd},
	{ID: "desktop.screenlock", Title: "Screen lock on idle is enforced", Level: 1,
		Refs: refs(l(bsiClient), l("A.8.1", "A.7.7"), "1.7.4 Ensure GDM screen locks when the user is idle", "1.7.5 Ensure GDM screen locks cannot be overridden",
			"1.7.6-1.7.9 Ensure GDM automatic mounting and autorun of removable media is disabled and cannot be overridden"),
		Run: runScreenLock, Fix: fixScreenLock},
	{ID: "desktop.loginbanner", Title: "GDM shows a login banner", Level: 1,
		Refs: refs(l(bsiClient), l("A.5.10", "A.8.1"), "1.7.2 Ensure GDM login banner is configured"),
		Run:  runLoginBanner},
}

// evaluate runs every check of the policy level, remediates when allowed and
// re-checks so the report reflects the state after remediation.
func (a *Agent) evaluate() []api.CheckResult {
	p := a.pol.Compliance
	pve := onPVE()
	var out []api.CheckResult
	for _, c := range catalog {
		if c.Level > p.Level {
			continue
		}
		r := api.CheckResult{ID: c.ID, Title: c.Title, Level: c.Level, Refs: c.Refs}
		if r.Refs.CISBenchmark != "" {
			r.Refs.CISBenchmark = cisEdition(a.host.ID, a.host.Version)
		}
		c, why := pveAdjust(c, pve)
		if slices.Contains(p.Exclude, c.ID) {
			// evaluated read only, never remediated: the evidence shows
			// whether the exception is still needed
			st, detail := na, why
			if why == "" {
				st, detail = a.runCheck(c)
			}
			r.Status, r.Detail = "excepted", exceptedDetail("excluded by policy (exception)", st, detail)
			out = append(out, r)
			continue
		}
		if why != "" {
			r.Status, r.Detail = na, why
			out = append(out, r)
			continue
		}
		r.Status, r.Detail = a.runCheck(c)
		if r.Status == fail && p.Remediate {
			if fix := a.fixFor(c); fix != nil {
				if err := fix(a); err != nil {
					r.Detail += "; remediation failed: " + err.Error()
					a.event("remediation %s failed: %v", c.ID, err)
				} else if r.Status, r.Detail = a.runCheck(c); r.Status == pass {
					r.Remediated = true
					a.event("remediated %s", c.ID)
				}
			}
		}
		if r.Status == fail && slices.Contains(p.Advisory, c.ID) {
			r.Status = "advisory" // reported, not counted against compliance
		}
		if note := pveChecks[c.ID].Note; pve && note != "" {
			r.Detail = strings.TrimPrefix(r.Detail+"; "+note, "; ")
		}
		out = append(out, r)
	}
	return append(out, a.evaluateCustom()...)
}

func (a *Agent) runCheck(c check) (string, string) {
	switch c.Group {
	case "sysctl":
		st, detail := runSysctl(c.KV)
		if _, ok := c.KV["fs.suid_dumpable"]; ok {
			if gaps := coreDumpGaps(); len(gaps) > 0 {
				st, detail = fail, strings.TrimPrefix(detail+", "+strings.Join(gaps, ", "), ", ")
			}
		}
		return st, detail
	case "modprobe":
		return runModprobe(c.KV)
	case "sshd":
		return runSSHD(a.sshCheckKV(c))
	}
	return c.Run(a)
}

func (a *Agent) fixFor(c check) func(*Agent) error {
	switch c.Group {
	case "sysctl":
		return fixSysctl
	case "modprobe":
		return fixModprobe
	case "sshd":
		return fixSSHD
	}
	return c.Fix
}

// groupKV merges desired values of all active, non excluded checks of a group.
func (a *Agent) groupKV(group string) map[string]string {
	kv := map[string]string{}
	pve := onPVE()
	for _, c := range catalog {
		c, na := pveAdjust(c, pve) // a check that does not apply on Proxmox VE is never fixed
		if c.Group == group && na == "" && c.Level <= a.pol.Compliance.Level && !slices.Contains(a.pol.Compliance.Exclude, c.ID) {
			for k, v := range a.sshCheckKV(c) {
				kv[k] = v
			}
		}
	}
	return kv
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

const managedHeader = "# Managed by LiMDM. Local changes are overwritten.\n"

// ---- sysctl ----

var procSys = "/proc/sys" // a variable for tests

func sysctlPath(key string) string { return procSys + "/" + strings.ReplaceAll(key, ".", "/") }

// sysctlAtLeast are keys where a higher value is stricter: CIS accepts
// ptrace_scope 1, 2 or 3 and syncookies 1 or 2. A stricter value passes and
// is kept, never lowered to the baseline. Loose reverse path filtering (2)
// is tolerated for multihomed and VPN hosts.
var sysctlAtLeast = map[string]bool{"kernel.yama.ptrace_scope": true, "net.ipv4.tcp_syncookies": true,
	"kernel.unprivileged_bpf_disabled": true, "fs.protected_fifos": true}

// sysctlAlso is a further value that passes: magic SysRq for sync only
// (16, the systemd default) cannot harm the running system.
var sysctlAlso = map[string]string{"kernel.sysrq": "16"}

// sysctlPerIface are the "all" keys whose interface values count as well:
// on a host that does not forward the kernel ORs all and the interface
// value of the IPv4 redirect settings, and IPv6 reads accept_redirects of
// the interface only. Interfaces that existed before the hardening was
// applied keep their own values.
var sysctlPerIface = map[string]bool{
	"net.ipv4.conf.all.accept_redirects": true, "net.ipv4.conf.all.secure_redirects": true,
	"net.ipv4.conf.all.send_redirects": true, "net.ipv6.conf.all.accept_redirects": true,
}

type ifaceSetting struct{ key, path string }

// ifaceSettings lists the per interface files of an "all" key. Interface
// names may contain dots (VLANs), sysctl writes those as slashes.
func ifaceSettings(allKey string) []ifaceSetting {
	prefix, name, ok := strings.Cut(allKey, ".all.")
	if !ok {
		return nil
	}
	dirs, _ := filepath.Glob(sysctlPath(prefix) + "/*")
	var out []ifaceSetting
	for _, d := range dirs {
		iface := filepath.Base(d)
		if iface == "all" || iface == "default" || !exists(filepath.Join(d, name)) {
			continue
		}
		out = append(out, ifaceSetting{prefix + "." + strings.ReplaceAll(iface, ".", "/") + "." + name, filepath.Join(d, name)})
	}
	return out
}

func sysctlOK(key, got, want string) bool {
	if got == want || got == sysctlAlso[key] && got != "" {
		return true
	}
	if !sysctlAtLeast[key] {
		return false
	}
	g, e1 := strconv.Atoi(got)
	w, e2 := strconv.Atoi(want)
	return e1 == nil && e2 == nil && g >= w
}

func runSysctl(kv map[string]string) (string, string) {
	var bad []string
	for _, k := range sortedKeys(kv) {
		p := sysctlPath(k)
		if !exists(p) {
			continue // e.g. IPv6 disabled
		}
		if got := readTrim(p); !sysctlOK(k, got, kv[k]) {
			bad = append(bad, fmt.Sprintf("%s=%s (want %s)", k, got, kv[k]))
		}
		if sysctlPerIface[k] {
			for _, s := range ifaceSettings(k) {
				if got := readTrim(s.path); got != kv[k] {
					bad = append(bad, fmt.Sprintf("%s=%s (want %s)", s.key, got, kv[k]))
				}
			}
		}
	}
	if len(bad) > 0 {
		return fail, strings.Join(bad, ", ")
	}
	return pass, ""
}

func fixSysctl(a *Agent) error {
	kv := a.groupKV("sysctl")
	var b strings.Builder
	b.WriteString(managedHeader)
	for _, k := range sortedKeys(kv) {
		v := kv[k]
		if got := readTrim(sysctlPath(k)); got != v && sysctlOK(k, got, v) {
			v = got // stricter than the baseline: kept
		}
		fmt.Fprintf(&b, "%s = %s\n", k, v)
		if sysctlPerIface[k] {
			// systemd-sysctl applies the glob at boot and, through its udev
			// rule, to every interface that appears later
			fmt.Fprintf(&b, "%s = %s\n", strings.Replace(k, ".all.", ".*.", 1), v)
		}
	}
	const f = "/etc/sysctl.d/60-limdm-hardening.conf"
	if _, err := writeIfChanged(f, b.String(), 0o644); err != nil {
		return err
	}
	// -e ignores keys missing on this kernel; apply only our file.
	_, err := sh("sysctl", "-q", "-e", "-p", f)
	// interfaces that exist already keep their values: set them directly
	for _, k := range sortedKeys(kv) {
		if sysctlPerIface[k] {
			for _, s := range ifaceSettings(k) {
				if e := os.WriteFile(s.path, []byte(kv[k]+"\n"), 0o644); e != nil && !errors.Is(e, os.ErrNotExist) { //nolint:gosec // procfs
					err = errors.Join(err, e)
				}
			}
		}
	}
	if a.groupHas("sysctl", "fs.suid_dumpable") {
		_, e1 := writeIfChanged("/etc/security/limits.d/60-limdm.conf", managedHeader+"* hard core 0\n", 0o644)
		_, e2 := writeIfChanged("/etc/systemd/coredump.conf.d/60-limdm.conf", managedHeader+"[Coredump]\nStorage=none\nProcessSizeMax=0\n", 0o644)
		err = errors.Join(err, e1, e2, disableApport())
	}
	return err
}

func (a *Agent) groupHas(group, key string) bool {
	_, ok := a.groupKV(group)[key]
	return ok
}

// ---- kernel modules ----

func runModprobe(kv map[string]string) (string, string) {
	loaded := readFile("/proc/modules")
	var bad []string
	for _, m := range sortedKeys(kv) {
		name := strings.ReplaceAll(m, "-", "_")
		if strings.Contains("\n"+loaded, "\n"+name+" ") {
			bad = append(bad, m+" loaded")
			continue
		}
		s, err := sh("modprobe", "-n", "-v", m)
		if err != nil && strings.Contains(s, "FATAL: Module") && strings.Contains(s, "not found") {
			continue // module does not exist on this kernel
		}
		if !strings.Contains(s, "install /bin/false") && !strings.Contains(s, "install /bin/true") &&
			!strings.Contains(s, "install /usr/bin/false") && !strings.Contains(s, "install /usr/bin/true") {
			bad = append(bad, m+" loadable")
		}
	}
	if len(bad) > 0 {
		return fail, strings.Join(bad, ", ")
	}
	return pass, ""
}

// modprobeHardening sorts before every vendor file: modprobe uses the
// first install command it reads, and openSUSE ships
// /usr/lib/modprobe.d/60-blacklist_fs-<fs>.conf whose install line loads
// the module anyway.
const modprobeHardening = "/etc/modprobe.d/00-limdm-hardening.conf"

func fixModprobe(a *Agent) error {
	kv := a.groupKV("modprobe")
	var b strings.Builder
	b.WriteString(managedHeader)
	for _, m := range sortedKeys(kv) {
		fmt.Fprintf(&b, "install %s /bin/false\nblacklist %s\n", m, m)
	}
	if _, err := writeIfChanged(modprobeHardening, b.String(), 0o644); err != nil {
		return err
	}
	if _, err := writeOrRemove("/etc/modprobe.d/60-limdm-hardening.conf", "", 0o644); err != nil { // name before 0.35
		return err
	}
	var errs []error
	for _, m := range sortedKeys(kv) {
		if strings.Contains("\n"+readFile("/proc/modules"), "\n"+strings.ReplaceAll(m, "-", "_")+" ") {
			if _, err := sh("modprobe", "-r", m); err != nil {
				errs = append(errs, fmt.Errorf("%s in use, unloads after reboot", m))
			}
		}
	}
	// another install line that sorts even earlier still wins: say so
	// instead of reporting a remediation that changed nothing
	if st, d := runModprobe(kv); st == fail && strings.Contains(d, "loadable") {
		errs = append(errs, fmt.Errorf("modprobe still resolves another install command (%s), check modprobe -c", d))
	}
	return errors.Join(errs...)
}

// ---- sshd ----

const sshDropin = "/etc/ssh/sshd_config.d/01-limdm.conf" // sshd uses the first value found, so sort first

func sshdBinary() string {
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd"} {
		if exists(p) {
			return p
		}
	}
	return ""
}

func runSSHD(kv map[string]string) (string, string) {
	bin := sshdBinary()
	if bin == "" {
		return na, "no SSH server installed"
	}
	// missing with socket activation (Ubuntu 24.04), sshd -T needs it
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil { //nolint:gosec // sshd privilege separation dir
		return fail, err.Error()
	}
	evals, err := sshdEffective(bin)
	if err != nil {
		return fail, err.Error()
	}
	var bad []string
	for _, k := range sortedKeys(kv) {
		for spec, got := range evals { // every Match context has to comply
			// an option this sshd does not print is compiled out (UsePAM on Alpine)
			if v, ok := got[k]; ok && !sshValueOK(v, kv[k]) {
				bad = append(bad, fmt.Sprintf("%s=%s (want %s)%s", k, got[k], kv[k], spec))
				break
			}
		}
	}
	if len(bad) > 0 {
		return fail, strings.Join(bad, ", ")
	}
	return pass, ""
}

// sshdHostKeyArgs: sshd -T and -t need a host key; a server that never
// started (Fedora Workstation, Arch, Alpine) has none yet, so a throwaway key
// stands in.
func sshdHostKeyArgs() ([]string, func()) {
	if keys, _ := filepath.Glob("/etc/ssh/ssh_host_*_key"); len(keys) > 0 || !hasCmd("ssh-keygen") {
		return nil, func() {}
	}
	dir, err := os.MkdirTemp("", "limdm-sshd-")
	if err != nil {
		return nil, func() {}
	}
	cleanup := func() { os.RemoveAll(dir) }
	if _, err := sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", dir+"/k"); err != nil {
		return nil, cleanup
	}
	return []string{"-h", dir + "/k"}, cleanup
}

// sshdEffective evaluates the effective server configuration for the global
// context and, so Match blocks count, for a connection as root and as each
// person with a local account (up to five). Keys are lower case.
func sshdEffective(bin string) (map[string]map[string]string, error) {
	specs := []string{""}
	users := append([]string{"root"}, peopleAccounts()...)
	if !sshdHasMatch(bin) { // no Match block: every connection gets the global values
		users = nil
	}
	for i, u := range users[:min(len(users), 6)] {
		addrs := []string{"203.0.113.1"}
		if i < 2 { // Match Address blocks for local networks: root and the first person
			addrs = append(addrs, "10.0.0.1", "172.16.0.1", "192.168.1.1")
		}
		for _, addr := range addrs {
			specs = append(specs, "user="+u+",host=client.invalid,addr="+addr+",laddr=127.0.0.1,lport=22")
		}
	}
	outs, err := sshdDumps(bin, specs) // sshd_cache.go
	if err != nil {
		return nil, err
	}
	res := map[string]map[string]string{}
	for spec, out := range outs {
		label := ""
		if spec != "" { // user and client address: each Match context is its own entry
			parts := strings.Split(spec, ",")
			label = " for " + strings.TrimPrefix(parts[0], "user=") + " from " + strings.TrimPrefix(parts[2], "addr=")
		}
		res[label] = parseSSHConfigDump(out)
	}
	return res, nil
}

// weakSSH lists weak algorithms the server offers and weak host keys.
func weakSSH(evals map[string]map[string]string, hostKeys map[string]int) []string {
	weak := map[string][]string{
		"ciphers":           {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256", "rijndael-cbc@lysator.liu.se"},
		"macs":              {"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64-etm@openssh.com"},
		"kexalgorithms":     {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"},
		"hostkeyalgorithms": {"ssh-dss", "ssh-rsa", "ssh-dss-cert-v01@openssh.com", "ssh-rsa-cert-v01@openssh.com"},
	}
	seen := map[string]bool{}
	var bad []string
	for _, got := range evals {
		for _, key := range sortedKeys(map[string]string{"ciphers": "", "macs": "", "kexalgorithms": "", "hostkeyalgorithms": ""}) {
			for _, alg := range strings.Split(got[key], ",") {
				if slices.Contains(weak[key], alg) && !seen[key+alg] {
					seen[key+alg] = true
					bad = append(bad, key+": "+alg)
				}
			}
		}
	}
	for f, bits := range hostKeys {
		switch {
		case strings.Contains(f, "_dsa_"):
			bad = append(bad, "host key "+f+": DSA")
		case strings.Contains(f, "_rsa_") && bits < 3072:
			bad = append(bad, fmt.Sprintf("host key %s: RSA %d bits", f, bits))
		}
	}
	slices.Sort(bad)
	return bad
}

// sshHostKeys reads the size of each host key with ssh-keygen.
func sshHostKeys() map[string]int {
	keys := map[string]int{}
	files, _ := filepath.Glob("/etc/ssh/ssh_host_*_key.pub")
	for _, f := range files {
		if out, err := sh("ssh-keygen", "-l", "-f", f); err == nil {
			if fields := strings.Fields(out); len(fields) > 0 {
				keys[filepath.Base(f)], _ = strconv.Atoi(fields[0])
			}
		}
	}
	return keys
}

func runSSHCrypto(a *Agent) (string, string) {
	bin := sshdBinary()
	if bin == "" {
		return na, "no SSH server installed"
	}
	_ = os.MkdirAll("/run/sshd", 0o755) //nolint:gosec // sshd privilege separation dir
	evals, err := sshdEffective(bin)
	if err != nil {
		return fail, err.Error()
	}
	if bad := weakSSH(evals, sshHostKeys()); len(bad) > 0 {
		if hasCmd("update-crypto-policies") { // the policy back end sets them, see crypto.policy
			bad = append(bad, "the system crypto policy may set these (see crypto.policy)")
		}
		return fail, strings.Join(bad, "; ")
	}
	return pass, ""
}

const sshCryptoDropin = "/etc/ssh/sshd_config.d/02-limdm-crypto.conf"

// fixSSHCrypto offers only strong algorithms this OpenSSH supports; weak
// host keys are reported, not replaced (clients would see a new key).
func fixSSHCrypto(a *Agent) error {
	bin := sshdBinary()
	if bin == "" {
		return nil
	}
	if err := sshdDropinsActive(); err != nil {
		return err
	}
	algs, err := sshStrongAlgs()
	if err != nil {
		return err
	}
	old, readErr := os.ReadFile(sshCryptoDropin)
	changed, err := writeIfChanged(sshCryptoDropin, managedHeader+algs, 0o600)
	if err != nil || !changed {
		return err
	}
	keyArgs, cleanup := sshdHostKeyArgs()
	_, err = sh(bin, append([]string{"-t"}, keyArgs...)...)
	cleanup()
	if err != nil {
		if readErr == nil {
			err = errors.Join(err, os.WriteFile(sshCryptoDropin, old, 0o600)) //nolint:gosec // constant path, restoring the previous file
		} else {
			err = errors.Join(err, os.Remove(sshCryptoDropin))
		}
		return err
	}
	for _, unit := range []string{"ssh", "sshd"} {
		_ = svc("reload-or-restart", unit)
	}
	return nil
}

func sshValueOK(got, want string) bool {
	if n, ok := strings.CutPrefix(want, "<="); ok && strings.Contains(n, ":") {
		// MaxStartups start:rate:full, every field at most the bound
		g, w := strings.Split(got, ":"), strings.Split(n, ":")
		if len(g) != len(w) {
			return false
		}
		for i := range g {
			if !sshValueOK(g[i], "<="+w[i]) {
				return false
			}
		}
		return true
	}
	if n, ok := strings.CutPrefix(want, "<="); ok {
		g, err1 := strconv.Atoi(got)
		w, _ := strconv.Atoi(n)
		return err1 == nil && g > 0 && g <= w
	}
	return slices.Contains(strings.Split(want, "|"), got) // a|b: either value complies
}

// sshWanted is the value a fix writes: the bound, or the first of a|b.
func sshWanted(v string) string {
	if n, ok := strings.CutPrefix(v, "<="); ok {
		return n
	}
	first, _, _ := strings.Cut(v, "|")
	return first
}

func fixSSHD(a *Agent) error {
	bin := sshdBinary()
	if bin == "" {
		return nil
	}
	if err := sshdDropinsActive(); err != nil {
		return err
	}
	kv := a.groupKV("sshd")
	known := sshdKnownKeys(bin)
	var b strings.Builder
	b.WriteString(managedHeader)
	for _, k := range sortedKeys(kv) {
		if known != nil && !known[k] {
			continue // compiled out of this sshd, writing it would only warn
		}
		fmt.Fprintf(&b, "%s %s\n", k, sshWanted(kv[k]))
	}
	old, readErr := os.ReadFile(sshDropin)
	changed, err := writeIfChanged(sshDropin, b.String(), 0o600)
	if err != nil || !changed {
		return err
	}
	keyArgs, cleanup := sshdHostKeyArgs()
	_, err = sh(bin, append([]string{"-t"}, keyArgs...)...)
	cleanup()
	if err != nil {
		// never leave sshd with a config it cannot load
		if readErr == nil {
			err = errors.Join(err, os.WriteFile(sshDropin, old, 0o600)) //nolint:gosec // constant path, restoring the previous file
		} else {
			err = errors.Join(err, os.Remove(sshDropin))
		}
		return err
	}
	for _, unit := range []string{"ssh", "sshd"} {
		_ = svc("reload-or-restart", unit) // only one of ssh/sshd exists
	}
	return nil
}

// ---- individual checks ----

func runOSSupported(a *Agent) (string, string) {
	pkg := ""
	switch a.host.family {
	case "arch":
		pkg = eolKernelPackage()
	case "void":
		pkg = voidEOLKernel()
	}
	if pkg != "" {
		return fail, "the running kernel " + pkg + " is no longer in the repositories (end of life series), install a supported one"
	}
	eolStatus, eolNote := a.host.osEOL(time.Now())
	if eolStatus == fail {
		return fail, eolNote
	}
	min, ok := a.pol.MinOSVersion[a.host.ID]
	if ok && api.CompareVersions(a.host.Version, min) < 0 {
		return fail, fmt.Sprintf("%s is below the minimum %s", a.host.Version, min)
	}
	detail := a.host.Name
	if !ok {
		detail += " (no minimum version declared)"
	}
	if eolNote != "" {
		detail += ", " + eolNote
	}
	return pass, detail
}

func runSecurityUpdates(a *Agent) (string, string) {
	all, sec, err := a.host.pendingUpdates()
	if errors.Is(err, errPendingCollecting) {
		return na, err.Error()
	}
	if err != nil {
		return fail, "update status unknown: " + err.Error()
	}
	detail := fmt.Sprintf("%d security updates, %d updates in total pending", sec, all)
	a.securitySince(sec, time.Now())
	if sec == 0 {
		return pass, detail
	}
	// Patch process working: pending updates are tolerated until the next window run.
	if a.pol.Updates.Installs() && time.Since(a.state.LastUpdateRun) < updateGap(a.pol.Updates) {
		return pass, detail + ", installed in the next maintenance window"
	}
	return fail, detail
}

// flatpakSystemRepoConfig is the configuration of the system Flatpak installation.
const flatpakSystemRepoConfig = "/var/lib/flatpak/repo/config"

// runPackageSignatures fails when an enabled package source installs
// packages without a signature check: apt trusted=yes or allow-insecure
// (per source or globally in apt.conf), rpm without
// gpgcheck, a pacman repository without PackageRequired, a Flatpak remote
// with gpg-verify=false. pacman's LocalFileSigLevel (Optional by default,
// for pacman -U of local files) is left alone.
func runPackageSignatures(a *Agent) (string, string) {
	var bad []string
	for _, r := range a.host.repos() {
		if r.Enabled && r.Check == "none" {
			bad = append(bad, r.Name+" ("+r.URL+")")
		}
	}
	for _, name := range flatpakUnverified(readFile(flatpakSystemRepoConfig)) {
		bad = append(bad, "flatpak remote "+name)
	}
	if a.host.family == "debian" && hasCmd("apt-config") {
		out, _ := sh("apt-config", "dump")
		for _, k := range aptUnverifiedConfig(out) {
			bad = append(bad, "apt "+k+" is on")
		}
	}
	if len(bad) == 0 {
		detail := "every enabled package source verifies signatures"
		if a.host.family == "void" { // reported, not failed: a stale key alone verifies nothing
			if signers, err := xbpsSigners(); err == nil {
				if unused := xbpsUnusedKeys(filepath.Join(xbpsDB, "keys"), signers); len(unused) > 0 {
					detail += "; trusted xbps keys of no configured repository: " + strings.Join(unused, ", ")
				}
			}
		}
		return pass, detail
	}
	slices.Sort(bad)
	if len(bad) > 5 {
		bad = append(bad[:5], fmt.Sprintf("%d more", len(bad)-5))
	}
	return fail, "without signature check: " + strings.Join(bad, ", ")
}

// flatpakUnverified lists the enabled remotes of a Flatpak repo config
// ([remote "name"] sections) that set gpg-verify=false.
func flatpakUnverified(conf string) []string {
	var res []string
	name, off, disabled := "", false, false
	flush := func() {
		if name != "" && off && !disabled {
			res = append(res, name)
		}
	}
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			flush()
			name, off, disabled = "", false, false
			if n, ok := strings.CutPrefix(line, `[remote "`); ok {
				name = strings.TrimSuffix(n, `"]`)
			}
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(k) {
		case "gpg-verify":
			off = strings.TrimSpace(v) == "false"
		case "xa.disable":
			disabled = strings.TrimSpace(v) == "true"
		}
	}
	flush()
	return res
}

func runRebootPending(a *Agent) (string, string) {
	if !a.host.rebootRequired() {
		a.state.RebootSince = time.Time{}
		return pass, ""
	}
	if a.state.RebootSince.IsZero() {
		a.state.RebootSince = time.Now().Round(0)
	}
	since := time.Since(a.state.RebootSince)
	// a date, not a running duration: the detail would change the status
	// (and resend the whole inventory) every hour
	detail := "reboot required since " + a.state.RebootSince.UTC().Format("2006-01-02")
	if since > 7*24*time.Hour {
		return fail, detail
	}
	return pass, detail
}

func runDiskEncryption(a *Agent) (string, string) {
	if de := a.pol.Extra.DiskEncryption; de != nil && de.RequireAll {
		var open, ok []string
		for _, v := range nativeVolumes() {
			switch {
			case de.Excluded(v.Mount), !v.EncryptionExpected():
			case v.Encrypted:
				ok = append(ok, v.Mount+" ("+v.Encryption+")")
			default:
				open = append(open, v.Mount)
			}
		}
		if len(open) > 0 {
			return fail, "not encrypted: " + strings.Join(open, ", ") + " (reinstall with LUKS or exclude the mount point)"
		}
		if len(ok) == 0 {
			return fail, "no encrypted volume found"
		}
		return pass, "encrypted: " + strings.Join(ok, ", ")
	}
	// image based systems (ostree, composefs) mount an overlay at /: the
	// data lives on /sysroot, otherwise /var holds it
	for _, mnt := range []string{"/", "/sysroot", "/var"} {
		out, err := sh("findmnt", "-n", "-o", "SOURCE,FSTYPE", mnt)
		f := strings.Fields(out)
		if err != nil || len(f) < 2 {
			continue
		}
		src, fstype := f[0], f[1]
		if i := strings.Index(src, "["); i > 0 { // btrfs subvolume: /dev/mapper/x[/root]
			src = src[:i]
		}
		if !strings.HasPrefix(src, "/dev/") && fstype != "zfs" {
			continue // overlay, composefs, tmpfs
		}
		if m := volumeEncryption(src, fstype, mnt); m != "" {
			return pass, mnt + " (" + src + ") is encrypted: " + m
		}
		return fail, mnt + " (" + src + ") is not encrypted (reinstall with LUKS required)"
	}
	return fail, "no block device found below /"
}

func runFirewall(a *Agent) (string, string) {
	if onPVE() { // pve-firewall (iptables) or proxmox-firewall (nftables) reads the same switch
		if out, err := sh("pve-firewall", "status"); err == nil && strings.Contains(out, "Status: enabled/running") {
			return pass, "pve-firewall enabled and running"
		}
		return fail, "pve-firewall is not enabled and running (Datacenter, Firewall, Options in the Proxmox web interface)"
	}
	switch {
	case unitActive("firewalld"):
		if open := firewalldOpenZones(); len(open) > 0 {
			return fail, "firewalld lets unsolicited inbound traffic in: " + strings.Join(open, ", ")
		}
		if off := unitOffAtBoot("firewalld"); off != "" {
			return fail, "firewalld active, but " + off + " at boot"
		}
		return pass, "firewalld active"
	case hasCmd("ufw") && ufwActive():
		out, _ := sh("ufw", "status", "verbose")
		if _, pol := parseUFWStatus(out); pol.In != "deny" && pol.In != "reject" {
			return fail, "ufw active, but its default for incoming traffic is " + firstNonEmpty(pol.In, "unknown") + " (deny required)"
		}
		if added, _ := sh("ufw", "show", "added"); len(ufwExposure(added)) > 0 {
			return fail, "ufw lets unsolicited inbound traffic in: " + strings.Join(ufwExposure(added), ", ")
		}
		if ufwSkipsIPv6(readFile(ufwDefaults), readFile(ifInet6)) {
			return fail, "ufw active, but IPV6 is not yes in " + ufwDefaults + ": inbound IPv6 is not filtered"
		}
		if off := unitOffAtBoot("ufw"); off != "" {
			return fail, "ufw active, but ufw.service " + off + " at boot"
		}
		return pass, "ufw active"
	}
	if out, err := sh("nft", "list", "ruleset"); err == nil && nftDropsInput(out) {
		return pass, "nftables input chain with policy drop for IPv4 and IPv6"
	}
	return fail, "no host firewall dropping unsolicited inbound traffic"
}

// netClassDir lists the network interfaces; physical ones have a device link.
var netClassDir = "/sys/class/net"

// firewalldOpenZones are the active zones with target ACCEPT that let
// unsolicited traffic in from the network: the default zone (it takes every
// interface bound nowhere else) or a zone bound to a physical interface.
// ACCEPT zones of virtual interfaces (Docker, libvirt bridges, VPN tunnels)
// or of source networks only are the admin's deliberate trust.
func firewalldOpenZones() []string {
	def, _ := sh("firewall-cmd", "--get-default-zone")
	def = strings.TrimSpace(def)
	active, _ := sh("firewall-cmd", "--get-active-zones")
	order, ifaces := []string{}, map[string][]string{}
	add := func(z string) {
		if _, ok := ifaces[z]; !ok {
			order, ifaces[z] = append(order, z), nil
		}
	}
	if def != "" {
		add(def)
	}
	zone := ""
	for _, l := range strings.Split(active, "\n") {
		t := strings.TrimSpace(l)
		switch v, isIfaces := strings.CutPrefix(t, "interfaces:"); {
		case t == "":
		case !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t"):
			zone = strings.Fields(t)[0] // firewalld 2 prints "public (default)"
			add(zone)
		case isIfaces && zone != "":
			ifaces[zone] = append(ifaces[zone], strings.Fields(v)...)
		}
	}
	var open []string
	physicalZones := map[string]bool{}
	for _, z := range order {
		physical := z == def
		for _, i := range ifaces[z] {
			physical = physical || exists(filepath.Join(netClassDir, i, "device"))
		}
		if !physical {
			continue
		}
		physicalZones[z] = true
		info, err := sh("firewall-cmd", "--info-zone="+z)
		if err != nil {
			continue
		}
		for _, why := range firewalldZoneExposure(info) {
			open = append(open, z+" "+why)
		}
	}
	// policies (firewalld 0.9 and newer) run before the zones
	if pols, err := sh("firewall-cmd", "--list-all-policies"); err == nil {
		open = append(open, firewalldPolicyExposure(pols, physicalZones)...)
	}
	return open
}

func fixFirewall(a *Agent) error {
	if !a.pol.Firewall.Enforce {
		return errors.New("firewall enforce is off")
	}
	if err := a.applyFirewall(); err != nil {
		return err
	}
	if a.host.family != "alpine" && a.host.family != "void" && unitActive("firewalld") {
		return firewalldLeftOpen(firewalldOpenZones())
	}
	return nil
}

func (a *Agent) applyFirewall() error {
	if a.pol.Firewall.Template {
		return errUnrendered
	}
	if onPVE() { // ufw or firewalld next to pve-firewall would cut corosync, migration and the web interface
		return errPVEFirewall
	}
	// A running firewalld or ufw stays as it is: an ACCEPT zone or a ufw
	// default of allow is reported by the check, never switched by the
	// agent (that could cut access the admin relies on). Only the declared
	// rules are kept in line, as with a passing check.
	nftOwn := a.host.family == "alpine" || a.host.family == "void" // no firewalld or ufw units: LiMDM's own nft table
	if !nftOwn {
		switch {
		case unitActive("firewalld"):
			return errors.Join(enableAtBoot("firewalld"), a.syncFirewallBackend(false))
		case hasCmd("ufw") && ufwActive():
			return errors.Join(enableAtBoot("ufw"), a.syncFirewallBackend(true))
		}
	}
	if nftOwn { // nftables with LiMDM's own table (firewall_nft.go)
		if !hasCmd("nft") {
			if err := a.host.install("nftables"); err != nil {
				return err
			}
		}
		return a.syncNftables() // never starts or reloads nftables: that would flush every other table
	}
	if a.host.family == "debian" {
		// A hand written nftables ruleset (VPN clients such as NetBird add their own
		// tables) must not be overlaid with ufw; report instead of clobbering it.
		if unitActive("nftables") && !hasCmd("ufw") {
			return errors.New("nftables is managed locally: add an input chain with policy drop")
		}
		if !hasCmd("ufw") {
			if err := a.host.install("ufw"); err != nil {
				return err
			}
		}
		// allow rules first so enabling never cuts an active SSH session
		if err := a.syncFirewallBackend(true); err != nil {
			return err
		}
		if _, err := sh("ufw", "default", "deny", "incoming"); err != nil {
			return err
		}
		_, err := sh("ufw", "--force", "enable")
		return err
	}
	if !hasCmd("firewall-cmd") {
		if err := a.host.install("firewalld"); err != nil {
			return err
		}
	}
	if err := svc("enable-now", "firewalld"); err != nil {
		return err
	}
	return a.syncFirewallBackend(false)
}

func runMACEnabled(a *Agent) (string, string) {
	if readTrim("/sys/module/apparmor/parameters/enabled") == "Y" {
		if gaps := appArmorGaps(); len(gaps) > 0 {
			return fail, "AppArmor enabled, but " + strings.Join(gaps, ", ")
		}
		return pass, "AppArmor enabled"
	}
	if exists("/sys/fs/selinux/enforce") {
		if gaps := selinuxHostGaps(false); len(gaps) > 0 {
			return fail, "SELinux enabled, but " + strings.Join(gaps, ", ")
		}
		return pass, "SELinux enabled"
	}
	// reported only: the agent neither installs AppArmor nor edits the
	// kernel command line. The active modules show what lsm= lacks.
	if exists("/sys/module/apparmor") && a.host.family == "void" { // no apparmor.service: a runit core service loads the profiles
		return fail, "AppArmor is built into the kernel but not enabled: install apparmor and runit-void-apparmor, set APPARMOR=complain or enforce in " +
			voidAppArmor + " and add apparmor=1 security=apparmor to the kernel command line (active: " + readTrim("/sys/kernel/security/lsm") + ")"
	}
	if exists("/sys/module/apparmor") { // built in, not in lsm= (Arch, Manjaro)
		return fail, "AppArmor is built into the kernel but not enabled: install apparmor, enable apparmor.service and add apparmor to lsm= on the kernel command line (active: " +
			readTrim("/sys/kernel/security/lsm") + ")"
	}
	if lsm := readTrim("/sys/kernel/security/lsm"); lsm != "" {
		return fail, "neither AppArmor nor SELinux enabled, kernel security modules: " + lsm
	}
	return fail, "neither AppArmor nor SELinux enabled"
}

func runMACEnforcing(a *Agent) (string, string) {
	if exists("/sys/fs/selinux/enforce") {
		if readTrim("/sys/fs/selinux/enforce") != "1" {
			return fail, "SELinux permissive"
		}
		if gaps := selinuxHostGaps(true); len(gaps) > 0 {
			return fail, "SELinux enforcing, but " + strings.Join(gaps, ", ")
		}
		return pass, "SELinux enforcing"
	}
	if readTrim("/sys/module/apparmor/parameters/enabled") == "Y" {
		if exists(apparmorProfiles) {
			return appArmorEnforcing(readFile(apparmorProfiles))
		}
		if !hasCmd("aa-status") {
			return fail, "AppArmor enabled, enforcement unknown: aa-status missing (install the AppArmor utilities)"
		}
		out, _ := sh("aa-status", "--complaining")
		if n, _ := strconv.Atoi(strings.TrimSpace(out)); n > 0 {
			return fail, fmt.Sprintf("%d AppArmor profiles in complain mode", n)
		}
		return pass, "AppArmor profiles enforcing"
	}
	return fail, "no mandatory access control enabled"
}

// efivarsDir holds the UEFI variables; a variable for tests.
var efivarsDir = "/sys/firmware/efi/efivars"

// efiFlag reads a one byte UEFI variable after its 4 byte attribute header:
// set is true for value 1, ok is false when the variable is missing.
func efiFlag(name string) (set, ok bool) {
	b, err := os.ReadFile(filepath.Join(efivarsDir, name))
	if err != nil {
		return false, false
	}
	return len(b) >= 5 && b[4] == 1, true
}

// runSecureBoot also reads shim's MokSBStateRT: after mokutil
// --disable-validation shim boots anything and the kernel treats Secure
// Boot as off (no lockdown, no forced module signatures) although the
// firmware variable still says enabled.
func runSecureBoot(a *Agent) (string, string) {
	on, ok := efiFlag("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	if !ok {
		if !exists(filepath.Dir(efivarsDir)) {
			return fail, "not booted with UEFI"
		}
		return fail, "Secure Boot state unreadable"
	}
	if !on {
		if setup, _ := efiFlag("SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"); setup {
			return fail, "Secure Boot disabled, the firmware is in setup mode (no platform key enrolled)"
		}
		return fail, "Secure Boot disabled"
	}
	if insecure, _ := efiFlag("MokSBStateRT-605dab50-e046-4300-abb6-3dd810dd8b23"); insecure {
		return fail, "Secure Boot is enabled in the firmware, but shim validation is disabled (mokutil --enable-validation)"
	}
	return pass, "Secure Boot is enabled"
}

func shadowEntries() [][]string {
	var out [][]string
	for _, line := range strings.Split(readFile("/etc/shadow"), "\n") {
		if f := strings.Split(line, ":"); len(f) >= 2 && f[0] != "" {
			out = append(out, f)
		}
	}
	return out
}

func runEmptyPasswords(a *Agent) (string, string) {
	var bad []string
	for _, f := range shadowEntries() {
		if f[1] == "" {
			bad = append(bad, f[0])
		}
	}
	if len(bad) > 0 {
		return fail, "empty password: " + strings.Join(bad, ", ")
	}
	return pass, ""
}

func fixEmptyPasswords(a *Agent) error {
	var errs []error
	for _, f := range shadowEntries() {
		if f[1] == "" {
			if _, err := sh("passwd", "-l", f[0]); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func runUID0(a *Agent) (string, string) {
	var bad []string
	for _, line := range strings.Split(readFile("/etc/passwd"), "\n") {
		if f := strings.Split(line, ":"); len(f) > 3 && f[2] == "0" && f[0] != "root" {
			bad = append(bad, f[0])
		}
	}
	if len(bad) > 0 {
		return fail, "other UID 0 accounts: " + strings.Join(bad, ", ")
	}
	return pass, ""
}

func groupMembers(group string) []string {
	for _, line := range strings.Split(readFile("/etc/group"), "\n") {
		if f := strings.Split(line, ":"); len(f) == 4 && f[0] == group && f[3] != "" {
			return strings.Split(f[3], ",")
		}
	}
	return nil
}

// runAdmins only applies once users are managed centrally; before that local admins are expected.
func runAdmins(a *Agent) (string, string) {
	if !a.pol.Login.Enabled {
		return na, "central login not declared"
	}
	allowed := map[string]bool{}
	for _, u := range a.users {
		if u.Admin {
			allowed[u.Username] = true
		}
	}
	if extra := a.unapprovedAdmins(allowed); len(extra) > 0 {
		return fail, "unapproved admins: " + strings.Join(extra, ", ")
	}
	return pass, ""
}

// unapprovedAdmins lists the accounts with a route to root that allowed
// does not name: sudo admins, other sudoers groups and %#gid, doas, docker
// and the other root equivalent groups.
func (a *Agent) unapprovedAdmins(allowed map[string]bool) []string {
	sudoers := sudoersText(sudoersWalk(sudoersMains()...))
	var extra []string
	for _, m := range sudoAdmins(readFile("/etc/passwd"), readFile("/etc/group"), sudoers, a.host.adminGroup()) {
		if !allowed[m] {
			extra = append(extra, m)
		}
	}
	for _, m := range peopleAccounts() {
		if !allowed[m] && !slices.Contains(extra, m) && privileged(m) != "" {
			extra = append(extra, m)
		}
	}
	return extra
}

// runStoreSudo: root bypasses the store lock (sudo dnf, sudo apt), so with
// the lock on only admins LiMDM manages may reach root.
func runStoreSudo(a *Agent) (string, string) {
	if c := a.state.Catalog; c == nil || !c.StoresReadOnly {
		return na, "store lock off"
	}
	if extra := a.unapprovedAdmins(lockAdmins(a.users, a.pol.Extra.LocalUsers, a.pol.Extra.Sudo, groupMembers)); len(extra) > 0 {
		return fail, "unapproved admins: " + strings.Join(extra, ", ")
	}
	return pass, ""
}

// lockAdmins are the admins LiMDM manages: central login users with admin
// rights, declared local users in an admin group and the principals of
// declared sudo rules (members of a %group principal included).
func lockAdmins(users []api.User, local []api.LocalUser, sudo *api.Sudo, members func(string) []string) map[string]bool {
	out := map[string]bool{}
	for _, u := range users {
		if u.Admin {
			out[u.Username] = true
		}
	}
	for _, u := range local {
		if !u.Locked && slices.ContainsFunc(u.Groups, func(g string) bool { return slices.Contains(adminGroups, g) }) {
			out[u.Name] = true
		}
	}
	if sudo != nil {
		for _, r := range sudo.Rules {
			for _, p := range r.Principals {
				if g, ok := strings.CutPrefix(p, "%"); ok {
					for _, m := range members(g) {
						out[m] = true
					}
				} else {
					out[p] = true
				}
			}
		}
	}
	return out
}

// sudoAdmins lists the accounts sudo makes admins: members of the host's
// admin group and of the other admin groups sudoers grants (%admin on
// Ubuntu), also by primary group, and users sudoers names itself. root
// does not count.
func sudoAdmins(passwd, group, sudoers, adminGroup string) []string {
	var out []string
	add := func(n string) {
		if n != "" && n != "root" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	gids := map[string]bool{}
	for _, l := range strings.Split(group, "\n") {
		f := strings.Split(l, ":")
		if len(f) != 4 || !slices.Contains(adminGroups, f[0]) || f[0] != adminGroup && !sudoersNames(sudoers, nil, f[0]) {
			continue
		}
		gids[f[2]] = true
		for _, m := range strings.Split(f[3], ",") {
			add(m)
		}
	}
	for _, l := range strings.Split(passwd, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 || f[2] == "0" {
			continue
		}
		if gids[f[3]] || sudoersNames(sudoers, []string{f[0], "#" + f[2]}) {
			add(f[0])
		}
	}
	return out
}

const pwqualityMain = "/etc/security/pwquality.conf" //nolint:gosec // a path, not a credential

// pwqualityKeys are the keys the agent's drop-in sets.
var pwqualityKeys = []string{"minlen", "minclass", "maxrepeat", "dictcheck", "enforce_for_root"}

// commentKeys comments out active lines of conf that set one of keys.
func commentKeys(conf string, keys []string) string {
	lines := strings.Split(conf, "\n")
	for i, l := range lines {
		k, _, _ := strings.Cut(l, "=")
		if slices.Contains(keys, strings.TrimSpace(k)) {
			lines[i] = "# " + l + " # disabled by LiMDM, set in pwquality.conf.d/60-limdm.conf"
		}
	}
	return strings.Join(lines, "\n")
}

// pwqualitySettings merges the pwquality configuration (contents in the
// order libpwquality reads them: drop-ins first, the main file last) with
// the pam_pwquality arguments of the password stack, which win. Bare keys
// (enforce_for_root) map to "".
func pwqualitySettings(conf, pamLines []string) map[string]string {
	m := map[string]string{}
	for _, c := range conf {
		for _, l := range strings.Split(c, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				k, v, _ := strings.Cut(l, "=")
				m[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	for _, l := range pamLines {
		f := strings.Fields(l)
		i := slices.IndexFunc(f, func(s string) bool { return strings.HasSuffix(s, "pam_pwquality.so") })
		for _, a := range f[i+1:] {
			k, v, _ := strings.Cut(a, "=")
			m[k] = v
		}
	}
	return m
}

// pwqualityGaps checks the settings fixPWQuality writes (CIS 5.3.3.2.x):
// minlen 14, three character classes (minclass or negative credits),
// dictcheck not off, maxrepeat 1 to 3 and enforce_for_root.
func pwqualityGaps(m map[string]string) []string {
	var gaps []string
	if n := atoiOr(m["minlen"], 8); n < 14 {
		gaps = append(gaps, fmt.Sprintf("minlen=%d (want >= 14)", n))
	}
	credits := 0
	for _, k := range []string{"dcredit", "ucredit", "lcredit", "ocredit"} {
		if atoiOr(m[k], 0) < 0 {
			credits++
		}
	}
	if atoiOr(m["minclass"], 0) < 3 && credits < 3 {
		gaps = append(gaps, "minclass="+m["minclass"]+" (want >= 3)")
	}
	if v, ok := m["dictcheck"]; ok && atoiOr(v, 1) == 0 {
		gaps = append(gaps, "dictcheck=0")
	}
	if n := atoiOr(m["maxrepeat"], 0); n < 1 || n > 3 {
		gaps = append(gaps, "maxrepeat="+m["maxrepeat"]+" (want 1 to 3)")
	}
	if _, ok := m["enforce_for_root"]; !ok {
		gaps = append(gaps, "enforce_for_root not set")
	}
	return gaps
}

// pwqualityPamLines are the pam_pwquality lines of the passwd service, or
// of the shared stacks where there is none.
func pwqualityPamLines() []string {
	if pamServiceFile("passwd") != "" {
		return pamPhaseLines(pamService("passwd"), "password", "pam_pwquality.so")
	}
	var out []string
	for _, f := range []string{"/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/base-password"} {
		out = append(out, pamPhaseLines(readFile(f), "password", "pam_pwquality.so")...)
	}
	return out
}

// pwqualityStack is the shared password stack the agent edits itself where
// no tool adds pam_pwquality (Debian: pam-auth-update with the package,
// Fedora: authselect, SUSE: pam-config).
var pwqualityStack = map[string]string{"arch": "/etc/pam.d/system-auth", "alpine": "/etc/pam.d/base-password", "void": "/etc/pam.d/system-auth"}

func pamHasPWQuality() bool {
	for _, f := range []string{"/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/base-password"} {
		if len(pamLines(readFile(f), "pam_pwquality.so")) > 0 {
			return true
		}
	}
	return false
}

// insertPWQuality puts pam_pwquality before the first password module, so
// pam_unix (try_first_pass/use_authtok) takes the checked password.
func insertPWQuality(content string) (string, error) {
	if len(pamLines(content, "pam_pwquality.so")) > 0 {
		return content, nil
	}
	lines := strings.Split(content, "\n")
	for i, l := range lines {
		if f := strings.Fields(l); len(f) >= 3 && (f[0] == "password" || f[0] == "-password") {
			return strings.Join(slices.Insert(lines, i, "password   required   pam_pwquality.so retry=3"), "\n"), nil
		}
	}
	return "", errors.New("no password module found")
}

func runPWQuality(a *Agent) (string, string) {
	if !pamHasPWQuality() {
		return fail, "pam_pwquality not in the PAM stack"
	}
	if !passwdHasPWQuality() {
		return fail, "pam_pwquality not in the password stack of the passwd service (" + pamServiceFile("passwd") + ")"
	}
	// libpwquality reads the drop-ins first and the main file last: it wins
	files, _ := filepath.Glob("/etc/security/pwquality.conf.d/*.conf")
	var conf []string
	for _, f := range append(files, pwqualityMain) {
		conf = append(conf, readFile(f))
	}
	m := pwqualitySettings(conf, pwqualityPamLines())
	if gaps := pwqualityGaps(m); len(gaps) > 0 {
		return fail, strings.Join(gaps, ", ")
	}
	return pass, "minlen=" + m["minlen"]
}

// pwqualityPkg provides pam_pwquality; Fedora ships it with pam.
var pwqualityPkg = map[string]string{"debian": "libpam-pwquality", "arch": "libpwquality", "alpine": "libpwquality", "suse": "pam_pwquality", "void": "libpwquality"}

func fixPWQuality(a *Agent) error {
	if pkg := pwqualityPkg[a.host.family]; pkg != "" && !a.host.isInstalled(pkg) {
		if err := a.host.install(pkg); err != nil {
			return err
		}
	}
	if a.host.family == "suse" && !pamHasPWQuality() { // pam-config owns common-password there
		if out, err := sh("pam-config", "--add", "--pwquality"); err != nil {
			return fmt.Errorf("pam-config --add --pwquality: %s", lastLines(out, 2))
		}
	}
	if f := pwqualityStack[a.host.family]; f != "" && exists(f) && !pamHasPWQuality() {
		next, err := insertPWQuality(readFile(f))
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if _, err := writeIfChanged(f, next, 0o644); err != nil {
			return err
		}
	}
	if pwqualityStack[a.host.family] != "" {
		if err := fixPasswdPWQuality(); err != nil {
			return err
		}
	}
	// the main file is read last and would override the drop-in
	if cur := readFile(pwqualityMain); cur != "" {
		if _, err := writeIfChanged(pwqualityMain, commentKeys(cur, pwqualityKeys), 0o644); err != nil {
			return err
		}
	}
	_, err := writeIfChanged("/etc/security/pwquality.conf.d/60-limdm.conf",
		managedHeader+"minlen = 14\nminclass = 3\nmaxrepeat = 3\ndictcheck = 1\nenforce_for_root\n", 0o644)
	return err
}

func runSSO(a *Agent) (string, string) {
	if !a.pol.Login.Enabled {
		return na, "desktop login not declared"
	}
	if !pamActive() {
		return fail, "PAM integration missing"
	}
	if on := autologinOn(); len(on) > 0 { // a session without SSO, see applyUsers
		return fail, "not enforced: automatic login in " + strings.Join(on, ", ")
	}
	return pass, fmt.Sprintf("%s, %d users", a.pol.Login.Issuer, len(a.users))
}

// timeDaemons are the time synchronisation services in use on Linux (Void:
// isc-ntpd of ntp, ntpd-rs).
var timeDaemons = []string{"chronyd", "chrony", "systemd-timesyncd", "ntpsec", "ntpd", "ntp", "openntpd", "isc-ntpd", "ntpd-rs"}

// clockSkewMax is how far the device clock may be off the server's before
// time.sync fails: TLS, certificate renewal and evidence need a correct clock.
const clockSkewMax = 2 * time.Minute

func runTimeSync(a *Agent) (string, string) {
	for _, u := range timeDaemons {
		if unitActive(u) {
			return timeSyncVerdict(u, time.Duration(a.clockSkew.Load()), daemonSynced(u))
		}
	}
	return fail, "no time synchronisation service active"
}

// timeSyncVerdict: an active daemon passes only when it synchronised and the
// clock agrees with the server's (skew from the last check in). A daemon
// that cannot reach its servers (UDP 123 blocked) is not enough.
func timeSyncVerdict(unit string, skew time.Duration, synced bool) (string, string) {
	if skew.Abs() > clockSkewMax {
		return fail, "clock offset to the server: " + skew.Round(time.Minute).String()
	}
	if !synced {
		return fail, "not synchronised: " + unit
	}
	return pass, unit + " active"
}

// daemonSynced asks the daemon whether it synchronised, where it can say
// so reliably; other daemons count as synchronised (the skew still applies).
func daemonSynced(unit string) bool {
	switch unit {
	case "systemd-timesyncd":
		out, err := run(10*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
		return err != nil || strings.TrimSpace(out) != "no"
	case "chronyd", "chrony":
		// a chronyd that does not answer (crashing, restarting) is not synchronised
		out, err := run(10*time.Second, "chronyc", "-n", "tracking")
		return err == nil && !chronyUnsynced(out)
	}
	return true
}

// chronyUnsynced reads "Leap status : Not synchronised" from chronyc tracking.
func chronyUnsynced(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == "Leap status" {
			return strings.TrimSpace(v) == "Not synchronised"
		}
	}
	return false
}

func fixTimeSync(a *Agent) error {
	// an installed daemon is started instead of installing another one: on
	// Debian, systemd-timesyncd conflicts with ntpsec and apt would remove it
	if !a.host.isInstalled("chrony") {
		// unit names differ by distribution (Arch and Fedora: ntpd, Void: isc-ntpd)
		for _, d := range []struct {
			pkg   string
			units []string
		}{{"ntpsec", []string{"ntpsec", "ntpd"}}, {"ntp", []string{"ntp", "ntpd", "isc-ntpd"}}, {"openntpd", []string{"openntpd"}}, {"ntpd-rs", []string{"ntpd-rs"}}} {
			if a.host.isInstalled(d.pkg) {
				for _, u := range d.units {
					if svc("enable-now", u) == nil {
						return nil
					}
				}
			}
		}
		if a.host.family == "alpine" {
			return svc("enable-now", "ntpd") // busybox ntpd, always there
		}
	}
	if a.host.isInstalled("chrony") {
		unit := "chronyd"
		if a.host.family == "debian" {
			unit = "chrony"
		}
		err := svc("enable-now", unit)
		return err
	}
	if a.host.family == "arch" { // part of systemd on Arch
		return svc("enable-now", "systemd-timesyncd")
	}
	if a.host.family == "debian" {
		if err := a.host.install("systemd-timesyncd"); err != nil {
			return err
		}
		err := svc("enable-now", "systemd-timesyncd")
		return err
	}
	if err := a.host.install("chrony"); err != nil {
		return err
	}
	err := svc("enable-now", "chronyd")
	return err
}

// syslogDaemons keep logs on disk on systems without journald (OpenRC:
// busybox syslogd is the service syslog; Void: socklog-unix of socklog-void,
// rsyslogd of rsyslog, metalog).
var syslogDaemons = []string{"rsyslog", "syslog-ng", "syslog", "socklog-unix", "rsyslogd", "metalog"}

func runJournald(a *Agent) (string, string) {
	if openrc() || a.host.family == "void" {
		for _, u := range syslogDaemons {
			if unitActive(u) {
				return pass, u + " active"
			}
		}
		return fail, "no syslog service active"
	}
	if st, err := os.Stat("/var/log/journal"); err == nil && st.IsDir() && journaldStorage() != "volatile" && journaldStorage() != "none" &&
		unitActive("systemd-journald") {
		return pass, "journald persistent"
	}
	if unitActive("rsyslog") {
		return pass, "rsyslog active"
	}
	return fail, "logs are volatile only"
}

// journaldStorage is journald's Storage setting.
func journaldStorage() string { return journaldStorageIn("") }

// journaldConfDirs are the systemd configuration directories, highest
// priority first.
var journaldConfDirs = []string{"/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd"}

// journaldStorageIn reads Storage as systemd does below root: the first
// journald.conf found, then the drop-ins of all directories merged in name
// order (a name in a higher directory masks the same name in a lower one);
// the last one wins.
func journaldStorageIn(root string) string {
	return strings.ToLower(systemdStorage(root, "journald.conf", "Journal"))
}

// systemdStorage reads Storage in section of the systemd configuration name
// (journald.conf, coredump.conf) below root the way systemd merges it, see
// journaldStorageIn.
func systemdStorage(root, name, section string) string {
	var files []string
	byName := map[string]string{}
	for _, d := range journaldConfDirs {
		if f := filepath.Join(root, d, name); len(files) == 0 && exists(f) {
			files = append(files, f)
		}
		drop, _ := filepath.Glob(filepath.Join(root, d, name+".d", "*.conf"))
		for _, f := range drop {
			if _, ok := byName[filepath.Base(f)]; !ok {
				byName[filepath.Base(f)] = f
			}
		}
	}
	names := slices.Sorted(maps.Keys(byName))
	for _, n := range names {
		files = append(files, byName[n])
	}
	v := ""
	for _, f := range files {
		if s := iniValue(readFile(f), section, "Storage"); s != "" {
			v = s
		}
	}
	return v
}

func fixJournald(a *Agent) error {
	if a.host.family == "void" { // socklog keeps /var/log/socklog/*; nanoklogd adds the kernel log
		// an installed rsyslog, syslog-ng or metalog is started instead of a
		// second daemon on /dev/log
		for _, d := range [][2]string{{"rsyslog", "rsyslogd"}, {"syslog-ng", "syslog-ng"}, {"metalog", "metalog"}} {
			if a.host.isInstalled(d[0]) {
				return svc("enable-now", d[1])
			}
		}
		if !a.host.isInstalled("socklog-void") {
			if err := a.host.install("socklog-void"); err != nil {
				return err
			}
		}
		return errors.Join(svc("enable-now", "socklog-unix"), svc("enable-now", "nanoklogd"))
	}
	if openrc() { // no journald: busybox syslogd keeps /var/log/messages
		return svc("enable-now", "syslog")
	}
	if _, err := writeIfChanged("/etc/systemd/journald.conf.d/60-limdm.conf", managedHeader+"[Journal]\nStorage=persistent\n", 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll("/var/log/journal", 0o2755); err != nil { //nolint:gosec // systemd default mode
		return err
	}
	if _, err := sh("systemd-tmpfiles", "--create", "--prefix", "/var/log/journal"); err != nil {
		return err
	}
	err := svc("restart", "systemd-journald")
	return err
}

// Only active Defaults lines count; "!use_pty" disables it.
var (
	sudoUsePTY  = regexp.MustCompile(`(?m)^\s*Defaults\b[^\n#]*[\s,]use_pty\b`)
	sudoNoPTY   = regexp.MustCompile(`(?m)^\s*Defaults\b[^\n#]*!\s*use_pty\b`)
	sudoLogfile = regexp.MustCompile(`(?m)^\s*Defaults\b[^\n#]*[\s,]logfile\s*=`)
)

// sudoDefaults is the policy the sudo command reads: its main file and
// what that includes.
func sudoDefaults() string { return sudoersText(sudoersWalk(sudoersMain())) }

func runSudoLog(a *Agent) (string, string) {
	if !hasCmd("sudo") && !exists("/etc/sudoers") {
		return na, "sudo not installed"
	}
	rs, rotated := sudoIsRS(), sudoLogRotated()
	miss := sudoLogMissing(sudoDefaults(), readFile(sudoLimdm), rs, rotated)
	if !rs && sudoLogrotateMissing() {
		miss = append(miss, "rotation of "+sudoLogFile)
	}
	if len(miss) > 0 {
		return fail, "missing: " + strings.Join(miss, ", ")
	}
	if rs {
		return pass, "sudo-rs logs every command to syslog (the journal)"
	}
	if !rotated {
		return pass, "sudo logs every command to syslog (no logrotate for a " + sudoLogFile + ")"
	}
	return pass, ""
}

// sudoLogRotated: logrotate is installed, so a sudo.log can be rotated.
// Without it (Void Linux: no logrotate, no cron) sudo logs through syslog
// only, which socklog or the journal rotate.
func sudoLogRotated() bool { return exists("/etc/logrotate.d") }

// sudoLogMissing lists what the sudo policy s lacks; own is LiMDM's drop-in.
// sudo-rs logs through syslog only and rejects logfile and loglinelen, so
// for it only use_pty counts and own must not carry those settings. sudo
// without logrotate (rotated false) is held to the same: a logfile nothing
// rotates grows without bound.
func sudoLogMissing(s, own string, rs, rotated bool) []string {
	var miss []string
	if rs || !rotated {
		// use_pty is the sudo-rs default
		if (!rs && !sudoUsePTY.MatchString(s)) || sudoNoPTY.MatchString(s) {
			miss = append(miss, "use_pty")
		}
		if !rs && sudoNoSyslog.MatchString(s) {
			miss = append(miss, "syslog")
		}
		switch {
		case !strings.HasPrefix(own, managedHeader) || own == sudoLimdmFor(true):
		case rs:
			miss = append(miss, "sudo-rs compatible "+sudoLimdm)
		default:
			miss = append(miss, sudoLimdm+" without an unrotated logfile")
		}
		return miss
	}
	if !sudoUsePTY.MatchString(s) || sudoNoPTY.MatchString(s) {
		miss = append(miss, "use_pty")
	}
	if !sudoLogfile.MatchString(s) {
		miss = append(miss, "logfile")
	}
	// LiMDM's own file of older versions wraps sudo.log at 80 columns:
	// the remediation rewrites it
	if strings.HasPrefix(own, managedHeader) && !sudoNoWrap.MatchString(own) {
		miss = append(miss, "loglinelen=0")
	}
	return miss
}

const sudoLimdm = "/etc/sudoers.d/60-limdm"

var (
	sudoNoWrap   = regexp.MustCompile(`(?m)^\s*Defaults\b[^\n#]*[\s,]loglinelen\s*=\s*0\b`)
	sudoNoSyslog = regexp.MustCompile(`(?m)^\s*Defaults\b[^\n#]*!\s*syslog\b`)
)

// sudoLimdmFor is LiMDM's sudo drop-in. It keeps each sudo.log event on one
// line (loglinelen=0): wrapped continuation lines ship without context and
// split key=value pairs that masking needs on one line. syslogOnly (sudo-rs,
// which rejects logfile and loglinelen, or a host without logrotate) gets
// use_pty only.
func sudoLimdmFor(syslogOnly bool) string {
	if syslogOnly {
		return managedHeader + "Defaults use_pty\n"
	}
	return managedHeader + "Defaults use_pty\nDefaults logfile=\"" + sudoLogFile + "\"\nDefaults loglinelen=0\n"
}

func fixSudoLog(a *Agent) error {
	const f = sudoLimdm
	rs := sudoIsRS()
	content := sudoLimdmFor(rs || !sudoLogRotated())
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o440); err != nil { //nolint:gosec // sudoers mode, readable by root only
		return err
	}
	if err := os.Chmod(tmp, 0o440); err != nil { //nolint:gosec // sudoers mode; the agent's 0077 umask leaves 0400, which visudo -c rejects
		os.Remove(tmp)
		return err
	}
	if _, err := sh("visudo", "-c", "-f", tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, f); err != nil {
		return err
	}
	if rs {
		return nil
	}
	return writeSudoLogrotate()
}

// auditRules follow CIS 6.2.3: a rule with a path applies when the path
// exists; "amd64" marks rules for x86_64 only (the 32 bit ABI and syscalls
// that other architectures lack).
var auditRules = []struct{ path, rule string }{
	{"", "-w /etc/sudoers -p wa -k scope"},
	{"/etc/sudoers.d", "-w /etc/sudoers.d -p wa -k scope"},
	{"", "-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation"},
	{"amd64", "-a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation"},
	{"", "-w /var/log/sudo.log -p wa -k sudo_log_file"},
	{"", "-w /etc/passwd -p wa -k identity"},
	{"", "-w /etc/group -p wa -k identity"},
	{"", "-w /etc/shadow -p wa -k identity"},
	{"", "-w /etc/gshadow -p wa -k identity"},
	{"/etc/security/opasswd", "-w /etc/security/opasswd -p wa -k identity"},
	{"/etc/nsswitch.conf", "-w /etc/nsswitch.conf -p wa -k identity"},
	{"/etc/pam.conf", "-w /etc/pam.conf -p wa -k identity"},
	{"/etc/pam.d", "-w /etc/pam.d -p wa -k identity"},
	{"", "-w /etc/hosts -p wa -k system-locale"},
	{"/etc/hostname", "-w /etc/hostname -p wa -k system-locale"},
	{"/etc/issue", "-w /etc/issue -p wa -k system-locale"},
	{"/etc/issue.net", "-w /etc/issue.net -p wa -k system-locale"},
	{"/etc/networks", "-w /etc/networks -p wa -k system-locale"},
	{"/etc/network", "-w /etc/network/ -p wa -k system-locale"},
	{"/etc/netplan", "-w /etc/netplan/ -p wa -k system-locale"},
	{"/etc/NetworkManager", "-w /etc/NetworkManager/ -p wa -k system-locale"},
	{"/etc/apparmor", "-w /etc/apparmor/ -p wa -k MAC-policy"},
	{"/etc/apparmor.d", "-w /etc/apparmor.d/ -p wa -k MAC-policy"},
	{"/etc/selinux", "-w /etc/selinux/ -p wa -k MAC-policy"},
	{"/var/log/lastlog", "-w /var/log/lastlog -p wa -k logins"},
	{"/var/run/utmp", "-w /var/run/utmp -p wa -k session"},
	{"/var/log/wtmp", "-w /var/log/wtmp -p wa -k session"},
	{"/var/log/btmp", "-w /var/log/btmp -p wa -k session"},
	{"/etc/limdm", "-w /etc/limdm/ -p wa -k limdm"},
	{"", "-w /etc/localtime -p wa -k time-change"},
	{"", "-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change"},
	{"", "-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale"},
	{"", "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules"},
	{"", "-a always,exit -F arch=b64 -S openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access"},
	{"", "-a always,exit -F arch=b64 -S openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access"},
	{"", "-a always,exit -F arch=b64 -S fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod"},
	{"", "-a always,exit -F arch=b64 -S fchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod"},
	{"", "-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod"},
	{"", "-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts"},
	{"", "-a always,exit -F arch=b64 -S unlinkat -F auid>=1000 -F auid!=unset -k delete"},
	{"amd64", "-a always,exit -F arch=b64 -S creat,open -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access"},
	{"amd64", "-a always,exit -F arch=b64 -S creat,open -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access"},
	{"amd64", "-a always,exit -F arch=b64 -S chmod,chown,lchown -F auid>=1000 -F auid!=unset -k perm_mod"},
	{"amd64", "-a always,exit -F arch=b64 -S unlink,rename,renameat -F auid>=1000 -F auid!=unset -k delete"},
	// the 32 bit ABI of x86_64 kernels (int 0x80) bypasses the b64 rules
	{"amd64", "-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime,stime -k time-change"},
	{"amd64", "-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale"},
	{"amd64", "-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k kernel_modules"},
	{"amd64", "-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access"},
	{"amd64", "-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access"},
	{"amd64", "-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=unset -k perm_mod"},
	{"amd64", "-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod"},
	{"amd64", "-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts"},
	{"amd64", "-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete"},
	// commands CIS watches by path (chcon, setfacl, chacl, usermod, kmod)
	{"/usr/bin/chcon", "-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng"},
	{"/usr/bin/setfacl", "-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng"},
	{"/usr/bin/chacl", "-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng"},
	{"/usr/sbin/usermod", "-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -k usermod"},
	{"/usr/bin/kmod", "-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -k kernel_modules"},
}

const (
	auditRulesFile = "/etc/audit/rules.d/60-limdm.rules"
	// augenrules loads rules.d in name order: immutable mode comes last
	auditFinalFile = "/etc/audit/rules.d/99-limdm-finalize.rules"
	auditFinal     = managedHeader + "-e 2\n"
)

// renderAuditRules is the rules file for this host; has tells whether a
// path exists.
func renderAuditRules(arch string, has func(string) bool) (content string, keys []string) {
	var b strings.Builder
	b.WriteString(managedHeader + "-b 8192\n")
	for _, r := range auditRules {
		if r.path == "" || r.path == "amd64" && arch == "amd64" || r.path != "amd64" && has(r.path) {
			b.WriteString(r.rule + "\n")
			if _, k, ok := strings.Cut(r.rule, " -k "); ok && !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	return b.String(), keys
}

// auditKeysMissing lists the keys without a loaded rule in auditctl -l,
// which prints watches with -k and syscall rules with key=.
func auditKeysMissing(loaded string, keys []string) []string {
	var miss []string
	for _, k := range keys {
		if !regexp.MustCompile(`(-k |key=)` + regexp.QuoteMeta(k) + `(\s|$)`).MatchString(loaded) {
			miss = append(miss, k)
		}
	}
	return miss
}

// auditImmutable: auditctl -s reports "enabled 2" once -e 2 is loaded.
func auditImmutable() bool {
	out, _ := sh("auditctl", "-s")
	return regexp.MustCompile(`(?m)^enabled 2\b`).MatchString(out)
}

func runAuditd(a *Agent) (string, string) {
	if !unitActive("auditd") {
		return fail, "auditd not active"
	}
	want, keys := renderAuditRules(runtime.GOARCH, exists)
	if readFile(auditRulesFile) != want || readFile(auditFinalFile) != auditFinal {
		return fail, "LiMDM audit rules missing or outdated"
	}
	out, err := sh("auditctl", "-l")
	if err != nil {
		return fail, "audit rules unreadable: " + lastLines(out, 1)
	}
	if miss := auditKeysMissing(out, keys); len(miss) > 0 {
		return fail, "LiMDM audit rules not loaded (" + strings.Join(miss, ", ") + "), a reboot loads them when the configuration is immutable"
	}
	if auditNeverTask(out) {
		return fail, "a task,never audit rule is loaded (Fedora and RHEL ship it in " + auditRulesDir + "/audit.rules), so no syscall or watch rule records anything; a reboot unloads it once it is disabled there"
	}
	if !auditImmutable() {
		return fail, "audit configuration is not immutable (-e 2)"
	}
	return pass, "auditd active, rules loaded and immutable"
}

func fixAuditd(a *Agent) error {
	pkg := "audit" // Fedora, SUSE, Arch, Alpine
	if a.host.family == "debian" {
		pkg = "auditd"
	}
	if !a.host.isInstalled(pkg) {
		if err := a.host.install(pkg); err != nil {
			return err
		}
	}
	rules, _ := renderAuditRules(runtime.GOARCH, exists)
	if _, err := writeIfChanged(auditRulesFile, rules, 0o640); err != nil {
		return err
	}
	if _, err := writeIfChanged(auditFinalFile, auditFinal, 0o640); err != nil {
		return err
	}
	if err := disableAuditNeverTask(auditRulesDir); err != nil {
		return err
	}
	if err := svc("enable-now", "auditd"); err != nil {
		return err
	}
	if auditImmutable() {
		return errors.New("audit configuration is immutable, the new rules load at the next reboot")
	}
	_, err := sh("augenrules", "--load")
	return err
}
