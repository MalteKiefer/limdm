package agent

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// sshCheckKV is the desired sshd configuration of a check: ssh.baseline
// also points sshd at /etc/issue.net when a login banner is declared and no
// custom sshd option names another banner.
func (a *Agent) sshCheckKV(c check) map[string]string {
	b := a.pol.Extra.Banner
	if c.ID != "ssh.baseline" || b == nil || b.Issue == "" {
		return c.KV
	}
	for k := range a.pol.Extra.SSH {
		if strings.EqualFold(k, "banner") {
			return c.KV
		}
	}
	kv := map[string]string{"banner": "/etc/issue.net"}
	for k, v := range c.KV {
		kv[k] = v
	}
	return kv
}

// sshdGlobal is the global sshd -T evaluation, keys lower case.
func sshdGlobal(bin string) (map[string]string, error) {
	_ = os.MkdirAll("/run/sshd", 0o755) //nolint:gosec // sshd privilege separation dir
	keyArgs, cleanup := sshdHostKeyArgs()
	defer cleanup()
	out, err := sh(bin, append([]string{"-T"}, keyArgs...)...)
	if err != nil {
		return nil, fmt.Errorf("sshd -T: %w", err)
	}
	return parseSSHConfigDump(out), nil
}

// sshdKnownKeys are the options this sshd prints, nil when unknown.
func sshdKnownKeys(bin string) map[string]bool {
	got, err := sshdGlobal(bin)
	if err != nil {
		return nil
	}
	known := map[string]bool{}
	for k := range got {
		known[k] = true
	}
	return known
}

// parseSSHConfigDump reads sshd -T or ssh -G output: "key value" lines.
// Options that may repeat keep their last line, enough for presence checks.
func parseSSHConfigDump(out string) map[string]string {
	got := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, " "); ok {
			got[strings.ToLower(k)] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return got
}

// sshAccessList names the access list options set, sshd -T prints them only then.
func sshAccessList(got map[string]string) []string {
	var set []string
	for _, k := range []string{"allowusers", "allowgroups", "denyusers", "denygroups"} {
		if got[k] != "" {
			set = append(set, k)
		}
	}
	return set
}

func runSSHAccess(a *Agent) (string, string) {
	bin := sshdBinary()
	if bin == "" {
		return na, "no SSH server installed"
	}
	got, err := sshdGlobal(bin)
	if err != nil {
		return fail, err.Error()
	}
	if set := sshAccessList(got); len(set) > 0 {
		return pass, strings.Join(set, ", ")
	}
	return fail, "no AllowUsers, AllowGroups, DenyUsers or DenyGroups: every local account may log in over SSH (declare one with com.limdm.ssh)"
}

// sshStrongAlgs renders Ciphers, KexAlgorithms and MACs lines with the
// strong algorithms the installed OpenSSH supports.
func sshStrongAlgs() (string, error) {
	strong := map[string][]string{
		"Ciphers":       {"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes192-ctr", "aes128-ctr"},
		"MACs":          {"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "umac-128-etm@openssh.com"},
		"KexAlgorithms": {"sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group-exchange-sha256"},
	}
	query := map[string]string{"Ciphers": "cipher", "MACs": "mac", "KexAlgorithms": "kex"}
	var b strings.Builder
	for _, k := range []string{"Ciphers", "KexAlgorithms", "MACs"} {
		out, err := sh("ssh", "-Q", query[k])
		if err != nil {
			return "", err
		}
		have := strings.Fields(out)
		var use []string
		for _, alg := range strong[k] {
			if slices.Contains(have, alg) {
				use = append(use, alg)
			}
		}
		if len(use) == 0 {
			return "", fmt.Errorf("no strong %s supported", k)
		}
		fmt.Fprintf(&b, "%s %s\n", k, strings.Join(use, ","))
	}
	return b.String(), nil
}

// ssh keeps the first value it reads, so the drop-in sorts before the
// distribution ones (20-systemd-ssh-proxy.conf, 50-redhat.conf).
var (
	sshClientConfig = "/etc/ssh/ssh_config"
	sshClientDropin = "/etc/ssh/ssh_config.d/01-limdm.conf"
)

// sshClientDump evaluates the system wide client configuration only, not root's ~/.ssh/config.
func sshClientDump() (map[string]string, error) {
	args := []string{"-G", "localhost"}
	if exists(sshClientConfig) {
		args = []string{"-G", "-F", sshClientConfig, "localhost"}
	}
	out, err := sh("ssh", args...)
	if err != nil {
		return nil, fmt.Errorf("ssh -G: %w", err)
	}
	return parseSSHConfigDump(out), nil
}

// weakSSHClient lists weak algorithms the client offers and known_hosts in clear text.
func weakSSHClient(got map[string]string) []string {
	bad := weakSSH(map[string]map[string]string{"": {"ciphers": got["ciphers"], "macs": got["macs"], "kexalgorithms": got["kexalgorithms"]}}, nil)
	if got["hashknownhosts"] != "yes" {
		bad = append(bad, "hashknownhosts="+firstNonEmpty(got["hashknownhosts"], "no")+" (want yes)")
	}
	return bad
}

func runSSHClientCrypto(a *Agent) (string, string) {
	if !hasCmd("ssh") {
		return na, "no SSH client installed"
	}
	got, err := sshClientDump()
	if err != nil {
		return fail, err.Error()
	}
	if bad := weakSSHClient(got); len(bad) > 0 {
		return fail, strings.Join(bad, "; ")
	}
	return pass, ""
}

func fixSSHClientCrypto(a *Agent) error {
	if !hasCmd("ssh") {
		return nil
	}
	if !strings.Contains(readFile(sshClientConfig), "ssh_config.d/") {
		return errors.New(sshClientConfig + " does not include ssh_config.d")
	}
	algs, err := sshStrongAlgs()
	if err != nil {
		return err
	}
	old, readErr := os.ReadFile(sshClientDropin)
	// readable by everyone: every user's ssh reads it
	changed, err := writeIfChanged(sshClientDropin, managedHeader+algs+"HashKnownHosts yes\n", 0o644)
	if err != nil || !changed {
		return err
	}
	if _, err := sshClientDump(); err != nil { // never leave the client with a config it cannot parse
		if readErr == nil {
			err = errors.Join(err, os.WriteFile(sshClientDropin, old, 0o644)) //nolint:gosec // constant path, restoring the previous file
		} else {
			err = errors.Join(err, os.Remove(sshClientDropin))
		}
		return err
	}
	return nil
}
