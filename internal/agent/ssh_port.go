package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A declared SSH port must be allowed by SELinux (sshd_t binds ssh_port_t
// only, 22 by default) and by the host firewall before sshd moves to it:
// otherwise sshd exits on reload (status 255, which sshd.service does not
// restart) or listens behind a closed port. Both lock SSH out.

// sshConfPorts are the ports of Port and ListenAddress lines (sshd -T
// output or a drop in), in order and without duplicates.
func sshConfPorts(conf string) []int {
	var ports []int
	add := func(s string) {
		if p, err := strconv.Atoi(s); err == nil && p > 0 && p < 65536 && !slices.Contains(ports, p) {
			ports = append(ports, p)
		}
	}
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "port":
			add(f[1])
		case "listenaddress":
			if _, p, err := net.SplitHostPort(f[1]); err == nil {
				add(p)
			}
		}
	}
	return ports
}

// sshdPorts are the ports sshd uses with the configuration on disk, or,
// when sshd -T cannot tell, those of the drop in (22 without any).
func sshdPorts(bin, dropin string) []int {
	_ = os.MkdirAll("/run/sshd", 0o755) //nolint:gosec // sshd privilege separation dir, sshd -T needs it
	keyArgs, cleanup := sshdHostKeyArgs()
	out, err := sh(bin, append([]string{"-T"}, keyArgs...)...)
	cleanup()
	if err != nil {
		out = dropin
	}
	if p := sshConfPorts(out); len(p) > 0 {
		return p
	}
	return []int{22}
}

var semanageDefined = regexp.MustCompile(`(?i)already defined`)

// allowSSHPorts labels the ports ssh_port_t (SELinux) and opens them in an
// active firewalld (default zone) or ufw. Port 22 is allowed everywhere.
func allowSSHPorts(ports []int) error {
	for _, p := range ports {
		if p == 22 {
			continue
		}
		n := strconv.Itoa(p)
		if exists("/sys/fs/selinux/enforce") {
			if !hasCmd("semanage") {
				return fmt.Errorf("SELinux allows sshd only on ssh_port_t ports and semanage is missing to add port %d", p)
			}
			if out, err := sh("semanage", "port", "-a", "-t", "ssh_port_t", "-p", "tcp", n); err != nil {
				if !semanageDefined.MatchString(out + err.Error()) {
					return fmt.Errorf("semanage port %d: %w", p, err)
				}
				if _, err := sh("semanage", "port", "-m", "-t", "ssh_port_t", "-p", "tcp", n); err != nil {
					return fmt.Errorf("semanage port %d: %w", p, err)
				}
			}
		}
		if err := sshFirewallPort(n, true); err != nil {
			return err
		}
	}
	return nil
}

// sshFirewallPort opens (or closes) port/tcp in an active firewalld or ufw.
func sshFirewallPort(port string, open bool) error {
	spec := port + "/tcp"
	switch {
	case unitActive("firewalld") && hasCmd("firewall-cmd"):
		op := "--remove-port="
		if open {
			op = "--add-port="
		}
		_, e1 := sh("firewall-cmd", op+spec)
		_, e2 := sh("firewall-cmd", "--permanent", op+spec)
		return errors.Join(e1, e2)
	case hasCmd("ufw") && ufwActive():
		args := []string{"allow", spec}
		if !open {
			args = append([]string{"delete"}, args...)
		}
		_, err := sh("ufw", args...)
		return err
	}
	return nil
}

// sshListening waits until sshd listens on every port: a reload re-executes
// sshd, which binds a moment later or exits.
func sshListening(ports []int) error {
	if !hasCmd("ss") {
		return nil
	}
	var missing []int
	for range 10 {
		time.Sleep(time.Second)
		out, _ := sh("ss", "-Hltn")
		missing = missing[:0]
		for _, p := range ports {
			if !ssListens(out, p) {
				missing = append(missing, p)
			}
		}
		if len(missing) == 0 {
			return nil
		}
	}
	return fmt.Errorf("sshd does not listen on port %v after the reload", missing)
}

// ssListens reports whether ss -Hltn output has a socket on port.
func ssListens(out string, port int) bool {
	suffix := ":" + strconv.Itoa(port)
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 4 && strings.HasSuffix(f[3], suffix) {
			return true
		}
	}
	return false
}

// reloadSSHD reloads whichever of ssh and sshd exists.
func reloadSSHD() error {
	e1 := svc("reload-or-restart", "ssh")
	e2 := svc("reload-or-restart", "sshd")
	if e1 == nil || e2 == nil {
		return nil
	}
	return errors.Join(e1, e2)
}

// restartSSHD restarts whichever of ssh and sshd exists: after a failed
// reload sshd may have exited.
func restartSSHD() error {
	e1 := svc("restart", "ssh")
	e2 := svc("restart", "sshd")
	if e1 == nil || e2 == nil {
		return nil
	}
	return errors.Join(e1, e2)
}
