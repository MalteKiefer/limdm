package agent

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// System services through systemd, OpenRC on Alpine, or runit on Void
// Linux. Service names are the same in all of them for what the agent
// manages (sshd, chronyd, auditd, firewalld, nftables).

func systemd() bool { return exists("/run/systemd/system") && hasCmd("systemctl") }
func openrc() bool  { return !systemd() && hasCmd("rc-service") }

// runit: a service is the directory svDir/<name>, enabled by a link in
// runitDir; runsvdir starts a newly linked service within 5 seconds, and a
// "down" file in the service directory keeps it down at boot.
func runit() bool { return !systemd() && hasCmd("sv") && exists(runitDir) }

var (
	svDir    = "/etc/sv"
	runitDir = "/var/service"
)

// runitName is the runit service of a systemd unit name (limdm-agent.service,
// limdm-watchdog.timer); "" for a name that is no plain directory name.
func runitName(unit string) string {
	n := strings.TrimSuffix(strings.TrimSuffix(unit, ".service"), ".timer")
	if !runitNameRe.MatchString(n) {
		return ""
	}
	return n
}

var runitNameRe = regexp.MustCompile(`^[A-Za-z0-9_@-][A-Za-z0-9_.@-]{0,99}$`)

// svState is the main service part of an "sv status" line.
type svState struct {
	up      bool
	pid     int
	seconds int // how long it has been in its state
}

// parseSvStatus reads "sv status <name>" output, for example
// "run: sshd: (pid 697) 2031s; run: log: (pid 695) 2031s" or
// "down: /var/service/iptables: 0s, normally up, want up". Errors
// ("fail: ...", "warning: ...") read as down.
func parseSvStatus(out string) svState {
	main, _, _ := strings.Cut(strings.TrimSpace(out), ";")
	if !strings.HasPrefix(main, "run: ") {
		return svState{}
	}
	st := svState{up: true}
	if _, rest, ok := strings.Cut(main, "(pid "); ok {
		pid, after, _ := strings.Cut(rest, ")")
		st.pid, _ = strconv.Atoi(pid)
		if f := strings.Fields(after); len(f) > 0 {
			st.seconds, _ = strconv.Atoi(strings.TrimRight(f[0], "s,"))
		}
	}
	return st
}

func runitStatus(name string) svState {
	if name = runitName(name); name == "" {
		return svState{}
	}
	out, _ := run(30*time.Second, "sv", "status", name)
	return parseSvStatus(out)
}

// runitEnabled: linked into runitDir to the packaged directory, without a
// down file.
func runitEnabled(name string) bool {
	return runitLinked(name) && !exists(filepath.Join(svDir, name, "down"))
}

func runitLinked(name string) bool {
	t, err := os.Readlink(filepath.Join(runitDir, name))
	return err == nil && filepath.Clean(t) == filepath.Join(svDir, name)
}

// runitSvc is svc on runit.
func runitSvc(action, unit string) error {
	name := runitName(unit)
	if name == "" || !exists(filepath.Join(svDir, name)) {
		return errors.New("no runit service " + unit)
	}
	switch action {
	case "enable-now":
		if err := os.Remove(filepath.Join(svDir, name, "down")); err != nil && !os.IsNotExist(err) {
			return err
		}
		if runitLinked(name) {
			_, err := sh("sv", "up", name)
			return err
		}
		_ = os.Remove(filepath.Join(runitDir, name)) // a link elsewhere
		if err := os.Symlink(filepath.Join(svDir, name), filepath.Join(runitDir, name)); err != nil {
			return err
		}
		// runsvdir picks the link up within 5 seconds and starts it
		for range 15 {
			if runitStatus(name).up {
				return nil
			}
			time.Sleep(time.Second)
		}
		return errors.New(name + " did not start")
	case "disable-now":
		_, err1 := sh("sv", "down", name)
		err2 := os.Remove(filepath.Join(runitDir, name))
		if os.IsNotExist(err2) {
			err2 = nil
		}
		return errors.Join(err1, err2)
	case "restart":
		_, err := sh("sv", "restart", name)
		return err
	case "try-restart", "reload-or-restart":
		if !runitStatus(name).up {
			return nil
		}
		if action == "reload-or-restart" {
			if _, err := sh("sv", "reload", name); err == nil {
				return nil
			}
		}
		_, err := sh("sv", "restart", name)
		return err
	}
	return errors.New("unknown service action " + action)
}

// runitSettle is how long a service must be in its run state to count as
// up: runsv restarts an exiting service after a second, so a crash looping
// daemon shows a short run state now and then.
var runitSettle = 2 * time.Second

// runitUp: up, and a fresh run state still up with the same pid after
// runitSettle.
func runitUp(name string) bool {
	return steadyUp(func() svState { return runitStatus(name) })
}

func steadyUp(sample func() svState) bool {
	st := sample()
	if !st.up || time.Duration(st.seconds)*time.Second >= runitSettle {
		return st.up
	}
	time.Sleep(runitSettle)
	again := sample()
	return again.up && again.pid == st.pid
}

func unitActive(name string) bool {
	if runit() {
		return runitUp(name)
	}
	if openrc() {
		_, err := run(30*time.Second, "rc-service", name, "status")
		return err == nil
	}
	_, err := run(30*time.Second, "systemctl", "is-active", "--quiet", name)
	return err == nil
}

// unitState is a unit's boot state (UnitFileState: enabled, disabled,
// static, masked …), whether it runs or is starting, and whether it is a
// oneshot unit (inactive again once it finished).
type unitState struct {
	file            string
	active, oneshot bool
}

func unitStatus(name string) unitState {
	if runit() {
		file, n := "", runitName(name) // "": no such service, as systemd shows it
		switch {
		case n == "" || !exists(filepath.Join(svDir, n)):
		case runitEnabled(n):
			file = "enabled"
		default:
			file = "disabled"
		}
		return unitState{file: file, active: runitUp(name)}
	}
	if openrc() {
		file := "disabled"
		if exists("/etc/runlevels/default/" + name) {
			file = "enabled"
		}
		return unitState{file: file, active: unitActive(name)}
	}
	out, _ := run(30*time.Second, "systemctl", "show", "--property=UnitFileState,ActiveState,Type", name)
	return parseUnitShow(out)
}

func parseUnitShow(out string) unitState {
	var st unitState
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "UnitFileState":
			st.file = v
		case "ActiveState":
			st.active = v == "active" || v == "activating" || v == "reloading" // activating: also a pending auto restart
		case "Type":
			st.oneshot = v == "oneshot"
		}
	}
	return st
}

// svc runs one service action: enable-now, disable-now, restart, try-restart, reload-or-restart.
func svc(action, name string) error {
	if runit() {
		return runitSvc(action, name)
	}
	if openrc() {
		switch action {
		case "enable-now":
			if _, err := sh("rc-update", "add", name, "default"); err != nil {
				return err
			}
			_, err := sh("rc-service", name, "start")
			return err
		case "disable-now":
			_, err1 := sh("rc-service", name, "stop")
			_, err2 := sh("rc-update", "del", name, "default")
			return errors.Join(err1, err2)
		case "restart":
			_, err := sh("rc-service", name, "restart")
			return err
		case "try-restart", "reload-or-restart":
			if !unitActive(name) {
				return nil
			}
			if action == "reload-or-restart" {
				if _, err := sh("rc-service", name, "reload"); err == nil {
					return nil
				}
			}
			_, err := sh("rc-service", name, "restart")
			return err
		}
		return errors.New("unknown service action " + action)
	}
	args := map[string][]string{
		"enable-now": {"enable", "--now"}, "disable-now": {"disable", "--now"}, "restart": {"restart"},
		"try-restart": {"try-restart"}, "reload-or-restart": {"try-reload-or-restart"},
	}[action]
	if args == nil {
		return errors.New("unknown service action " + action)
	}
	_, err := sh("systemctl", append(args, name)...)
	return err
}
