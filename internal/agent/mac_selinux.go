package agent

import (
	"slices"
	"strings"
)

// selinuxConfig is the mode and policy the next boot uses; a variable for tests.
var selinuxConfig = "/etc/selinux/config"

// selinuxGaps lists what the runtime flag does not show: the mode and
// policy the next boot uses (/etc/selinux/config, selinux=0 or
// enforcing=0 on the running or the next kernel command line) and, for
// enforcing, permissive domains (semodule -lfull). The runtime state
// itself is checked by the caller.
func selinuxGaps(conf, cmdline, modules string, enforcing bool) []string {
	var gaps []string
	c := parseOSRelease(conf)
	args := strings.Fields(cmdline)
	mode := strings.ToLower(c["SELINUX"])
	switch {
	case mode == "disabled":
		gaps = append(gaps, "SELINUX=disabled in "+selinuxConfig)
	case enforcing && conf != "" && mode != "enforcing":
		gaps = append(gaps, "SELINUX="+c["SELINUX"]+" in "+selinuxConfig)
	}
	if t := c["SELINUXTYPE"]; conf != "" && t != "targeted" && t != "mls" {
		gaps = append(gaps, "SELINUXTYPE="+t+" (want targeted or mls)")
	}
	if slices.Contains(args, "selinux=0") {
		gaps = append(gaps, "selinux=0 on the kernel command line")
	}
	if enforcing && slices.Contains(args, "enforcing=0") {
		gaps = append(gaps, "enforcing=0 on the kernel command line")
	}
	if enforcing {
		var perm []string
		for _, l := range strings.Split(modules, "\n") {
			for _, f := range strings.Fields(l) {
				if d, ok := strings.CutPrefix(f, "permissive_"); ok {
					perm = append(perm, d)
				}
			}
		}
		if len(perm) > 0 {
			gaps = append(gaps, "permissive domains: "+strings.Join(perm, ", "))
		}
	}
	return gaps
}

// selinuxHostGaps reads the inputs of selinuxGaps on this host.
func selinuxHostGaps(enforcing bool) []string {
	modules := ""
	if enforcing && hasCmd("semodule") {
		modules, _ = sh("semodule", "-lfull")
	}
	return append(selinuxGaps(readFile(selinuxConfig), readFile("/proc/cmdline")+" "+readFile("/etc/kernel/cmdline"), modules, enforcing),
		nextBootSELinuxGaps(bootCmdlines(), enforcing)...)
}
