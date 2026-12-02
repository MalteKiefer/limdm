package agent

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/maltekiefer/limdm/internal/api"
)

// bootEntryDirs hold Boot Loader Specification entries (Fedora and RHEL
// GRUB with blscfg, systemd-boot); variables for tests.
var (
	bootEntryDirs   = []string{"/boot/loader/entries", "/efi/loader/entries", "/boot/efi/loader/entries"}
	grubDefaultFile = "/etc/default/grub"
	grubEnvFiles    = []string{"/boot/grub2/grubenv", "/boot/grub/grubenv"}
)

// bootCmdline is one source of the next boot's kernel command line.
type bootCmdline struct{ where, args string }

// bootCmdlines reads the next boot command lines beside /etc/kernel/cmdline:
// the options of every non rescue BLS entry (grubby --update-kernel=DEFAULT
// changes only those), GRUB_CMDLINE_LINUX(_DEFAULT) and grubenv kernelopts.
func bootCmdlines() []bootCmdline {
	var out []bootCmdline
	for _, d := range bootEntryDirs {
		files, _ := filepath.Glob(filepath.Join(d, "*.conf"))
		slices.Sort(files)
		for _, f := range files {
			if strings.Contains(filepath.Base(f), "rescue") {
				continue
			}
			for _, l := range strings.Split(readFile(f), "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(l), "options"); ok && (v == "" || v[0] == ' ' || v[0] == '\t') {
					out = append(out, bootCmdline{f, v})
				}
			}
		}
	}
	g := parseOSRelease(readFile(grubDefaultFile))
	if v := g["GRUB_CMDLINE_LINUX"] + " " + g["GRUB_CMDLINE_LINUX_DEFAULT"]; strings.TrimSpace(v) != "" {
		out = append(out, bootCmdline{grubDefaultFile, v})
	}
	for _, f := range grubEnvFiles {
		if v := parseOSRelease(readFile(f))["kernelopts"]; v != "" {
			out = append(out, bootCmdline{f + " kernelopts", v})
		}
	}
	return out
}

// nextBootSELinuxGaps names each next boot command line that turns SELinux
// off (selinux=0) or, when enforcing is wanted, to permissive (enforcing=0).
func nextBootSELinuxGaps(lines []bootCmdline, enforcing bool) []string {
	var gaps []string
	for _, c := range lines {
		args := strings.Fields(c.args)
		if slices.Contains(args, "selinux=0") {
			gaps = append(gaps, "selinux=0 in "+c.where)
		}
		if enforcing && slices.Contains(args, "enforcing=0") {
			gaps = append(gaps, "enforcing=0 in "+c.where)
		}
	}
	return gaps
}

// firewalldLeftOpen explains what firewall enforce leaves open: the agent
// adds the allowed rules but never closes zone openings (FedoraWorkstation
// opens 1025-65535), that could cut access the admin relies on.
func firewalldLeftOpen(open []string) error {
	if len(open) == 0 {
		return nil
	}
	var cmds []string
	for _, o := range open {
		f := strings.Fields(o)
		if len(f) == 3 && f[1] == "ports" {
			cmds = append(cmds, "firewall-cmd --permanent --zone="+f[0]+" --remove-port="+f[2])
		}
	}
	msg := "not changed by the agent, closing zone openings could cut access: " + strings.Join(open, ", ")
	if len(cmds) > 0 {
		msg += "; remove them with " + strings.Join(cmds, " && ") + " && firewall-cmd --reload"
	}
	return errors.New(msg)
}

// fedoraGrubUnsupported: Fedora's grub.cfg (grub2-setpassword format)
// always names root as superuser and keeps the BLS entries bootable, so
// the password is set but a declared other superuser or password
// protected booting is not in effect.
func fedoraGrubUnsupported(b *api.Bootloader) error {
	var miss []string
	if b.Superuser != "" && b.Superuser != "root" {
		miss = append(miss, "superuser "+b.Superuser+" (Fedora always uses root)")
	}
	if !b.Unrestricted {
		miss = append(miss, "a password for booting (the BLS entries stay bootable, only editing is protected)")
	}
	if len(miss) == 0 {
		return nil
	}
	return errors.New("password set, but not supported on Fedora: " + strings.Join(miss, ", "))
}
