package agent

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/maltekiefer/limdm/internal/api"
)

// zypperDupPreviewArgs simulate the distribution upgrade of a rolling
// release (zypperUpgradeArgs) without changing anything.
var zypperDupPreviewArgs = []string{"dup", "--dry-run", "--auto-agree-with-licenses"}

// zypperDupSections are the parts of zypper's install summary that bring a
// new package version; to-remove does not.
var zypperDupSections = map[string]bool{"to-upgrade": true, "to-downgrade": true, "to-install": true,
	"to-reinstall": true, "to-change-arch": true, "to-change-vendor": true}

// parseZypperDup reads the <install-summary> of zypper --xmlout dup
// --dry-run: one pending update per package solvable. New kernels of a
// multiversion package come as to-install.
func parseZypperDup(out string) ([]api.PendingUpdate, error) {
	d := xml.NewDecoder(strings.NewReader(out))
	var list []api.PendingUpdate
	seen := map[string]bool{}
	section := ""
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return list, nil
		}
		if err != nil {
			return list, err
		}
		switch se := t.(type) {
		case xml.StartElement:
			if zypperDupSections[se.Name.Local] {
				section = se.Name.Local
				continue
			}
			if se.Name.Local != "solvable" || section == "" {
				continue
			}
			a := map[string]string{}
			for _, at := range se.Attr {
				a[at.Name.Local] = at.Value
			}
			if a["type"] != "package" || a["name"] == "" || seen[a["name"]] {
				continue
			}
			seen[a["name"]] = true
			list = append(list, api.PendingUpdate{Name: a["name"], Current: a["edition-old"], Candidate: a["edition"], Source: api.SourceOSAll})
		case xml.EndElement:
			if se.Name.Local == section {
				section = ""
			}
		}
	}
}

// scriptWarnPrefix starts the detail of an update run whose packages were
// installed while a package script failed (zypper exit 107): a kernel's
// initrd or boot loader update may be missing, so no automatic reboot
// follows until a later run ends cleanly.
const scriptWarnPrefix = "installed with warnings: "

// zypperScriptNote names the failed package scripts of a zypper run; it
// ends the output, where runSource finds it.
func zypperScriptNote(out string) string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); strings.Contains(strings.ToLower(l), "script") && len(lines) < 5 {
			lines = append(lines, l)
		}
	}
	note := scriptWarnPrefix + "a package script failed (zypper exit 107), automatic reboot held"
	if len(lines) > 0 {
		note += ": " + strings.Join(lines, "; ")
	}
	return note
}

// scriptNote is the script warning at the end of an upgrade output, or "".
func scriptNote(out string) string {
	if i := strings.LastIndex(out, scriptWarnPrefix); i >= 0 {
		return strings.TrimSpace(out[i:])
	}
	return ""
}

// rebootHeld reports whether the last run of an OS source ended with a
// failed package script: the automatic reboot waits for a clean run.
func rebootHeld(runs map[string]api.UpdateRun) bool {
	for _, r := range runs {
		if strings.HasPrefix(r.Detail, scriptWarnPrefix) {
			return true
		}
	}
	return false
}

// errTransactional: zypper cannot change the read only root of a
// transactional SUSE system.
var errTransactional = fmt.Errorf("%w: transactional system with a read only root (transactional-update)", errUnsupported)

// mountInfo is the mount table rootMount reads; replaced in tests.
var mountInfo = "/proc/self/mountinfo"

// transactional reports a transactional SUSE system (MicroOS, Aeon, Kalpa,
// SL Micro): transactional-update present and the root mounted read only.
func (h *host) transactional() bool {
	if h.family != "suse" || !hasCmd("transactional-update") {
		return false
	}
	_, _, ro := rootMount(readFile(mountInfo))
	return ro
}

// rootMount reads the mount of / from a mountinfo table: the subvolume or
// directory mounted (field 4), the file system type and whether it is read
// only. The last line for / wins (mounted over).
func rootMount(mountinfo string) (root, fstype string, ro bool) {
	for _, l := range strings.Split(mountinfo, "\n") {
		pre, post, ok := strings.Cut(l, " - ")
		f, p := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 6 || f[4] != "/" || len(p) < 1 {
			continue
		}
		root, fstype, ro = f[3], p[0], strings.HasPrefix(f[5]+",", "ro,")
	}
	return root, fstype, ro
}
