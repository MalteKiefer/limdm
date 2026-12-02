package agent

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Switching off package sources the agent does not manage. The original file
// is kept in repoBackupDir and restored once the source is no longer listed.
// If a package update rewrites a disabled file, it is backed up and disabled
// again on the next cycle.

const (
	repoBackupDir = stateDir + "/repo-backup"
	disabledMark  = "# Disabled by LiMDM; the original is kept in " + repoBackupDir + "\n"
	disabledLine  = "# limdm-disabled: "
	// xbpsMaskBackup is the backup of an /etc/xbps.d file LiMDM created to
	// mask the /usr/share/xbps.d file of the same name: restoring removes it.
	xbpsMaskBackup = "# limdm: no " + xbpsEtcConf + " file, it masks " + xbpsShareConf + "\n"
)

var enabledKey = regexp.MustCompile(`(?im)^(enabled)\s*[:=].*\n?`)

func (h *host) repoPath(name string) string {
	switch {
	case h.family == "debian" && name == "sources.list":
		return "/etc/apt/sources.list"
	case h.family == "debian" && (strings.HasSuffix(name, ".list") || strings.HasSuffix(name, ".sources")):
		return "/etc/apt/sources.list.d/" + name
	case h.family == "fedora" && strings.HasSuffix(name, ".repo"):
		// a file of /usr/share/dnf5/repos.d (Fedora 45) or /etc/distro.repos.d
		// belongs to its package: a repos.override.d file switches it off
		p := dnfYumReposDir + "/" + name
		if !exists(p) && hasCmd("dnf5") && (dnfVendorRepoFile(name) != "" || exists(dnfOverridePath(name))) {
			return dnfOverridePath(name)
		}
		return p
	case h.family == "suse" && strings.HasSuffix(name, ".repo"):
		_, dir := h.repoDirs()
		return dir + "/" + name
	case h.family == "void" && strings.HasSuffix(name, ".conf") && (exists(xbpsEtcConf+"/"+name) || exists(xbpsShareConf+"/"+name)):
		// a file of /usr/share/xbps.d belongs to its package: a file of the
		// same name in /etc/xbps.d masks it (xbpsMaskBackup)
		return xbpsEtcConf + "/" + name
	}
	return ""
}

// disableRepoContent returns the switched off form of a source file.
func disableRepoContent(name, s string) string {
	var b strings.Builder
	b.WriteString(disabledMark)
	switch {
	case strings.HasSuffix(name, ".sources"): // deb822: Enabled: no in every stanza
		// stanzas end at blank lines (also whitespace only or CRLF); stanzas
		// of comments only stay as they are, apt rejects "Enabled" without Types
		var stanzas [][]string
		cur := []string{}
		for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				if len(cur) > 0 {
					stanzas, cur = append(stanzas, cur), []string{}
				}
				continue
			}
			cur = append(cur, line)
		}
		if len(cur) > 0 {
			stanzas = append(stanzas, cur)
		}
		for i, st := range stanzas {
			if i > 0 {
				b.WriteString("\n")
			}
			fields := false
			for _, line := range st {
				if t := strings.TrimSpace(line); !strings.HasPrefix(t, "#") {
					fields = true
				}
			}
			text := strings.Join(st, "\n") + "\n"
			if fields {
				text = strings.TrimRight(enabledKey.ReplaceAllString(text, ""), "\n") + "\nEnabled: no\n"
			}
			b.WriteString(text)
		}
	case strings.HasSuffix(name, ".repo"): // ini: enabled=0 in every section
		for _, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
			t := strings.TrimSpace(line)
			if k, _, ok := strings.Cut(t, "="); ok && strings.EqualFold(strings.TrimSpace(k), "enabled") {
				continue
			}
			b.WriteString(line + "\n")
			if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
				b.WriteString("enabled=0\n")
			}
		}
	case strings.HasSuffix(name, ".conf"): // xbps.d: only the repositories, other settings stay
		for _, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
			if k, _, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(k) == "repository" {
				line = disabledLine + line
			}
			b.WriteString(line + "\n")
		}
	default: // one line format: comment out every source line
		for _, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
				line = disabledLine + line
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func (a *Agent) applyRepoDisable(files []string) error {
	var errs []error
	changed := false
	want := map[string]bool{}
	for _, name := range files {
		path := a.host.repoPath(name)
		if path == "" {
			if a.host.family == "arch" || a.host.family == "alpine" || a.host.family == "void" { // no source files to switch off
				a.event("package source %s not disabled: %v", name, errUnsupported)
			}
			continue // other distribution family
		}
		want[name] = true
		cur, err := os.ReadFile(path)
		content, backup := string(cur), string(cur)
		if errors.Is(err, os.ErrNotExist) && a.host.family == "void" {
			if share, serr := os.ReadFile(xbpsShareConf + "/" + name); serr == nil {
				content, backup, err = string(share), xbpsMaskBackup, nil
			}
		}
		if errors.Is(err, os.ErrNotExist) && strings.HasPrefix(path, dnfOverrideDir+"/") {
			if src := dnfVendorRepoFile(name); src != "" {
				content, backup, err = dnfOverrideSource(readFile(src)), dnfOverrideBackup, nil
			}
		}
		if errors.Is(err, os.ErrNotExist) {
			a.event("package source %s not disabled: %v", name, err)
			continue
		}
		if err != nil || strings.HasPrefix(content, disabledMark) {
			continue // unreadable or already off
		}
		if err := os.MkdirAll(repoBackupDir, 0o700); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.WriteFile(filepath.Join(repoBackupDir, name), []byte(backup), 0o600); err != nil { //nolint:gosec // name matches repoFileRe (no path separators)
			errs = append(errs, err)
			continue
		}
		if _, err := writeIfChanged(path, disableRepoContent(name, content), 0o644); err != nil {
			errs = append(errs, err)
			continue
		}
		changed = true
		a.event("package source %s disabled", name)
	}
	backups, _ := filepath.Glob(filepath.Join(repoBackupDir, "*"))
	for _, b := range backups {
		name := filepath.Base(b)
		if want[name] {
			continue
		}
		path := a.host.repoPath(name)
		if path != "" && strings.HasPrefix(readFile(path), disabledMark) {
			orig, err := os.ReadFile(b)
			switch {
			case err == nil && (string(orig) == xbpsMaskBackup || string(orig) == dnfOverrideBackup):
				err = os.Remove(path)
			case err == nil:
				_, err = writeIfChanged(path, string(orig), 0o644)
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			changed = true
			a.event("package source %s enabled again", name)
		}
		errs = append(errs, os.Remove(b))
	}
	if changed {
		a.host.aptStale.Store(true)
	}
	return errors.Join(errs...)
}
