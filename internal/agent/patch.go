package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/maltekiefer/limdm/internal/api"
)

// errUnsupported: the distribution has no such update source or action.
var errUnsupported = errors.New("not supported on this distribution")

// maintenance runs every update rule in its window: once a day, or with
// rings once per wave of the device's ring. A run that changed nothing is
// logged as "no updates", never as installed.
func (a *Agent) maintenance(now time.Time) {
	a.maintain(now, a.pol.Updates, a.state.UpdateGate)
}

// startMaintenance runs maintenance in the background with the policy of
// this cycle: an upgrade can take an hour, and the check ins (with lock,
// lost mode and wipe) must not wait for it. One run at a time; the end
// starts a full cycle, which reports the runs.
func (a *Agent) startMaintenance(now time.Time) {
	if !a.maintaining.CompareAndSwap(false, true) {
		return
	}
	u, gate := a.pol.Updates, a.state.UpdateGate
	go func() {
		defer a.maintaining.Store(false)
		// a run changed packages: report it with a full cycle. Without a run
		// nothing changed, and a kick would start the next full cycle at
		// once, forever.
		if a.maintain(now, u, gate) {
			a.kickCheckin()
		}
	}()
}

// maintain is maintenance with the update policy and ring given: it may run
// beside the check in goroutine, so the state it shares goes through evMu.
// It reports whether an update run took place.
func (a *Agent) maintain(now time.Time, u api.Updates, gate *api.UpdateGate) (ran bool) {
	a.evMu.Lock()
	if a.state.UpdateRuns == nil {
		a.state.UpdateRuns = map[string]api.UpdateRun{}
	}
	installed, inWin := false, false
	// the run before rules existed counts only while no source has run yet:
	// LastUpdateRun changes with the runs below and would make every later
	// source that never ran look done for today
	var legacy time.Time
	if len(a.state.UpdateRuns) == 0 {
		legacy = a.state.LastUpdateRun
	}
	a.evMu.Unlock()
	rules := u.EffectiveRules()
	for _, r := range rules {
		if r.Mode != "install" || !inWindow(now, r.Window) || !updateDay(now, r.Window, r.Days) {
			continue
		}
		inWin = true
		a.evMu.Lock()
		last := a.state.UpdateRuns[r.Source]
		a.evMu.Unlock()
		if last.At.IsZero() {
			last.At = legacy
		}
		due, wave := runDue(r, last, gate, now)
		if !due {
			continue
		}
		run := a.runSource(r, now, wave, thirdPartyFree(rules, r))
		ran = true
		a.evMu.Lock()
		a.state.UpdateRuns[r.Source] = run
		if osSuccess(run) {
			a.state.LastUpdateRun = run.At // the last OS update run that worked (updates.security)
		}
		held := a.state.SnapRefresh == "hold"
		a.evMu.Unlock()
		installed = installed || run.Result == "installed"
		// snapd holds every refresh for LiMDM: the OS run refreshes the
		// snaps (Firefox, Thunderbird on Ubuntu) in its window and ring
		if held && (r.Source == api.SourceOSSecurity || r.Source == api.SourceOSAll) && run.Result != "unsupported" {
			if out, err := snapRefresh(); err != nil {
				a.problem(api.TypeUpdates, "snap refresh failed: %v", err)
			} else if strings.TrimSpace(out) != "" {
				a.event("snap refresh: %s", lastLines(out, 3))
			}
		}
	}
	if installed && u.Autoremove {
		if out, err := a.host.autoremove(); err != nil {
			a.problem(api.TypeUpdates, "autoremove failed: %v", err)
		} else if strings.TrimSpace(out) != "" {
			a.event("autoremove: %s", lastLines(out, 3))
		}
	}
	// Schedule once: a new shutdown call would replace and postpone the pending one.
	// never on Proxmox VE: a reboot stops every guest (https://docs.limdm.com/installation/agent/proxmox/)
	a.evMu.Lock()
	held := rebootHeld(a.state.UpdateRuns) // a failed package script (zypper 107): no automatic reboot
	a.evMu.Unlock()
	if inWin && u.Reboot && !held && !onPVE() && !a.rebootPending(now) && a.host.rebootRequired() {
		if err := a.scheduleReboot(now, u.RebootDefer, ""); err != nil {
			a.problem(api.TypeUpdates, "reboot after updates: %v", err)
		}
	}
	return ran
}

// runDue decides whether a rule runs now (inside its window): once a day,
// or with rings once per wave of an open ring, a failed run again a day
// later. A run that failed on a package manager lock (pamac or a user's
// pacman was busy) is tried again an hour later, still in the window.
// It returns the wave the run belongs to.
func runDue(r api.UpdateRule, last api.UpdateRun, g *api.UpdateGate, now time.Time) (bool, int) {
	daily := now.Sub(last.At) > 20*time.Hour || last.Result == "failed" && lockFailure(last.Detail) && now.Sub(last.At) > time.Hour ||
		last.Result == "failed" && strings.HasPrefix(last.Detail, deferredPrefix) && now.Sub(last.At) > deferredRetry
	if !r.Rings || g == nil { // no ring: no gate
		return daily, 0
	}
	return g.Open && (last.Wave < g.Wave || last.Result == "failed" && daily), g.Wave
}

// lockFailure: the run failed because another process held the package
// manager's lock (pacman, apt, zypper, xbps, dnf).
func lockFailure(detail string) bool {
	// dnf5 does not wait for rpm's transaction lock: GNOME Software's
	// PackageKit or dnf5daemon transaction makes it fail with the generic
	// "Rpm transaction failed"; dnf4 says "Waiting for process with pid"
	for _, s := range []string{"unable to lock database", "Could not get lock", "System management is locked", "lock the pkgdb",
		"Failed to obtain rpm transaction lock", "Another transaction is in progress", "Waiting for process with pid", "Rpm transaction failed"} {
		if strings.Contains(detail, s) {
			return true
		}
	}
	return false
}

// runSource installs one source and tells honestly what happened: the
// package versions before and after decide between installed and no
// updates, not the exit code.
func (a *Agent) runSource(r api.UpdateRule, now time.Time, wave int, allThird bool) api.UpdateRun {
	run := api.UpdateRun{Source: r.Source, At: now.Round(0), Wave: wave} // wall clock: the monotonic one stops during suspend
	osRun := r.Source == api.SourceOSSecurity || r.Source == api.SourceOSAll
	if r.Source != api.SourceFlatpak && onBattery() {
		// unattended-upgrade stops on battery by itself; apt-get, dnf,
		// pacman and a zypper dup of hundreds of packages would not, and an
		// empty battery in the middle can leave the system unbootable
		run.Result, run.Detail = "failed", deferredPrefix+"on battery power"
		a.event("updates (%s): %s", r.Source, run.Detail)
		return run
	}
	before := a.host.pkgVersions()
	out, err := a.host.installSource(r, allThird)
	out = cleanUpgradeOutput(out)
	switch {
	case err != nil && uuDeferral(out) != "":
		run.Result, run.Detail = "failed", deferredPrefix+uuDeferral(out)
		a.event("updates (%s): %s", r.Source, run.Detail)
	case errors.Is(err, errUnsupported):
		run.Result, run.Detail = "unsupported", r.Source+" updates are "+err.Error()
		a.event("updates (%s): %s", r.Source, run.Detail)
	case err != nil:
		run.Result, run.Detail = "failed", truncate(strings.TrimSpace(lastLines(out, 3)+"\n"+err.Error()), 500)
		a.problem(api.TypeUpdates, "updates (%s) failed: %v", r.Source, err)
	default:
		if r.Source == api.SourceFlatpak {
			run.Count = len(flatpakDoneRe.FindAllString(out, -1))
		} else {
			run.Count = changedPackages(before, a.host.pkgVersions())
		}
		run.Result = "no_updates"
		if run.Count > 0 {
			run.Result = "installed"
		}
		run.Detail = truncate(lastLines(out, 3), 500)
		if run.Count > 0 {
			a.event("updates (%s): %d updated", r.Source, run.Count)
		} else {
			a.event("updates (%s): no updates", r.Source)
		}
		// unattended-upgrade exits 0 when its local configuration (origins,
		// Package-Blacklist) or a kept back package skipped the updates: the
		// run counts only when no security update is left
		// SUSE (not rolling): zypper skips patches it takes as interactive
		// and still exits 0
		if osRun && (a.host.family == "debian" || a.host.family == "suse" && !a.host.rolling()) {
			if left := a.host.securityLeft(); len(left) > 0 {
				run.Result, run.Detail = "failed", truncate(securityLeftDetail(left), 500)
				a.problem(api.TypeUpdates, "updates (%s): %s", r.Source, run.Detail)
			}
		}
		if note := scriptNote(out); note != "" { // zypper exit 107
			run.Detail = truncate(note, 500)
			a.problem(api.TypeUpdates, "updates (%s): %s", r.Source, run.Detail)
		}
	}
	return run
}

// flatpakDoneRe matches the refs flatpak update changed: the numbered lines
// of the interactive table ("1. [✓] org.x …") and the lines of
// --noninteractive ("Updating app/org.x/x86_64/stable").
var flatpakDoneRe = regexp.MustCompile(`(?m)^\s*(?:[0-9]+\.\s+\[|(?:Updating|Installing) (?:app|runtime)/)`)

// osSuccess: an OS update run that worked.
func osSuccess(r api.UpdateRun) bool {
	return (r.Source == api.SourceOSSecurity || r.Source == api.SourceOSAll) && (r.Result == "installed" || r.Result == "no_updates")
}

// thirdPartyFree reports whether third party updates may install whenever
// r runs: an install rule without repository filter or ring, with r's
// window and days. Only then may an OS run upgrade every repository.
func thirdPartyFree(rules []api.UpdateRule, r api.UpdateRule) bool {
	for _, t := range rules {
		if t.Source == api.SourceThirdParty {
			return t.Mode == "install" && len(t.Repos) == 0 && !t.Rings && t.Window == r.Window && slices.Equal(t.Days, r.Days)
		}
	}
	return false
}

// mailNoiseRe: unattended-upgrade complains when it cannot mail its report.
var mailNoiseRe = regexp.MustCompile(`(?i)(send mail|sendmail|mailx|/usr/bin/mail)`)

// cleanUpgradeOutput drops the mail noise of unattended-upgrade.
func cleanUpgradeOutput(out string) string {
	lines := strings.Split(out, "\n")
	return strings.Join(slices.DeleteFunc(lines, mailNoiseRe.MatchString), "\n")
}

// truncate cuts s to at most n bytes at a UTF-8 character boundary: a split
// character would come back from JSON as U+FFFD, longer than n.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// pkgVersions maps "name arch" to the installed version.
func (h *host) pkgVersions() map[string]string {
	pkgs, _, err := h.installedPackages()
	if err != nil {
		return nil
	}
	m := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		m[p.Name+" "+p.Arch] = p.Version
	}
	return m
}

// changedPackages counts packages that are new or have another version.
func changedPackages(before, after map[string]string) int {
	if before == nil || after == nil {
		return 0
	}
	n := 0
	for k, v := range after {
		if old, ok := before[k]; !ok || old != v {
			n++
		}
	}
	return n
}

// installSource installs the updates of one source. OS updates use the
// plain full upgrade only when third party updates may install at the same
// time (allThird): a full upgrade refreshes the metadata itself and would
// take third party updates no pending list showed yet. Else only the
// distribution's packages of a fresh pending list go (apt: name=version,
// dnf: name-version, zypper: names). dnf's security filter covers every
// repository, so Fedora selects the distribution's security updates the
// same way. Arch, Alpine, Void and rolling openSUSE have no third party
// source the agent can separate.
func (h *host) installSource(r api.UpdateRule, allThird bool) (string, error) {
	switch {
	case r.Source == api.SourceFlatpak:
		return flatpakUpgrade() // without flatpak: nothing to update
	case h.transactional():
		return "", errTransactional
	case ostreeBooted():
		return "", errOstree
	case r.Source == api.SourceOSSecurity && (h.family != "fedora" || allThird):
		return h.upgrade(true)
	case h.family == "arch" || h.family == "alpine" || h.family == "void" || h.rolling():
		if r.Source == api.SourceThirdParty {
			return "", errUnsupported
		}
		return h.upgrade(false)
	case r.Source == api.SourceOSAll && allThird:
		return h.upgrade(false)
	}
	h.resetPending() // the cached list, or a cached error, may be an hour old
	pending, err := h.pendingList()
	if err != nil {
		return "", err
	}
	var sel []api.PendingUpdate
	for _, p := range pending {
		if p.Patch || p.Source == api.SourceFlatpak {
			continue
		}
		ok := p.Source == r.Source
		switch r.Source {
		case api.SourceOSSecurity:
			ok = p.Security && p.Source == api.SourceOSAll
		case api.SourceThirdParty:
			ok = ok && matchRepo(r.Repos, p.Origin)
		}
		if ok {
			sel = append(sel, p)
		}
	}
	if len(sel) == 0 {
		return "", nil
	}
	return h.upgradeSelected(sel)
}

// upgradeSelected upgrades the listed pending updates only.
func (h *host) upgradeSelected(sel []api.PendingUpdate) (string, error) {
	h.pkgMu.Lock()
	defer h.pkgMu.Unlock()
	h.resetPending()
	// by name and version with every repository enabled: a new dependency
	// may come from another repository of the distribution
	var specs []string
	for _, p := range sel {
		spec := p.Name + "-" + p.Candidate // dnf: name-[epoch:]version-release
		if h.family == "suse" {
			spec = p.Name
		}
		if !slices.Contains(specs, spec) {
			specs = append(specs, spec)
		}
	}
	switch h.family {
	case "debian":
		args := []string{"install", "--only-upgrade", "-y", "-q", "-o", "DPkg::Lock::Timeout=900",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
		for _, p := range sel {
			args = append(args, p.Name+"="+p.Candidate)
		}
		return aptGet(2*time.Hour, args...)
	case "suse":
		return h.zypperUpgrade(false, specs)
	case "void": // installSource upgrades everything there
		return "", errUnsupported
	}
	return run(2*time.Hour, "dnf", append([]string{"upgrade", "-y", "-q", "--refresh"}, specs...)...)
}

// securityClearGrace is how long the pending list must stay free of
// security updates before the age clock restarts: one empty refresh (a
// lagging mirror, a repository skipped by skip_if_unavailable) must not
// reset it. An OS update run of the agent since the clock started resets
// it at once.
// ponytail: a time based debounce, comparing installed versions with the tracked updates would be exact.
const securityClearGrace = 3 * time.Hour

// securitySince tracks since when security updates are pending without a
// break.
func (a *Agent) securitySince(sec int, now time.Time) time.Time {
	switch {
	case sec == 0:
		if a.state.SecurityClearSince.IsZero() {
			a.state.SecurityClearSince = now.Round(0)
		}
		if now.Sub(a.state.SecurityClearSince) >= securityClearGrace || a.state.LastUpdateRun.After(a.state.SecuritySince) {
			a.state.SecuritySince = time.Time{}
		}
	case a.state.SecuritySince.IsZero():
		a.state.SecuritySince = now.Round(0)
		a.state.SecurityClearSince = time.Time{}
	default:
		a.state.SecurityClearSince = time.Time{}
	}
	return a.state.SecuritySince
}

func runSecurityAge(a *Agent) (string, string) {
	_, sec, err := a.host.pendingUpdates()
	if errors.Is(err, errPendingCollecting) {
		return na, err.Error()
	}
	if err != nil {
		return fail, "update status unknown: " + err.Error()
	}
	since := a.securitySince(sec, time.Now())
	if sec == 0 {
		return pass, "no security updates pending"
	}
	days := a.pol.Updates.SecurityMaxDays
	if days == 0 {
		days = 14
	}
	// a date, not a running duration: the detail would change the status every hour
	detail := fmt.Sprintf("security updates pending since %s, at most %d days allowed", since.UTC().Format("2006-01-02"), days)
	if time.Since(since) > time.Duration(days)*24*time.Hour {
		return fail, detail
	}
	return pass, detail
}

// updateStatus is the patch part of the status report.
func (a *Agent) updateStatus() *api.UpdateStatus {
	list, err := a.host.pendingSnapshot()
	st := &api.UpdateStatus{Pending: list}
	if st.Pending == nil {
		st.Pending = []api.PendingUpdate{}
	}
	if err != nil {
		st.PendingError = truncate(err.Error(), 300)
	}
	var warns []string
	for _, v := range []*atomic.Value{&a.host.aptWarn, &a.host.flatpakWarn, &a.host.xbpsWarn} {
		if w, _ := v.Load().(string); w != "" {
			warns = append(warns, w)
		}
	}
	st.PendingWarning = truncate(strings.Join(warns, "; "), 300)
	for _, s := range api.UpdateSources {
		if r, ok := a.state.UpdateRuns[s]; ok {
			st.Runs = append(st.Runs, r)
		}
	}
	if g := a.state.UpdateGate; g != nil {
		st.Ring = g.Ring
	}
	if t := a.state.SecuritySince; !t.IsZero() {
		st.SecuritySince = &t
	}
	return st
}

// rulesSummary describes the effective rules for the check updates.auto.
func rulesSummary(u api.Updates) string {
	var parts []string
	for _, r := range u.EffectiveRules() {
		s := r.Source + " " + r.Mode
		if r.Mode != "off" {
			s += " " + r.Window
		}
		if r.Rings {
			s += " (rings)"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// packageHold keeps a package at its installed version or releases it:
// apt-mark, dnf versionlock (dnf4 needs its plugin), zypper locks.
func (a *Agent) packageHold(payload string) (string, error) {
	var p api.PackageHold
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return "", err
	}
	if err := p.Validate(); err != nil {
		return "", err
	}
	if !a.host.isInstalled(p.Name) && !p.Release {
		return "", fmt.Errorf("%s is not installed", p.Name)
	}
	return a.host.hold(p.Name, !p.Release)
}

func (h *host) hold(name string, on bool) (string, error) {
	h.pkgMu.Lock()
	defer h.pkgMu.Unlock()
	switch h.family {
	case "debian":
		return sh("apt-mark", map[bool]string{true: "hold", false: "unhold"}[on], "--", name)
	case "fedora":
		return sh("dnf", "versionlock", map[bool]string{true: "add", false: "delete"}[on], name)
	case "suse":
		return zypper(time.Minute, map[bool]string{true: "addlock", false: "removelock"}[on], name)
	case "arch":
		// IgnorePkg like a hold set by hand: the declared holds (applyHolds,
		// state.PacmanIgnore) neither own nor remove it
		want, owned := []string{name}, ""
		if !on {
			want, owned = nil, name
		}
		_, err := syncINIList(pacmanConf, "options", "IgnorePkg", " ", want, owned)
		return "", err
	case "void":
		return xbps(time.Minute, "xbps-pkgdb", "-m", map[bool]string{true: "hold", false: "unhold"}[on], "--", name)
	}
	return "", errUnsupported
}

// packageDowngrade installs an older version (the given one, or the
// highest available below the installed one) and holds the package there,
// or the next update run would upgrade it again. Debian family, dnf and
// pacman (from its package cache): zypper and apk keep no older versions.
func (a *Agent) packageDowngrade(payload string) (string, error) {
	var p api.PackageDowngrade
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return "", err
	}
	if err := p.Validate(); err != nil {
		return "", err
	}
	h := a.host
	if !h.isInstalled(p.Name) {
		return "", fmt.Errorf("%s is not installed", p.Name)
	}
	var out string
	var err error
	h.pkgMu.Lock()
	switch h.family {
	case "debian":
		v := p.Version
		if v == "" {
			v, err = aptPreviousVersion(p.Name)
		}
		if err == nil {
			out, err = aptGet(30*time.Minute, "install", "-y", "-q", "--allow-downgrades", "-o", "DPkg::Lock::Timeout=300",
				"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", p.Name+"="+v)
		}
	case "fedora":
		target := p.Name
		if p.Version != "" {
			target += "-" + p.Version
		}
		out, err = run(30*time.Minute, "dnf", "downgrade", "-y", "-q", target)
	case "arch":
		var file, cur string
		pkgs, _, _ := h.installedPackages()
		for _, ip := range pkgs {
			if ip.Name == p.Name {
				cur = ip.Version
			}
		}
		if file, err = pacmanCachedVersion(pacmanCache, p.Name, p.Version, cur, alpmVercmp); err == nil {
			// a .sig next to the file is checked; the cache itself is root's and
			// holds what pacman verified when it downloaded it
			out, err = run(30*time.Minute, "pacman", "-U", "--noconfirm", "--", file)
		}
	default:
		err = errUnsupported
	}
	h.resetPending()
	h.pkgMu.Unlock()
	if err != nil {
		return out, err
	}
	hout, err := h.hold(p.Name, true)
	return out + "\n" + hout, err
}

// pacmanCache is pacman's package cache (CacheDir), where pamac and
// paccache keep older versions.
const pacmanCache = "/var/cache/pacman/pkg"

// alpmVercmp compares two pacman versions with pacman's own vercmp.
func alpmVercmp(a, b string) int {
	out, err := run(10*time.Second, "vercmp", a, b)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(out))
	return n
}

// pacmanCachedVersion finds the cached package file of name: the given
// version, or the highest one below the installed version. Files are
// name-pkgver-pkgrel-arch.pkg.tar.*; the name may hold dashes itself.
func pacmanCachedVersion(dir, name, version, cur string, cmp func(a, b string) int) (string, error) {
	files, _ := filepath.Glob(filepath.Join(dir, name+"-*.pkg.tar.*"))
	best, bestVer := "", ""
	for _, f := range files {
		base := filepath.Base(f)
		if strings.HasSuffix(base, ".sig") {
			continue
		}
		stem := base[:strings.Index(base, ".pkg.tar.")]
		parts := strings.Split(stem, "-")
		if len(parts) < 4 || strings.Join(parts[:len(parts)-3], "-") != name {
			continue // another package whose name starts with name-
		}
		v := parts[len(parts)-3] + "-" + parts[len(parts)-2]
		switch {
		case version != "" && v != version:
		case version == "" && (cur == "" || cmp(v, cur) >= 0):
		case bestVer == "" || cmp(v, bestVer) > 0:
			best, bestVer = f, v
		}
	}
	if best == "" {
		return "", fmt.Errorf("no older version of %s in %s", name, dir)
	}
	return best, nil
}

// aptPreviousVersion is the highest version apt knows below the installed one.
func aptPreviousVersion(name string) (string, error) {
	cur, err := run(time.Minute, "dpkg-query", "-W", "-f", "${Version}", "--", name)
	if err != nil {
		return "", err
	}
	out, err := run(time.Minute, "apt-cache", "madison", name)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") { // newest first
		f := strings.Split(line, "|")
		if len(f) < 2 {
			continue
		}
		v := strings.TrimSpace(f[1])
		if _, err := run(time.Minute, "dpkg", "--compare-versions", v, "lt", strings.TrimSpace(cur)); err == nil {
			return v, nil
		}
	}
	return "", errors.New("no older version in the configured repositories")
}

const (
	dnf5Hold   = "/etc/dnf/libdnf5.conf.d/60-limdm-hold.conf"
	pacmanConf = "/etc/pacman.conf"
)

// updateDay reports whether now belongs to one of days (empty: every day).
// A window across midnight belongs to the day it started on.
func updateDay(now time.Time, window string, days []string) bool {
	if len(days) == 0 {
		return true
	}
	if from, to, ok := strings.Cut(window, "-"); ok && from > to && now.Format("15:04") < to {
		now = now.AddDate(0, 0, -1) // after midnight in a window that started yesterday
	}
	return slices.Contains(days, api.Weekdays[now.Weekday()])
}

// updateGap is how long pending security updates are tolerated after the
// last OS update run that worked: until the next run of the rules that
// install OS updates, which is a week away at most with days.
// ponytail: a ring is taken as weekly waves; a slower cadence fails the check between waves.
func updateGap(u api.Updates) time.Duration {
	for _, r := range u.EffectiveRules() {
		if r.Mode == "install" && (r.Source == api.SourceOSSecurity || r.Source == api.SourceOSAll) && (len(r.Days) > 0 || r.Rings) {
			return 8 * 24 * time.Hour
		}
	}
	return 48 * time.Hour
}

// applyHolds keeps the declared packages at their version and releases the
// ones LiMDM held before. Alpine is left out: apk pins are versions in
// /etc/apk/world, not holds.
func (a *Agent) applyHolds(hold []string) error {
	hold = slices.Sorted(slices.Values(hold))
	family := a.host.family
	if family == "fedora" && hasCmd("dnf5") {
		// dnf5: versionlock, as the hold command does; the excludepkgs of
		// older agents hid the package and its security updates from dnf
		if err := a.dropDNFExclude(); err != nil {
			return err
		}
		family = "versionlock"
	}
	switch family {
	case "debian", "suse", "void", "versionlock":
		if len(hold) == 0 && len(a.state.Held) == 0 {
			return nil
		}
		cur, err := a.host.holds()
		if err != nil {
			return err
		}
		var add, drop []string
		for _, n := range hold {
			if !slices.Contains(cur, n) && a.host.isInstalled(n) {
				add = append(add, n)
			}
		}
		for _, n := range a.state.Held {
			if !slices.Contains(hold, n) && slices.Contains(cur, n) {
				drop = append(drop, n)
			}
		}
		var errs []error
		if len(add) > 0 {
			err := a.host.setHolds(true, add)
			errs = append(errs, err)
			if err == nil {
				a.event("packages held: %v", add)
			}
		}
		if len(drop) > 0 {
			err := a.host.setHolds(false, drop)
			errs = append(errs, err)
			if err == nil {
				a.event("packages released: %v", drop)
			}
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
		// only what LiMDM held itself: a hold set by hand stays when the declaration drops it
		var held []string
		for _, n := range hold {
			if slices.Contains(add, n) || slices.Contains(a.state.Held, n) {
				held = append(held, n)
			}
		}
		a.state.Held = held
	case "fedora":
		content := ""
		if len(hold) > 0 {
			content = managedHeader + "[main]\nexcludepkgs=" + strings.Join(hold, ",") + "\n"
		}
		_, e1 := writeOrRemove(dnf5Hold, content, 0o644)
		var e2 error
		if exists(dnfConf) {
			var owned string
			if owned, e2 = syncINIList(dnfConf, "main", "excludepkgs", ",", hold, a.state.DNFExclude); e2 == nil {
				a.state.DNFExclude = owned
			}
		}
		return errors.Join(e1, e2)
	case "arch":
		if !exists(pacmanConf) {
			return nil
		}
		owned, err := syncINIList(pacmanConf, "options", "IgnorePkg", " ", hold, a.state.PacmanIgnore)
		if err == nil {
			a.state.PacmanIgnore = owned
		}
		return err
	case "alpine":
		if len(hold) > 0 {
			return errors.New("hold is not supported on Alpine; pin versions in /etc/apk/world")
		}
	}
	return nil
}

// dropDNFExclude removes the excludepkgs holds LiMDM wrote for dnf.
func (a *Agent) dropDNFExclude() error {
	_, e1 := writeOrRemove(dnf5Hold, "", 0o644)
	var e2 error
	if a.state.DNFExclude != "" && exists(dnfConf) {
		var owned string
		if owned, e2 = syncINIList(dnfConf, "main", "excludepkgs", ",", nil, a.state.DNFExclude); e2 == nil {
			a.state.DNFExclude = owned
		}
	}
	return errors.Join(e1, e2)
}

// dnfVersionlock is dnf5's versionlock file.
const dnfVersionlock = "/etc/dnf/versionlock.toml"

// parseVersionlock lists the package names of a dnf5 versionlock file
// ([[packages]] entries with name = "...").
func parseVersionlock(toml string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(toml, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in = line == "[[packages]]"
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !in || !ok || strings.TrimSpace(k) != "name" {
			continue
		}
		v, _, _ = strings.Cut(strings.TrimSpace(v), "#")
		if n := strings.Trim(strings.TrimSpace(v), `"'`); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// holds lists the held packages: apt-mark holds, zypper package locks,
// xbps holds, dnf5 versionlocks.
func (h *host) holds() ([]string, error) {
	if h.family == "fedora" {
		b, err := os.ReadFile(dnfVersionlock)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return parseVersionlock(string(b)), err
	}
	if h.family == "void" {
		out, err := run(time.Minute, "xbps-query", "-H")
		return parseXbpsHolds(out), err
	}
	if h.family != "suse" {
		out, err := sh("apt-mark", "showhold")
		return strings.Fields(out), err
	}
	out, err := zypper(time.Minute, "locks")
	if err != nil {
		return nil, err
	}
	return parseZypperLocks(out), nil
}

// setHolds holds or releases packages (apt-mark, zypper locks, xbps-pkgdb,
// dnf versionlock).
func (h *host) setHolds(on bool, names []string) error {
	var err error
	switch h.family {
	case "void":
		_, err = xbps(time.Minute, "xbps-pkgdb", append([]string{"-m", map[bool]string{true: "hold", false: "unhold"}[on], "--"}, names...)...)
	case "suse":
		_, err = zypper(time.Minute, append([]string{map[bool]string{true: "addlock", false: "removelock"}[on], "--"}, names...)...)
	case "fedora": // dnf5; the names are validated (pkgNameRe), no option
		_, err = sh("dnf", append([]string{"versionlock", map[bool]string{true: "add", false: "delete"}[on]}, names...)...)
	default:
		_, err = sh("apt-mark", append([]string{map[bool]string{true: "hold", false: "unhold"}[on], "--"}, names...)...)
	}
	return err
}

// parseZypperLocks reads the names of "zypper locks": "# | Name | Type | Repository"
// rows (some versions add a Matches column); locks of patterns, patches
// and products are left out.
func parseZypperLocks(out string) []string {
	var names []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "|")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		if len(f) < 3 || f[0] == "" || strings.Trim(f[0], "0123456789") != "" {
			continue // header, separator or message
		}
		if !slices.ContainsFunc(f[2:], func(t string) bool { return t == "pattern" || t == "patch" || t == "product" }) {
			names = append(names, f[1])
		}
	}
	return names
}

// syncINIList merges the names want into the list key of an INI style file
// (excludepkgs, IgnorePkg) and keeps the names set there by hand, on every
// line of the key. owned are the names LiMDM added before (joined with
// sep); it returns the new ones. The key goes only when nothing is left in it.
func syncINIList(path, section, key, sep string, want []string, owned string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return owned, err
	}
	split := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	}
	s, mine := string(b), split(owned)
	cur := split(iniValues(s, section, key))
	var list, added []string
	for _, n := range cur {
		if !slices.Contains(mine, n) || slices.Contains(want, n) {
			list = append(list, n) // set by hand, or still declared
		}
		if slices.Contains(mine, n) && slices.Contains(want, n) {
			added = append(added, n)
		}
	}
	for _, n := range want {
		if !slices.Contains(list, n) {
			list, added = append(list, n), append(added, n)
		}
	}
	switch {
	case slices.Equal(list, cur):
		return strings.Join(added, sep), nil
	case len(list) == 0:
		s = removeINIKey(s, section, key)
	default: // one line with every name: setINIValue would copy it onto each line of the key
		s = setINIValue(removeINIKey(s, section, key), section, key, strings.Join(list, sep))
	}
	if _, err := writeIfChanged(path, s, 0o644); err != nil {
		return owned, err
	}
	return strings.Join(added, sep), nil
}

// iniValues joins the values of every line of key in section (pacman
// allows IgnorePkg on several lines).
func iniValues(s, section, key string) string {
	var vals []string
	cur := ""
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			cur = t[1 : len(t)-1]
		} else if k, v, ok := strings.Cut(t, "="); ok && cur == section && strings.TrimSpace(k) == key {
			vals = append(vals, strings.TrimSpace(v))
		}
	}
	return strings.Join(vals, " ")
}

// aptNoAutoUpgrade turns off the distribution's daily unattended-upgrades
// run (apt-daily-upgrade.timer, on by default on Ubuntu and wherever the
// unattended-upgrades package set it up) while LiMDM manages OS updates:
// it would install outside the windows, in paused rings and under notify
// rules. LiMDM's own runs call unattended-upgrade directly, which does not
// read this setting. 99 sorts after 20auto-upgrades and wins.
var aptNoAutoUpgrade = "/etc/apt/apt.conf.d/99-limdm-no-auto-upgrade"

// applyDistroAutoUpgrade writes or removes aptNoAutoUpgrade. dnf-automatic
// and zypper have no automatic installs unless an admin enables them.
func (a *Agent) applyDistroAutoUpgrade(u api.Updates) error {
	if a.host.family != "debian" {
		return nil
	}
	content := ""
	for _, r := range u.EffectiveRules() {
		if (r.Source == api.SourceOSSecurity || r.Source == api.SourceOSAll) && r.Mode != "off" {
			content = managedHeader + "APT::Periodic::Unattended-Upgrade \"0\";\n"
		}
	}
	_, err := writeOrRemove(aptNoAutoUpgrade, content, 0o644)
	return err
}

// autoremove removes packages nothing depends on any more, old kernels
// included (apt keeps the running and the newest kernel, dnf keeps
// installonly_limit kernels).
func (h *host) autoremove() (string, error) {
	h.pkgMu.Lock()
	defer h.pkgMu.Unlock()
	switch h.family {
	case "debian":
		return aptGet(30*time.Minute, "autoremove", "--purge", "-y", "-q", "-o", "DPkg::Lock::Timeout=300")
	case "fedora":
		return run(30*time.Minute, "dnf", "autoremove", "-y", "-q")
	case "arch":
		orphans, err := run(time.Minute, "pacman", "-Qdtq")
		if err != nil || strings.TrimSpace(orphans) == "" {
			return "", nil // pacman -Qdtq exits 1 when there are none
		}
		return run(30*time.Minute, "pacman", append([]string{"-Rns", "--noconfirm", "--"}, strings.Fields(orphans)...)...)
	case "void": // orphans and the cache of packages no longer installed, then old kernels
		out, err := xbps(30*time.Minute, "xbps-remove", "-yOo")
		if err != nil {
			return out, err
		}
		more, err := vkpurgeOld()
		return out + more, err
	}
	return "", nil // apk removes unneeded dependencies itself
}

// snapTimer turns the update window into a snapd refresh.timer value:
// "02:00-05:00" or "mon,02:00-05:00,,fri,02:00-05:00".
func snapTimer(u api.Updates) string {
	if len(u.Days) == 0 {
		return u.Window
	}
	parts := make([]string, 0, len(u.Days))
	for _, d := range u.Days {
		parts = append(parts, d+","+u.Window)
	}
	return strings.Join(parts, ",,")
}

// applySnapRefresh holds snap refreshes or moves them into the window, and
// undoes what LiMDM set when the declaration no longer asks for it.
func (a *Agent) applySnapRefresh(u api.Updates) error {
	if !hasCmd("snap") {
		return nil
	}
	want := ""
	switch u.SnapRefresh {
	case "hold":
		want = "hold"
	case "window":
		want = "timer=" + snapTimer(u)
	}
	if want == a.state.SnapRefresh && (want == "" || snapRefreshHolds(want, snapGet("refresh.hold"), snapGet("refresh.timer"))) {
		return nil
	}
	var err error
	switch prev := a.state.SnapRefresh; {
	case prev == want: // changed in snapd behind LiMDM's back: set it again
		a.event("snap refresh: changed locally, set to %s again", want)
	case prev == "hold":
		_, err = sh("snap", "refresh", "--unhold")
	case strings.HasPrefix(prev, "timer="):
		_, err = sh("snap", "unset", "system", "refresh.timer")
	}
	if err != nil {
		return err
	}
	switch {
	case want == "hold":
		_, err = sh("snap", "refresh", "--hold")
	case want != "":
		_, err = sh("snap", "set", "system", "refresh."+want)
	}
	if err != nil {
		a.state.SnapRefresh = ""
		return err
	}
	a.state.SnapRefresh = want
	a.event("snap refresh: %s", firstNonEmpty(want, "default"))
	return nil
}
