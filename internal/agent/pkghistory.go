package agent

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Package transactions outside the agent (store lock): sudo dnf, apt,
// zypper, pacman or xbps install software the polkit rule cannot stop. The
// agent reads the package manager's history every full cycle and reports
// each transaction it did not run itself, with the user and the packages.
// It recognizes its own runs by their time and their user: runAs records
// every package transaction it starts (notePkgRun), and a transaction in
// such a window counts as the agent's only without a user (no loginuid, no
// Requested-By) and without a sudo call of the tool in the window. The
// history tools record neither the environment nor LIMDM_PKG_RUN, so the
// run token cannot be matched there. The distribution's automatic updates
// count like the agent's runs (pkgAutoPath, written by the guards).
// Sources: dnf4 and dnf5 "history" (user from the loginuid), apt
// history.log (Requested-By) and dpkg.log (dpkg run directly), pacman.log,
// zypper's /var/log/zypp/history, and xbps through socklog
// (/var/log/socklog/xbps/current): without syslog Void is not covered.
// Without a user in the record the sudo log in the journal names the user.
// What no history records (rpm -i, a history or log switched off) the
// inventory shows: a package new or changed since the last scan that no
// transaction of this scan or the last one names is reported too. On image
// based systems the layered packages of rpm-ostree are compared instead.
// Not covered: snap, system Flatpak, apk (Alpine). The scan runs only while
// the store lock is on; turning it on sets the cursors, so nothing old is
// reported.

// pkgTx is one package transaction from a history.
type pkgTx struct {
	At, End time.Time // End: apt only (dpkg.log lines within belong to apt)
	User    string
	Action  string // install, upgrade, remove, ... joined with ","
	Pkgs    []string
	Tool    string // the program a sudo log line names: dnf, apt, dpkg, pacman, zypper, xbps
}

// agentPkgRun is a package transaction the agent ran; End is zero while it runs.
type agentPkgRun struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end,omitzero"`
}

// pkgHistState is the cursor per source and the agent's own recent runs.
type pkgHistState struct {
	Since   map[string]time.Time `json:"since,omitempty"` // newest transaction seen per log source
	DNFID   int                  `json:"dnf_id,omitempty"`
	DNF     bool                 `json:"dnf,omitempty"` // DNFID is set (a fresh history starts at 0)
	Runs    []agentPkgRun        `json:"runs,omitempty"`
	Inv     map[string]string    `json:"inv,omitempty"`     // "name\tarch\tversion" to name at the last scan
	Prev    []string             `json:"prev,omitempty"`    // packages the last scan's transactions named
	Layered []string             `json:"layered,omitempty"` // rpm-ostree's requested packages at the last scan
	LayerOK bool                 `json:"layer_ok,omitempty"`
}

var (
	pkgHistFile = stateDir + "/pkg-history.json"
	pkgHistMu   sync.Mutex // the file: runAs records runs while a scan reads histories
	// pkgHistCmd runs history and journal queries (tests replace it)
	pkgHistCmd = func(name string, args ...string) (string, error) { return run(2*time.Minute, name, args...) }
	// pkgInventory is the installed native packages (tests replace it)
	pkgInventory = func(h *host) ([]api.Package, error) {
		p, _, err := h.installedPackages()
		return p, err
	}
	// history files (tests point them elsewhere)
	aptHistoryLog = "/var/log/apt/history.log"
	dpkgLog       = "/var/log/dpkg.log"
	pacmanLogFile = "/var/log/pacman.log"
	zyppHistory   = "/var/log/zypp/history"
	xbpsSocklog   = "/var/log/socklog/xbps/current"
)

const (
	pkgRunSlack  = 5 * time.Second  // history times are whole seconds (pacman's old format: minutes, see parse)
	pkgRunOpen   = 6 * time.Hour    // a run the agent never saw end (restart) counts this long
	dpkgSettle   = 30 * time.Minute // dpkg.log lines this young may belong to an apt run not yet in history.log
	pkgHistTail  = 8 << 20          // bytes read from the end of a log
	pkgEventPkgs = 20               // packages named per event
)

func loadPkgHist() pkgHistState {
	var s pkgHistState
	if b, err := os.ReadFile(pkgHistFile); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	if s.Since == nil {
		s.Since = map[string]time.Time{}
	}
	return s
}

func savePkgHist(s pkgHistState) error {
	cut := time.Now().Add(-7 * 24 * time.Hour)
	s.Runs = slices.DeleteFunc(s.Runs, func(r agentPkgRun) bool { return r.Start.Before(cut) })
	if len(s.Runs) > 500 {
		s.Runs = s.Runs[len(s.Runs)-500:]
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = writeIfChanged(pkgHistFile, string(b), 0o600)
	return err
}

// notePkgRun records a package transaction of the agent; the returned
// function marks its end. runAs calls it for every pkgTransaction it runs
// as root: defer notePkgRun()().
func notePkgRun() func() {
	start := time.Now().Round(0)
	pkgHistMu.Lock()
	s := loadPkgHist()
	s.Runs = append(s.Runs, agentPkgRun{Start: start})
	_ = savePkgHist(s)
	pkgHistMu.Unlock()
	return func() {
		pkgHistMu.Lock()
		defer pkgHistMu.Unlock()
		s := loadPkgHist()
		for i := range s.Runs {
			if s.Runs[i].Start.Equal(start) && s.Runs[i].End.IsZero() {
				s.Runs[i].End = time.Now()
			}
		}
		_ = savePkgHist(s)
	}
}

// closeOpenRuns ends the runs an earlier agent process left open (started
// before it): the restart cut them off, they cannot run on.
func closeOpenRuns(before time.Time) {
	pkgHistMu.Lock()
	defer pkgHistMu.Unlock()
	s := loadPkgHist()
	n := 0
	for i := range s.Runs {
		if s.Runs[i].End.IsZero() && s.Runs[i].Start.Before(before) {
			s.Runs[i].End, n = time.Now(), n+1
		}
	}
	if n > 0 {
		_ = savePkgHist(s)
	}
}

// autoRuns are the windows of the distribution's automatic updates the
// guards let pass (pkgAutoPath, one Unix time per pass); entries older
// than a week are dropped from the file.
func autoRuns() []agentPkgRun {
	b, err := os.ReadFile(rp(pkgAutoPath))
	if err != nil {
		return nil
	}
	var runs []agentPkgRun
	var keep []string
	cut := time.Now().Add(-7 * 24 * time.Hour)
	lines := strings.Fields(string(b))
	for _, l := range lines {
		sec, err := strconv.ParseInt(l, 10, 64)
		if err != nil {
			continue
		}
		at := time.Unix(sec, 0)
		if at.Before(cut) {
			continue
		}
		keep = append(keep, l)
		runs = append(runs, agentPkgRun{Start: at.Add(-5 * time.Minute), End: at.Add(5 * time.Minute)})
	}
	if len(keep) < len(lines) {
		_, _ = writeOrRemove(rp(pkgAutoPath), strings.Join(keep, "\n")+"\n", 0o600)
	}
	return runs
}

// ownRun reports whether t falls into one of the agent's runs.
func ownRun(runs []agentPkgRun, t time.Time) bool {
	_, ok := ownRunStart(runs, t)
	return ok
}

// ownRunStart is the start of the earliest run t falls into.
func ownRunStart(runs []agentPkgRun, t time.Time) (time.Time, bool) {
	var start time.Time
	ok := false
	for _, r := range runs {
		end := r.End
		if end.IsZero() {
			end = r.Start.Add(pkgRunOpen)
		}
		if !t.Before(r.Start.Add(-pkgRunSlack)) && !t.After(end.Add(pkgRunSlack)) && (!ok || r.Start.Before(start)) {
			start, ok = r.Start, true
		}
	}
	return start, ok
}

// ownTx: the agent (or an automatic update unit) made t. Its transactions
// run as a service: no user in the record and no sudo call of the tool
// since the run began. A user's sudo dnf in the same window is reported.
func ownTx(runs []agentPkgRun, sudo []sudoEntry, t pkgTx) bool {
	start, ok := ownRunStart(runs, t.At)
	if !ok || t.User != "" && t.User != "root" {
		return false
	}
	from := start.Add(-pkgRunSlack)
	if lim := t.At.Add(-30 * time.Minute); lim.After(from) {
		from = lim
	}
	return sudoUserSince(sudo, t, from) == ""
}

// storeLocked: the catalog of a managed device locks the stores.
func (a *Agent) storeLocked() bool {
	return a.state.Catalog != nil && a.state.Catalog.StoresReadOnly && !a.state.Retired
}

// scanPkgHistory reports package transactions outside the agent since the
// last scan while the store lock is on. The first scan only sets the
// cursors; with the lock off nothing is read and the cursors go.
func (a *Agent) scanPkgHistory() {
	if a.host == nil {
		return
	}
	if !a.storeLocked() {
		pkgHistMu.Lock()
		defer pkgHistMu.Unlock()
		cur := loadPkgHist()
		if len(cur.Since) > 0 || cur.DNF || cur.Inv != nil || cur.LayerOK {
			cur = pkgHistState{Runs: cur.Runs}
			if err := savePkgHist(cur); err != nil {
				a.log.Warn("package history cursor", "err", err)
			}
		}
		return
	}
	pkgHistMu.Lock()
	st := loadPkgHist()
	pkgHistMu.Unlock()
	now := time.Now()
	ostree := ostreeBooted()
	// the inventory before the histories: a package it shows changed is
	// named by this scan's transactions or the last scan's
	var inv map[string]string
	if !ostree {
		inv = inventoryMap(a.host)
	}
	var layered []string
	layerOK := false
	if ostree {
		layered, layerOK = ostreeLayered()
	}
	var found, pending []pkgTx
	since := map[string]time.Time{}
	dnfID, dnfSet := st.DNFID, st.DNF
	histOK := true
	switch {
	case ostree: // dnf history does not see rpm-ostree's deployments
	case a.host.family == "fedora":
		found, dnfID, histOK = dnfHistory(st.DNFID, st.DNF)
		dnfSet = dnfSet || histOK
	case a.host.family == "debian":
		apt, dpkg, p := aptDpkgTxs(now)
		var f2 []pkgTx
		found, since["apt"] = cursorTxs(apt, st.Since, "apt")
		f2, since["dpkg"] = cursorTxs(dpkg, st.Since, "dpkg")
		// a dpkg line still settling is older than the cursor once it
		// settles: the dpkg cursor stays behind it
		since["dpkg"] = minTime(since["dpkg"], now.Add(-dpkgSettle))
		found, pending = append(found, f2...), p
	case a.host.family == "suse":
		found, since["zypper"] = cursorTxs(parseZyppHistory(readTail(zyppHistory, pkgHistTail)), st.Since, "zypper")
	case a.host.family == "arch":
		found, since["pacman"] = cursorTxs(parsePacmanLog(readTail(pacmanLogFile, pkgHistTail)), st.Since, "pacman")
	case a.host.family == "void":
		found, since["xbps"] = cursorTxs(parseXbpsSocklog(readTail(xbpsSocklog, pkgHistTail)), st.Since, "xbps")
		histOK = exists(xbpsSocklog) // without it the agent's own installs are in no history
	default: // alpine: no history
		histOK = false
	}
	// what no history records: the inventory or the layered packages changed
	named := slices.Concat(st.Prev, txPkgs(found), txPkgs(pending))
	var untimed []pkgTx
	if histOK && st.Inv != nil && inv != nil {
		untimed = inventoryTxs(st.Inv, inv, named, a.host.family, now)
	}
	if layerOK && st.LayerOK {
		if added := slices.DeleteFunc(slices.Clone(layered), func(p string) bool { return slices.Contains(st.Layered, p) }); len(added) > 0 {
			untimed = append(untimed, pkgTx{Tool: "rpm-ostree", Action: "install", Pkgs: added, At: now})
		}
	}
	// the runs after the histories: one that began during the reads counts
	pkgHistMu.Lock()
	runs := append(loadPkgHist().Runs, autoRuns()...)
	pkgHistMu.Unlock()
	sudo := sudoLog(append(slices.Clone(found), untimed...))
	report := func(t pkgTx) {
		user := t.User
		if user == "" || user == "root" {
			if u := sudoUser(sudo, t); u != "" {
				user = u
			}
		}
		if user == "" {
			user = "unknown"
		}
		a.event("package transaction outside LiMDM by %s: %s %s", user, t.Action, pkgList(t.Pkgs))
	}
	for _, t := range found {
		if !ownTx(runs, sudo, t) {
			report(t)
		}
	}
	for _, t := range untimed { // no time to match a run with
		report(t)
	}
	pkgHistMu.Lock()
	defer pkgHistMu.Unlock()
	cur := loadPkgHist() // runs recorded meanwhile stay
	for k, v := range since {
		if !v.IsZero() {
			cur.Since[k] = v
		}
	}
	cur.DNFID, cur.DNF = dnfID, dnfSet
	if histOK && inv != nil { // after a failed read the next scan compares with the older inventory
		cur.Inv, cur.Prev = inv, slices.Concat(txPkgs(found), txPkgs(pending))
	}
	if layerOK {
		cur.Layered, cur.LayerOK = layered, true
	}
	if err := savePkgHist(cur); err != nil {
		a.log.Warn("package history cursor", "err", err)
	}
}

func minTime(a, b time.Time) time.Time {
	if a.After(b) {
		return b
	}
	return a
}

func txPkgs(txs []pkgTx) []string {
	var out []string
	for _, t := range txs {
		out = append(out, t.Pkgs...)
	}
	return out
}

// inventoryMap is "name\tarch\tversion" to name of the installed native
// packages (installonly kernels have several versions); nil when they
// cannot be read.
func inventoryMap(h *host) map[string]string {
	pkgs, err := pkgInventory(h)
	if err != nil || len(pkgs) == 0 {
		return nil
	}
	m := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		m[p.Name+"\t"+p.Arch+"\t"+p.Version] = p.Name
	}
	return m
}

// inventoryTxs are the packages new or changed from old to cur that no
// transaction names (names holds "htop", "htop-3.3.0-1.fc41.x86_64",
// "htop-3.3.0_1"): installed by rpm or dpkg without a history.
func inventoryTxs(old, cur map[string]string, names []string, family string, now time.Time) []pkgTx {
	named := func(n string) bool {
		return slices.ContainsFunc(names, func(e string) bool {
			rest, ok := strings.CutPrefix(e, n)
			return ok && (rest == "" || len(rest) > 1 && rest[0] == '-' && rest[1] >= '0' && rest[1] <= '9')
		})
	}
	had := map[string]bool{} // name and arch
	for k := range old {
		had[k[:strings.LastIndexByte(k, '\t')]] = true
	}
	var added, changed []string
	for k, name := range cur {
		if _, ok := old[k]; ok || named(name) {
			continue
		}
		i := strings.LastIndexByte(k, '\t')
		if had[k[:i]] {
			changed = append(changed, name+" "+k[i+1:])
		} else {
			added = append(added, name+" "+k[i+1:])
		}
	}
	tool := map[string]string{"debian": "dpkg", "arch": "pacman", "void": "xbps"}[family]
	if tool == "" {
		tool = "rpm"
	}
	var out []pkgTx
	for act, p := range map[string][]string{"install (no history)": added, "change (no history)": changed} {
		if len(p) > 0 {
			slices.Sort(p)
			out = append(out, pkgTx{Tool: tool, Action: act, Pkgs: p, At: now})
		}
	}
	slices.SortFunc(out, func(x, y pkgTx) int { return strings.Compare(x.Action, y.Action) })
	return out
}

// ostreeLayered is the packages layered on the next deployment
// (requested packages and local rpms) of rpm-ostree.
func ostreeLayered() ([]string, bool) {
	out, err := pkgHistCmd("rpm-ostree", "status", "--json")
	if err != nil {
		return nil, false
	}
	var st struct {
		Deployments []struct {
			Requested      []string `json:"requested-packages"`
			RequestedLocal []string `json:"requested-local-packages"`
		} `json:"deployments"`
	}
	if json.Unmarshal([]byte(out), &st) != nil || len(st.Deployments) == 0 {
		return nil, false
	}
	d := st.Deployments[0]
	p := slices.Concat(d.Requested, d.RequestedLocal)
	slices.Sort(p)
	return slices.Compact(p), true
}

// cursorTxs returns the transactions after the source's cursor and the new
// cursor; without a cursor (first scan) it returns none.
func cursorTxs(all []pkgTx, since map[string]time.Time, src string) ([]pkgTx, time.Time) {
	last, seen := since[src]
	newest := last
	var out []pkgTx
	for _, t := range all {
		if !t.At.After(last) {
			continue
		}
		if t.At.After(newest) {
			newest = t.At
		}
		if seen {
			out = append(out, t)
		}
	}
	if newest.IsZero() && !seen {
		newest = time.Now() // empty history: transactions from now on count
	}
	return out, newest
}

func pkgList(p []string) string {
	if len(p) > pkgEventPkgs {
		return strings.Join(p[:pkgEventPkgs], " ") + fmt.Sprintf(" (+%d)", len(p)-pkgEventPkgs)
	}
	return strings.Join(p, " ")
}

// pastTense maps the logged past tense (pacman, xbps) to the action.
var pastTense = map[string]string{"installed": "install", "upgraded": "upgrade", "updated": "upgrade",
	"downgraded": "downgrade", "reinstalled": "reinstall", "removed": "remove"}

func addAction(acts []string, a string) []string {
	a = strings.ToLower(a)
	if a == "" || slices.Contains(acts, a) {
		return acts
	}
	return append(acts, a)
}

// dnf (dnf4 and dnf5): "history list" for new IDs, "history info" each.

var leadingInt = regexp.MustCompile(`^\s*(\d+)\b`)

// dnfArgs runs dnf quietly without its plugins (subscription-manager on
// RHEL would contact its server); dnf5 names the switch differently.
func dnfArgs(args ...string) []string {
	off := "--noplugins"
	if t, err := filepath.EvalSymlinks(rp("/usr/bin/dnf")); err == nil && filepath.Base(t) == "dnf5" {
		off = "--no-plugins"
	}
	return append([]string{"-q", off}, args...)
}

// dnfHistory returns the transactions after ID after (details only when
// report), the newest ID and whether the history could be read.
func dnfHistory(after int, report bool) ([]pkgTx, int, bool) {
	out, err := pkgHistCmd("dnf", dnfArgs("history", "list")...)
	if err != nil {
		return nil, after, false
	}
	newest, top := after, 0
	var ids []int
	for l := range strings.SplitSeq(out, "\n") {
		if m := leadingInt.FindStringSubmatch(l); m != nil {
			id, _ := strconv.Atoi(m[1])
			top = max(top, id)
			if id > after {
				ids = append(ids, id)
				newest = max(newest, id)
			}
		}
	}
	if top < after { // a new history database (reinstall): its IDs start again
		return nil, top, true
	}
	if !report {
		return nil, newest, true
	}
	slices.Sort(ids)
	var txs []pkgTx
	for _, id := range ids {
		info, err := pkgHistCmd("dnf", dnfArgs("history", "info", strconv.Itoa(id))...)
		if err != nil {
			return txs, max(after, id-1), false // the next scan reads it again
		}
		if t, ok := parseDNFInfo(info); ok {
			txs = append(txs, t)
		}
	}
	return txs, newest, true
}

// dnfOldVersion: lines of dnf4's "Packages Altered" naming the version a
// transaction replaced.
var dnfOldVersion = []string{"upgraded", "downgraded", "obsoleted", "replaced"}

// parseDNFInfo reads "dnf history info" of dnf4 (Begin time in the C
// locale's %c, "User : Name <login>") and dnf5 ("2006-01-02 15:04:05",
// "User : 1000 login").
func parseDNFInfo(s string) (pkgTx, bool) {
	t := pkgTx{Tool: "dnf"}
	var acts []string
	inPkgs := false
	for l := range strings.SplitSeq(s, "\n") {
		if inPkgs && l != "" && l[0] != ' ' && l[0] != '\t' {
			inPkgs = false // the next section (Scriptlet output)
		}
		k, v, ok := strings.Cut(l, ":")
		key := strings.ToLower(strings.TrimSpace(k))
		if !inPkgs && ok {
			v = strings.TrimSpace(v)
			switch key {
			case "begin time":
				t.At = parseLocal(v, "Mon Jan _2 15:04:05 2006", "Mon 02 Jan 2006 03:04:05 PM MST", "2006-01-02 15:04:05", "2006-01-02T15:04:05")
			case "user":
				t.User = dnfUser(v)
			case "packages altered":
				inPkgs = true
			}
			continue
		}
		if !inPkgs {
			continue
		}
		f := strings.Fields(strings.TrimLeft(l, " *>"))
		if len(f) < 2 || f[0] == "Action" {
			continue
		}
		act := strings.ToLower(f[0])
		if slices.Contains(dnfOldVersion, act) || !strings.Contains(f[1], "-") {
			continue
		}
		acts = addAction(acts, act)
		t.Pkgs = append(t.Pkgs, f[1])
	}
	t.Action = strings.Join(acts, ",")
	return t, !t.At.IsZero() && len(t.Pkgs) > 0
}

// dnfUser: "Name <login>" (dnf4), "1000 login" (dnf5); unset is a service.
func dnfUser(v string) string {
	if strings.Contains(v, "unset") || v == "" || v == "4294967295" {
		return ""
	}
	if i, j := strings.LastIndex(v, "<"), strings.LastIndex(v, ">"); i >= 0 && j > i {
		return v[i+1 : j]
	}
	f := strings.Fields(v)
	return f[len(f)-1]
}

func parseLocal(v string, layouts ...string) time.Time {
	for _, l := range layouts {
		if t, err := time.ParseInLocation(l, v, time.Local); err == nil {
			return t
		}
	}
	return time.Time{}
}

// apt and dpkg

// aptDpkgTxs are apt's transactions, those of dpkg run directly (its
// dpkg.log lines outside every apt transaction) and the dpkg lines younger
// than dpkgSettle (pending): apt writes history.log only at its end, so
// they are left for a later scan. apt and dpkg keep a cursor each.
func aptDpkgTxs(now time.Time) (apt, dpkg, pending []pkgTx) {
	hist := readMaybeGz(aptHistoryLog+".1.gz") + "\n\n" + readTail(aptHistoryLog, pkgHistTail)
	apt = parseAptHistory(hist)
	for _, d := range parseDpkgLog(readMaybeGz(dpkgLog+".1") + "\n" + readTail(dpkgLog, pkgHistTail)) {
		if slices.ContainsFunc(apt, func(t pkgTx) bool {
			return !d.At.Before(t.At.Add(-pkgRunSlack)) && !d.At.After(t.End.Add(pkgRunSlack))
		}) {
			continue
		}
		if now.Sub(d.At) < dpkgSettle {
			pending = append(pending, d)
		} else {
			dpkg = append(dpkg, d)
		}
	}
	return apt, dpkg, pending
}

func readMaybeGz(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(p, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return ""
		}
		r = z
	}
	b, _ := io.ReadAll(io.LimitReader(r, pkgHistTail))
	return string(b)
}

var aptActions = []string{"Install", "Upgrade", "Downgrade", "Reinstall", "Remove", "Purge"}

// parseAptHistory reads apt's history.log: blocks from Start-Date to
// End-Date, the user in Requested-By (sudo).
func parseAptHistory(s string) []pkgTx {
	var txs []pkgTx
	var t pkgTx
	var acts []string
	for l := range strings.SplitSeq(s, "\n") {
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		switch {
		case k == "Start-Date":
			t, acts = pkgTx{Tool: "apt", At: parseAptDate(v)}, nil
		case k == "Requested-By": // "malte (1000)"
			t.User, _, _ = strings.Cut(strings.TrimSpace(v), " ")
		case slices.Contains(aptActions, k):
			acts = addAction(acts, k)
			for p := range strings.SplitSeq(v, "), ") {
				name, _, _ := strings.Cut(strings.TrimSpace(p), " ")
				name, _, _ = strings.Cut(name, ":")
				if name != "" {
					t.Pkgs = append(t.Pkgs, name)
				}
			}
		case k == "End-Date":
			t.End = parseAptDate(v)
			t.Action = strings.Join(acts, ",")
			if !t.At.IsZero() && len(t.Pkgs) > 0 {
				txs = append(txs, t)
			}
			t = pkgTx{}
		}
	}
	return txs
}

func parseAptDate(v string) time.Time {
	return parseLocal(strings.Join(strings.Fields(v), " "), "2006-01-02 15:04:05")
}

// parseDpkgLog groups dpkg.log's install, upgrade, remove and purge lines
// less than a minute apart into transactions.
func parseDpkgLog(s string) []pkgTx {
	var txs []pkgTx
	var acts []string
	var last time.Time
	for l := range strings.SplitSeq(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || !slices.Contains([]string{"install", "upgrade", "remove", "purge"}, f[2]) {
			continue
		}
		at := parseLocal(f[0]+" "+f[1], "2006-01-02 15:04:05")
		if at.IsZero() {
			continue
		}
		if len(txs) == 0 || at.Sub(last) > time.Minute {
			txs = append(txs, pkgTx{Tool: "dpkg", At: at})
			acts = nil
		}
		t := &txs[len(txs)-1]
		name, _, _ := strings.Cut(f[3], ":")
		acts = addAction(acts, f[2])
		t.Action = strings.Join(acts, ",")
		t.Pkgs = append(t.Pkgs, name)
		last = at
	}
	return txs
}

// pacman

var pacmanLine = regexp.MustCompile(`^\[([^\]]+)\] \[(\w+)\] (.*)$`)

// parsePacmanLog reads the completed transactions of pacman.log.
func parsePacmanLog(s string) []pkgTx {
	var txs []pkgTx
	var cur *pkgTx
	var acts []string
	for l := range strings.SplitSeq(s, "\n") {
		m := pacmanLine.FindStringSubmatch(l)
		if m == nil || m[2] != "ALPM" {
			continue
		}
		msg := m[3]
		switch {
		case msg == "transaction started":
			at := parseLocal(m[1], "2006-01-02T15:04:05-0700", "2006-01-02 15:04")
			cur, acts = &pkgTx{Tool: "pacman", At: at}, nil
		case cur == nil:
		case msg == "transaction completed":
			cur.Action = strings.Join(acts, ",")
			if !cur.At.IsZero() && len(cur.Pkgs) > 0 {
				txs = append(txs, *cur)
			}
			cur = nil
		case msg == "transaction failed" || msg == "transaction interrupted":
			cur = nil
		default: // "installed htop (3.3.0-1)", "upgraded linux (6.1 -> 6.2)"
			f := strings.Fields(msg)
			if len(f) >= 2 && pastTense[f[0]] != "" {
				acts = addAction(acts, pastTense[f[0]])
				cur.Pkgs = append(cur.Pkgs, f[1])
			}
		}
	}
	return txs
}

// zypper

// parseZyppHistory reads /var/log/zypp/history ("date|type|..."): a
// command record or a gap over a minute starts a new transaction.
func parseZyppHistory(s string) []pkgTx {
	var txs []pkgTx
	var acts []string
	var last time.Time
	user, fresh := "", true
	for l := range strings.SplitSeq(s, "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "|")
		if len(f) < 3 {
			continue
		}
		at := parseLocal(f[0], "2006-01-02 15:04:05")
		if at.IsZero() {
			continue
		}
		switch typ := strings.TrimSpace(f[1]); typ {
		case "command": // date|command|root@host|'zypper' 'in' 'x'|
			user, _, _ = strings.Cut(f[2], "@")
			fresh = true
		case "install", "remove":
			if fresh || at.Sub(last) > time.Minute {
				txs = append(txs, pkgTx{Tool: "zypper", At: at, User: user})
				acts, fresh = nil, false
			}
			t := &txs[len(txs)-1]
			acts = addAction(acts, typ)
			t.Action = strings.Join(acts, ",")
			t.Pkgs = append(t.Pkgs, f[2])
			last = at
		}
	}
	return txs
}

// xbps (socklog: "2024-05-01_10:00:01.12345 user.notice: xbps-install:
// Installed `htop-3.3.0_1' successfully (rootdir: /).", svlogd -tt is UTC)

var xbpsLine = regexp.MustCompile("^(\\S+) .*xbps-(?:install|remove|reconfigure)(?:\\[\\d+\\])?: (\\w+) `([^']+)'")

func parseXbpsSocklog(s string) []pkgTx {
	var txs []pkgTx
	var acts []string
	var last time.Time
	for l := range strings.SplitSeq(s, "\n") {
		m := xbpsLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		ts, _, _ := strings.Cut(m[1], ".")
		at, err := time.Parse("2006-01-02_15:04:05", ts)
		if err != nil {
			at = parseLocal(ts, "2006-01-02T15:04:05")
		}
		act := strings.ToLower(m[2])
		if at.IsZero() || pastTense[act] == "" {
			continue
		}
		if len(txs) == 0 || at.Sub(last) > time.Minute {
			txs = append(txs, pkgTx{Tool: "xbps", At: at})
			acts = nil
		}
		t := &txs[len(txs)-1]
		acts = addAction(acts, pastTense[act])
		t.Action = strings.Join(acts, ",")
		t.Pkgs = append(t.Pkgs, m[3])
		last = at
	}
	return txs
}

// sudo attribution

// sudoEntry is one sudo command from the journal.
type sudoEntry struct {
	At   time.Time
	User string
	Cmd  string // base name of the program
}

var sudoJournalLine = regexp.MustCompile(`^(\S+) \S+ sudo\[\d+\]:\s+(\S+) : .*COMMAND=(\S+)`)

// sudoLog reads the journal's sudo lines from shortly before the oldest
// transaction, when one has no user. _UID=0 and _COMM=sudo are set by
// journald, so lines a user forged with logger -t sudo stay out.
func sudoLog(txs []pkgTx) []sudoEntry {
	var oldest time.Time
	for _, t := range txs {
		if (t.User == "" || t.User == "root") && (oldest.IsZero() || t.At.Before(oldest)) {
			oldest = t.At
		}
	}
	if oldest.IsZero() {
		return nil
	}
	out, err := pkgHistCmd("journalctl", "-q", "--no-pager", "-o", "short-iso", "_UID=0", "_COMM=sudo", "SYSLOG_IDENTIFIER=sudo",
		"--since=@"+strconv.FormatInt(oldest.Add(-time.Hour).Unix(), 10))
	if err != nil {
		return nil
	}
	return parseSudoLog(out)
}

func parseSudoLog(s string) []sudoEntry {
	var out []sudoEntry
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		m := sudoJournalLine.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		at, err := time.Parse("2006-01-02T15:04:05-0700", m[1])
		if err != nil {
			if at, err = time.Parse(time.RFC3339, m[1]); err != nil {
				continue
			}
		}
		out = append(out, sudoEntry{At: at, User: m[2], Cmd: path.Base(m[3])})
	}
	return out
}

// sudoTools are the programs that start a transaction of each tool.
var sudoTools = map[string][]string{
	"dnf": {"dnf", "dnf5", "dnf-3", "yum"}, "apt": {"apt", "apt-get", "aptitude"}, "dpkg": {"dpkg", "apt", "apt-get", "gdebi"},
	"pacman": {"pacman", "yay", "paru"}, "zypper": {"zypper", "rpm"}, "xbps": {"xbps-install", "xbps-remove"},
	"rpm": {"rpm", "dnf", "dnf5", "yum", "zypper"}, "rpm-ostree": {"rpm-ostree"},
}

// sudoUser is the user of the latest sudo call of the tool up to 30
// minutes before the transaction.
func sudoUser(log []sudoEntry, t pkgTx) string {
	return sudoUserSince(log, t, t.At.Add(-30*time.Minute))
}

// sudoUserSince is sudoUser for the calls from from on.
func sudoUserSince(log []sudoEntry, t pkgTx, from time.Time) string {
	user := ""
	var at time.Time
	for _, e := range log {
		if !slices.Contains(sudoTools[t.Tool], e.Cmd) || e.At.After(t.At.Add(pkgRunSlack)) || e.At.Before(from) || e.At.Before(at) {
			continue
		}
		user, at = e.User, e.At
	}
	return user
}
