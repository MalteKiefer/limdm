package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/maltekiefer/limdm/internal/api"
)

// Log sources: the journal through journalctl, containers through the
// docker or podman CLI (the same tools the workload inventory uses), files
// by inode and offset. Each read is bounded in time and output.

// capBuffer keeps the first max bytes written to it.
type capBuffer struct {
	bytes.Buffer
	max int
}

func (b *capBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// runLogCmd runs a tool and returns at most max bytes of its output; it
// stops the tool once that much is read (the caller uses complete lines).
var runLogCmd = func(name string, args []string, max int) (stdout, stderr []byte, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = 5 * time.Second
	errb := &capBuffer{max: max}
	cmd.Stderr = errb
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	out, _ := io.ReadAll(io.LimitReader(pipe, int64(max)))
	full := len(out) >= max
	if full {
		cancel()
	}
	werr := cmd.Wait()
	if werr != nil && !full {
		return out, errb.Bytes(), fmt.Errorf("%s: %w: %s", name, werr, lastLines(errb.String(), 2))
	}
	return out, errb.Bytes(), nil
}

// ---- journald ----

// readJournal reads the entries after cursor (at least priority prio,
// only the given units when any). Without a cursor it returns the cursor of
// the newest entry: collection starts now, not with the whole journal.
func readJournal(cursor string, units []string, prio int) ([]api.LogLine, string, error) {
	if cursor == "" {
		out, _, err := runLogCmd("journalctl", []string{"-o", "json", "-n", "1", "--no-pager"}, 1<<20)
		if err != nil {
			return nil, "", err
		}
		_, cur := parseJournal(out)
		return nil, cur, nil
	}
	// --all: without it journalctl prints fields over 4096 bytes as null and
	// the line would ship empty; the fields are limited to those read
	args := []string{"-o", "json", "--all", "--output-fields=" + strings.Join(append([]string{"MESSAGE", "PRIORITY", "_SYSTEMD_UNIT", "_HOSTNAME"}, journalFields...), ","),
		"--no-pager", "--after-cursor=" + cursor, "-p", strconv.Itoa(prio)}
	for _, u := range units {
		args = append(args, "-u", u)
	}
	out, _, err := runLogCmd("journalctl", args, journalReadMax)
	if err != nil {
		return nil, "", err // collect restarts at the end when the cursor was rejected
	}
	lines, cur := parseJournal(out)
	if cur == "" && len(out) >= journalReadMax {
		return skipHugeEntry(args)
	}
	if cur == "" {
		cur = cursor
	}
	return lines, cur, nil
}

// journalReadMax bounds one journal read.
const journalReadMax = 8 << 20

// skipHugeEntry handles a first entry that alone does not fit the read
// window (journald takes native entries of many MiB from any local user):
// without this the cursor would never move again. It reads the entry once
// more without MESSAGE and without --all, so every field is short, and
// ships a stub line in its place.
func skipHugeEntry(args []string) ([]api.LogLine, string, error) {
	small := make([]string, 0, len(args))
	for _, a := range args {
		switch {
		case a == "--all":
		case strings.HasPrefix(a, "--output-fields="):
			small = append(small, "--output-fields="+strings.Join(append([]string{"PRIORITY", "_SYSTEMD_UNIT", "_HOSTNAME"}, journalFields...), ","))
		default:
			small = append(small, a)
		}
	}
	out, _, err := runLogCmd("journalctl", small, 1<<20)
	if err != nil {
		return nil, "", err
	}
	lines, cur := parseJournal(out)
	if len(lines) == 0 {
		return nil, "", fmt.Errorf("journal entry over %d bytes, its cursor cannot be read", journalReadMax)
	}
	l := lines[0]
	l.Message = fmt.Sprintf("limdm: journal entry over %d bytes skipped (uid %s, comm %s)", journalReadMax, cmpOr(l.Fields["_UID"], "?"), cmpOr(l.Fields["_COMM"], "?"))
	l.Priority = min(l.Priority, 4)
	_ = cur
	return []api.LogLine{l}, l.Cursor, nil
}

// journalFields are the journal fields kept with a line.
// _UID, _EXE and _SYSTEMD_USER_UNIT are set by journald and tell lines a
// user forged with logger -t from the lines of the real service.
var journalFields = []string{"SYSLOG_IDENTIFIER", "_PID", "_COMM", "_TRANSPORT", "CONTAINER_NAME", "_UID", "_EXE", "_SYSTEMD_USER_UNIT"}

// parseJournal reads journalctl -o json output: complete lines only, at
// most logPassMax, and the cursor of the last one read.
func parseJournal(out []byte) ([]api.LogLine, string) {
	var lines []api.LogLine
	cursor := ""
	for len(out) > 0 && len(lines) < logPassMax {
		i := bytes.IndexByte(out, '\n')
		if i < 0 {
			break // cut off by the output limit
		}
		raw := out[:i]
		out = out[i+1:]
		var e map[string]json.RawMessage
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		str := func(k string) string {
			var s string
			if json.Unmarshal(e[k], &s) == nil {
				return s
			}
			var b []byte // binary values come as an array of byte values
			var nums []int
			if json.Unmarshal(e[k], &nums) == nil {
				for _, n := range nums {
					b = append(b, byte(n)) //nolint:gosec // journal byte values, 0 to 255
				}
			}
			return strings.ToValidUTF8(string(b), "?")
		}
		cur := str("__CURSOR")
		if cur == "" {
			continue
		}
		cursor = cur
		us, _ := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64)
		p, err := strconv.Atoi(str("PRIORITY"))
		if err != nil || p < 0 || p > 7 {
			p = 6
		}
		l := api.LogLine{Time: time.UnixMicro(us).UTC(), Source: api.LogSourceJournald, Unit: cmpOr(str("_SYSTEMD_UNIT"), str("SYSLOG_IDENTIFIER")),
			Priority: p, Host: str("_HOSTNAME"), Message: str("MESSAGE"), Cursor: cur, Fields: map[string]string{}}
		for _, f := range journalFields {
			if v := str(f); v != "" {
				l.Fields[f] = truncate(v, 256)
			}
		}
		lines = append(lines, l)
	}
	return lines, cursor
}

// guessPriority reads a level from the text of a container or file line;
// def when it names none.
func guessPriority(msg string, def int) int {
	head := strings.ToLower(truncate(msg, 120))
	for _, k := range []struct {
		word string
		p    int
	}{{"panic", 2}, {"fatal", 2}, {"crit", 2}, {"error", 3}, {"err ", 3}, {"warn", 4}} {
		if strings.Contains(head, k.word) {
			return min(k.p, def)
		}
	}
	return def
}

// ---- containers ----

// logToolPresent reports whether docker or podman can be asked.
var logToolPresent = func(kind string) bool { return workloadPresent(kind) }

// logContainer is a running container as the log filter sees it.
type logContainer struct {
	ID, Name, Image, Project string
	Labels                   map[string]string
}

func listContainers(kind string) ([]logContainer, error) {
	ids, _, err := runLogCmd(kind, []string{"ps", "--quiet", "--no-trunc"}, 1<<20)
	if err != nil {
		return nil, err
	}
	list := slices.DeleteFunc(strings.Fields(string(ids)), func(id string) bool { return !api.ValidWorkloadID(kind, id) })
	if len(list) == 0 {
		return nil, nil
	}
	out, _, err := runLogCmd(kind, append([]string{"container", "inspect"}, list...), 16<<20)
	if err != nil {
		return nil, err
	}
	var raw []ociInspect
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, err
	}
	var cs []logContainer
	for _, r := range raw {
		l := r.Config.Labels
		cs = append(cs, logContainer{ID: r.ID, Name: strings.TrimPrefix(r.Name, "/"), Image: cmpOr(r.ImageName, r.Config.Image), Labels: l,
			Project: cmpOr(l["com.docker.compose.project"], l["io.podman.compose.project"])})
	}
	return cs, nil
}

// wanted applies the container filters of the declaration.
func wantedContainer(cfg api.Logging, ct logContainer) bool {
	if matchAny(cfg.ExcludeContainers, ct.Name) {
		return false
	}
	if len(cfg.ContainerNames) == 0 && len(cfg.ContainerLabels) == 0 && len(cfg.ComposeProjects) == 0 {
		return true
	}
	if matchAny(cfg.ContainerNames, ct.Name) || ct.Project != "" && matchAny(cfg.ComposeProjects, ct.Project) {
		return true
	}
	return slices.ContainsFunc(cfg.ContainerLabels, func(kv string) bool {
		k, v, _ := strings.Cut(kv, "=")
		got, ok := ct.Labels[k]
		return ok && got == v
	})
}

func (c *logCollector) collectContainers() {
	if c.st.Containers == nil {
		c.st.Containers = map[string]time.Time{}
	}
	seen := map[string]bool{}
	for _, kind := range []string{"docker", "podman"} {
		if !logToolPresent(kind) {
			continue
		}
		list, err := listContainers(kind)
		if err != nil {
			for k := range c.st.Containers { // keep the cursors through a failed listing
				seen[k] = true
			}
			continue
		}
		for _, ct := range list {
			if !wantedContainer(c.cfg, ct) {
				continue
			}
			key := kind + ":" + ct.ID
			seen[key] = true
			since, ok := c.st.Containers[key]
			if !ok {
				c.st.Containers[key] = c.now().UTC() // new: from now on
				continue
			}
			lines, last, err := containerLogs(kind, ct, since)
			if err == nil && c.add(lines) == nil && last.After(since) {
				c.st.Containers[key] = last
			}
		}
	}
	for k := range c.st.Containers {
		if !seen[k] {
			delete(c.st.Containers, k)
		}
	}
}

// containerLogs reads the lines of a container after since: standard
// output as info, standard error as notice (raised by keywords), sorted by
// time and cut at logPassMax.
func containerLogs(kind string, ct logContainer, since time.Time) ([]api.LogLine, time.Time, error) {
	stdout, stderr, err := runLogCmd(kind, []string{"logs", "--timestamps", "--since", since.Format(time.RFC3339Nano), ct.ID}, 4<<20)
	if err != nil {
		return nil, since, err
	}
	short := ct.ID[:min(12, len(ct.ID))]
	fields := map[string]string{"container_id": short}
	if ct.Image != "" {
		fields["image"] = truncate(ct.Image, 256)
	}
	if ct.Project != "" {
		fields["compose_project"] = ct.Project
	}
	var lines []api.LogLine
	for _, s := range []struct {
		out  []byte
		prio int
	}{{stdout, 6}, {stderr, 5}} {
		for _, raw := range strings.Split(string(s.out), "\n") {
			ts, msg, ok := strings.Cut(strings.TrimRight(raw, "\r"), " ")
			t, err := time.Parse(time.RFC3339Nano, ts)
			if !ok || err != nil || !t.After(since) {
				continue
			}
			h := fnv.New64a()
			h.Write([]byte(msg))
			f := make(map[string]string, len(fields))
			for k, v := range fields {
				f[k] = v
			}
			lines = append(lines, api.LogLine{Time: t.UTC(), Source: api.LogSourceContainer, Unit: ct.Name, Priority: guessPriority(msg, s.prio),
				Message: strings.ToValidUTF8(msg, "?"), Fields: f, Cursor: fmt.Sprintf("%s:%s:%d:%x", kind, short, t.UnixNano(), h.Sum64())})
		}
	}
	slices.SortStableFunc(lines, func(a, b api.LogLine) int { return a.Time.Compare(b.Time) })
	if len(lines) > logPassMax {
		lines = lines[:logPassMax]
	}
	last := since
	if len(lines) > 0 {
		last = lines[len(lines)-1].Time
	}
	return lines, last, nil
}

// ---- files ----

// The agent reads files as root, so a file source must not reach other
// files: the path and its real location (symbolic links of the directories
// resolved) must be below an allowed root (api.LogFileAllowed), the file is
// opened without following a link in its last component, it must be the
// same file as the real path names, and neither the file nor its directory
// may be writable by group or others unless root owns it, so an
// unprivileged user cannot swap in a link or another file.

// logPathAllowed is api.LogFileAllowed (tests allow their own directory).
var logPathAllowed = api.LogFileAllowed

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// safeOwner: not writable by group or others, unless root owns it.
func safeOwner(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || fi.Mode().Perm()&0o022 == 0)
}

// openLogFile opens a declared log file read only after the checks above.
func openLogFile(p string, roots []string) (*os.File, os.FileInfo, error) {
	if !logPathAllowed(p, roots) {
		return nil, nil, fmt.Errorf("%s: not an allowed log file location", p)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		return nil, nil, err
	}
	real := filepath.Join(dir, filepath.Base(p))
	if !logPathAllowed(real, roots) {
		return nil, nil, fmt.Errorf("%s: resolves to %s, outside the allowed log locations", p, real)
	}
	// the directory is pinned without following any link: a directory of
	// the path swapped for a link after the checks fails instead of
	// leading the read elsewhere
	d, err := openDirNoFollow(dir, false)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", dir, err)
	}
	defer d.Close()
	dfi, err := d.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !safeOwner(dfi) {
		return nil, nil, fmt.Errorf("%s: writable by group or others and not owned by root", dir)
	}
	f, err := openAtNoFollow(d, filepath.Base(real), unix.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", real, err) // a link as last component
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || !safeOwner(fi)) {
		err = fmt.Errorf("%s: not a regular file, or writable by group or others and not owned by root", real)
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// logPatternMax bounds the files one pattern or directory source reads.
const logPatternMax = 200

// rotatedLog matches rotated or compressed copies (syslog.1, x.log.2.gz,
// x-20261127, x.log.xz): a pattern or directory reads the live files only,
// the rotation of a live file is followed through its ".1" copy.
var rotatedLog = regexp.MustCompile(`(\.[0-9]+|[-_.][0-9]{8}|\.(gz|xz|bz2|zst|zip|lz4))(\.(gz|xz|bz2|zst))?$`)

// logFiles expands the file sources: plain paths as they are, patterns and
// directories ("dir/" is "dir/*") to their current matches, without rotated
// copies, at most logPatternMax per source. Every match passes openLogFile.
func (c *logCollector) logFiles() []string {
	var out []string
	socklog := c.cfg.Journald && socklogHost()
	if socklog {
		out = append(out, socklogFiles...)
	}
	for _, f := range c.cfg.Files {
		p, ok := api.LogFilePattern(f, c.cfg.Roots)
		if !api.LogFileWild(p) {
			out = append(out, f) // a plain path: openLogFile checks it
			continue
		}
		if !ok {
			continue
		}
		matches, err := filepath.Glob(p)
		if err != nil {
			continue
		}
		n := 0
		for _, m := range matches {
			if n == logPatternMax {
				break
			}
			if rotatedLog.MatchString(filepath.Base(m)) {
				continue
			}
			if c.cfg.Journald && !socklog && journalCopy(m) {
				continue // a copy of journal lines: shipped once (named explicitly, it ships)
			}
			if fi, err := os.Lstat(m); err != nil || !fi.Mode().IsRegular() {
				continue // directories, links and devices are never read
			}
			out = append(out, m)
			n++
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (c *logCollector) collectFiles() {
	if c.st.Files == nil {
		c.st.Files = map[string]fileCursor{}
	}
	files := c.logFiles()
	for p := range c.st.Files {
		if !slices.Contains(files, p) {
			delete(c.st.Files, p)
		}
	}
	for _, p := range files {
		c.collectFile(p)
	}
}

func (c *logCollector) collectFile(p string) {
	f, fi, err := openLogFile(p, c.cfg.Roots)
	if err != nil {
		return
	}
	defer f.Close()
	ino := inode(fi)
	cur, ok := c.st.Files[p]
	if !ok {
		c.st.Files[p] = fileCursor{ino, fi.Size()} // new: from the current end on
		return
	}
	if cur.Inode != ino {
		// rotated: read the rest of the old file when it was renamed to .1
		// (svlogd: to @<tai64n>.s)
		if old, ofi, err := openLogFile(rotatedName(p), c.cfg.Roots); err == nil {
			if inode(ofi) == cur.Inode {
				if lines, _, err := readFileFrom(old, p, cur, true); err == nil {
					_ = c.add(lines)
				}
			}
			old.Close()
		}
		cur = fileCursor{Inode: ino}
	} else if fi.Size() < cur.Offset {
		cur.Offset = 0 // truncated in place (copytruncate)
	}
	lines, off, err := readFileFrom(f, p, cur, false)
	if err == nil && c.add(lines) == nil {
		c.st.Files[p] = fileCursor{ino, off}
	}
}

// socklogFiles are the socklog-void logs on runit (Void Linux), read as the
// journald source there: everything holds all but auth and authpriv,
// secure holds those. svlogd rotates them itself.
var socklogFiles = []string{"/var/log/socklog/everything/current", "/var/log/socklog/secure/current"}

// socklogHost: the journald source reads socklogFiles, no journal.
var socklogHost = runit

// rotatedName is where the rotation of p went: p.1, or for an svlogd
// current the newest @<tai64n>.s (or .u) beside it.
func rotatedName(p string) string {
	if filepath.Base(p) != "current" {
		return p + ".1"
	}
	old, _ := filepath.Glob(filepath.Join(filepath.Dir(p), "@*.[su]"))
	if len(old) == 0 {
		return p + ".1"
	}
	slices.Sort(old) // tai64n sorts by time
	return old[len(old)-1]
}

// readChunk bounds what one readFileFrom call reads.
var readChunk int64 = 4 << 20

// readFileFrom reads complete lines of an opened file from offset (at most
// 4 MiB and logPassMax lines); with final the last line counts without a
// newline.
func readFileFrom(f *os.File, unit string, cur fileCursor, final bool) ([]api.LogLine, int64, error) {
	if _, err := f.Seek(cur.Offset, io.SeekStart); err != nil {
		return nil, cur.Offset, err
	}
	b, err := io.ReadAll(io.LimitReader(f, readChunk))
	if err != nil {
		return nil, cur.Offset, err
	}
	// a full chunk without any newline is one overlong line: shipped as is
	// (the collector truncates it), else the file would stall on it
	overlong := int64(len(b)) == readChunk && bytes.IndexByte(b, '\n') < 0
	var lines []api.LogLine
	off, now := cur.Offset, time.Now().UTC()
	for len(b) > 0 && len(lines) < logPassMax {
		i := bytes.IndexByte(b, '\n')
		if i < 0 && !final && !overlong {
			break // the writer is not done with this line
		}
		if i < 0 {
			i = len(b)
		}
		msg := strings.TrimRight(string(b[:i]), "\r")
		if msg != "" {
			lines = append(lines, api.LogLine{Time: lineTime(msg, now), Source: api.LogSourceFile, Unit: unit, Priority: guessPriority(msg, 6),
				Message: strings.ToValidUTF8(msg, "?"), Cursor: fmt.Sprintf("%d:%d", cur.Inode, off)})
		}
		off += int64(min(i+1, len(b)))
		b = b[min(i+1, len(b)):]
	}
	return lines, off, nil
}

// lineTime reads the event time a file line starts with: ISO 8601 with or
// without zone (dnf, dpkg, zypper, most daemons), pacman's [ISO 8601] or
// the syslog form "Dec  1 06:08:45" (local time, the year guessed), the
// ctime form "Tue Dec  1 06:08:45 2026" or auditd's msg=audit(epoch). Lines
// without one, or with one more than a day ahead, get now, the read time.
func lineTime(msg string, now time.Time) time.Time {
	s := strings.TrimPrefix(msg, "[")
	if len(s) >= 19 && s[4] == '-' && s[7] == '-' && (s[10] == 'T' || s[10] == ' ') {
		end := 19
		for end < len(s) && strings.IndexByte("0123456789.:+-Z", s[end]) >= 0 {
			end++
		}
		v := s[:10] + "T" + s[11:end]
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700"} {
			if t, err := time.Parse(layout, v); err == nil {
				return plausible(t, now)
			}
		}
		if t, err := time.ParseInLocation("2006-01-02T15:04:05.999999999", v, time.Local); err == nil {
			return plausible(t, now)
		}
		return now
	}
	// auditd: type=AVC msg=audit(1796130602.250:4): epoch seconds
	if i := strings.Index(s, " msg=audit("); strings.HasPrefix(s, "type=") && i > 0 && i < 64 {
		sec, _, ok := strings.Cut(s[i+len(" msg=audit("):], ":")
		whole, frac, _ := strings.Cut(sec, ".")
		if n, err := strconv.ParseInt(whole, 10, 64); ok && err == nil {
			f, _ := strconv.Atoi((frac + "000")[:3])
			return plausible(time.Unix(n, int64(f)*int64(time.Millisecond)), now)
		}
		return now
	}
	// the ctime form "Tue Dec  1 14:24:42 2026" (Snapper and others)
	if len(s) >= 24 {
		if t, err := time.ParseInLocation(time.ANSIC, s[:24], time.Local); err == nil {
			return plausible(t, now)
		}
	}
	if len(s) >= 15 {
		if t, err := time.ParseInLocation(time.Stamp, s[:15], time.Local); err == nil {
			t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.Local)
			if t.After(now.Add(24 * time.Hour)) { // December lines read in January
				t = t.AddDate(-1, 0, 0)
			}
			return plausible(t, now)
		}
	}
	return now
}

// plausible keeps a parsed time unless it lies more than a day ahead.
func plausible(t, now time.Time) time.Time {
	if t.After(now.Add(24 * time.Hour)) {
		return now
	}
	return t.UTC()
}

// journalCopies are the files of /var/log that rsyslog or syslog-ng fill
// from the journal (Debian and Ubuntu, Fedora and RHEL, openSUSE) and sudo
// writes besides its journal lines. With journald shipped a pattern skips
// them: every line would ship two or three times, and the file copy loses
// the _UID that tells a user's logger -t sshd from the real sshd.
var journalCopies = []string{"sudo.log", "auth.log", "kern.log", "syslog", "user.log", "ufw.log", "daemon.log", "mail.log", "cron.log",
	"messages", "secure", "maillog", "cron", "debug", "mail.err", "mail.warn", "mail.info", "lpr.log", "spooler", "firewalld"}

func journalCopy(p string) bool {
	return filepath.Dir(p) == "/var/log" && slices.Contains(journalCopies, filepath.Base(p))
}
