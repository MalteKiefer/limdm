package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"filippo.io/age"
	"github.com/jackc/pgx/v5"
)

// Backups (https://docs.limdm.com/operations/backup/). One run writes one archive: a tar with the
// database (a COPY export from one consistent snapshot), the CA directory
// (keys.json, the audit key files, certificates and the file keys) and the
// local package store, closed by manifest.json and its signature by the
// command key. The tar is compressed and encrypted with age to X25519
// recipients whose private keys never touch the server. LIMDM_SESSION_KEY
// is not in the archive: the manifest names it only by an identifier, it
// is kept separately (operations.md).

const (
	backupFormat   = 1
	backupSuffix   = ".lbk"
	manifestName   = "manifest.json"
	manifestSig    = "manifest.sig"
	manifestDomain = "limdm backup manifest v1\n"
)

// tables a backup leaves out: the instance registry and the record of
// applied schemas are rebuilt by every server start.
var backupSkip = []string{"server_instances", "schema_applied"}

// BackupConfig is the backup setup (settings key "backup").
type BackupConfig struct {
	Recipients []string         `json:"recipients"`          // age public keys: X25519 (age1...) or hybrid post quantum (age1pq1...)
	TimeZone   string           `json:"time_zone,omitempty"` // IANA name; empty: server local time
	Targets    []StoreTarget    `json:"targets"`
	Schedules  []BackupSchedule `json:"schedules"`
	// Keep is the retention of archives outside a schedule: manual runs,
	// runs after key rotations and before upgrades.
	Keep KeepRule `json:"keep"`

	// the single daily schedule of the first version; backupConfig turns it
	// into a schedule named daily
	Enabled bool `json:"enabled,omitempty"`
	Hour    int  `json:"hour,omitempty"`
	Daily   int  `json:"daily,omitempty"`
	Weekly  int  `json:"weekly,omitempty"`
	Monthly int  `json:"monthly,omitempty"`
}

func defaultBackupConfig() BackupConfig {
	return BackupConfig{Keep: KeepRule{Last: 3, Daily: 7, Weekly: 4, Monthly: 12}}
}

// location is the schedule time zone.
func (c BackupConfig) location() *time.Location {
	if loc, err := time.LoadLocation(c.TimeZone); err == nil && c.TimeZone != "" {
		return loc
	}
	return time.Local
}

func (c BackupConfig) validate() error {
	if c.TimeZone != "" {
		if _, err := time.LoadLocation(c.TimeZone); err != nil || c.TimeZone == "Local" {
			return fmt.Errorf("time zone %q: an IANA name such as Europe/Berlin, or empty for the server time", c.TimeZone)
		}
	}
	if len(c.Recipients) > 10 || len(c.Targets) > 10 || len(c.Schedules) > 20 {
		return errors.New("at most 10 recipients, 10 targets and 20 schedules")
	}
	if _, err := parseRecipients(c.Recipients); err != nil {
		return err
	}
	if err := c.Keep.validate(); err != nil {
		return fmt.Errorf("archives outside a schedule: %w", err)
	}
	names := map[string]bool{}
	for _, t := range c.Targets {
		if err := t.validate(); err != nil {
			return err
		}
		if names[t.Name] {
			return fmt.Errorf("target %q exists twice", t.Name)
		}
		names[t.Name] = true
	}
	scheds := map[string]bool{}
	active := false
	for _, sc := range c.Schedules {
		if err := sc.validate(c.Targets); err != nil {
			return fmt.Errorf("schedule %s: %w", sc.Name, err)
		}
		if scheds[sc.Name] {
			return fmt.Errorf("schedule %q exists twice", sc.Name)
		}
		scheds[sc.Name] = true
		active = active || !sc.Paused
	}
	if active && len(c.Recipients) == 0 {
		return errors.New("active schedules need at least one recipient")
	}
	return nil
}

// parseRecipients reads age public keys: X25519 (age1...) or hybrid post
// quantum ML-KEM-768 + X25519 (age1pq1..., age-keygen -pq). Archives are
// kept for years, so hybrid keys protect them against later quantum
// attacks (BSI TR-02102-1). age refuses to mix both kinds in one file: a
// classic recipient would undo the hybrid protection.
func parseRecipients(list []string) ([]age.Recipient, error) {
	var out []age.Recipient
	pq := 0
	for _, r := range list {
		r = strings.TrimSpace(r)
		var rec age.Recipient
		var err error
		if strings.HasPrefix(r, "age1pq1") {
			rec, err = age.ParseHybridRecipient(r)
			pq++
		} else {
			rec, err = age.ParseX25519Recipient(r)
		}
		if err != nil {
			return nil, fmt.Errorf("recipient %q: an age public key (age1... or age1pq1...): %w", truncate(r, 20), err)
		}
		out = append(out, rec)
	}
	if pq > 0 && pq < len(out) {
		return nil, errors.New("recipients: use only post quantum keys (age1pq1...) or only classic keys (age1...); age cannot mix them")
	}
	return out, nil
}

func (s *Server) backupConfig(ctx context.Context, q querier) (BackupConfig, error) {
	c := defaultBackupConfig()
	var raw []byte
	err := q.QueryRow(ctx, `SELECT value FROM settings WHERE key='backup'`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		c.Recipients = recipientPin()
		return c, nil
	}
	if err != nil {
		return c, err
	}
	// a saved keep replaces the default as a whole: its zero rules are
	// left out of the document (omitempty) and must not fall back
	var probe struct {
		Keep json.RawMessage `json:"keep"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.Keep != nil {
		c.Keep = KeepRule{}
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	if c.Schedules == nil && (c.Enabled || c.Daily > 0) { // the first version's daily run
		var targets []string
		for _, t := range c.Targets {
			targets = append(targets, t.Name)
		}
		c.Schedules = []BackupSchedule{{Name: "daily", Paused: !c.Enabled || len(targets) == 0, Kind: "weekly", Days: []int{0, 1, 2, 3, 4, 5, 6},
			Times: []string{fmt.Sprintf("%02d:00", c.Hour)}, Targets: targets, Keep: KeepRule{Daily: max(c.Daily, 1), Weekly: c.Weekly, Monthly: c.Monthly}}}
	}
	c.Enabled, c.Hour, c.Daily, c.Weekly, c.Monthly = false, 0, 0, 0, 0
	if pin := recipientPin(); len(pin) > 0 {
		c.Recipients = pin
	}
	return c, nil
}

// recipientPin is LIMDM_BACKUP_RECIPIENTS from server.env: age public keys
// separated by commas or spaces. When set, archives are encrypted to
// exactly these, and the console and the API cannot change them.
func recipientPin() []string {
	return strings.FieldsFunc(os.Getenv("LIMDM_BACKUP_RECIPIENTS"), func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
}

// outboundScope names what the pause holds back, in the CLI and audit texts.
const outboundScope = "backups to targets, log archive uploads and pruning, notifications and webhooks, reports, syslog forwarding and S3 package store writes"

// pauseOutbound pauses the outbound jobs (outboundScope) in q, the restore
// transaction or the database: a restored copy must not act as production
// until a global admin resumes them (ResumeOutbound).
func pauseOutbound(ctx context.Context, q execer, reason string) error {
	_, err := q.Exec(ctx, `INSERT INTO restore_state(one, backup_name, backup_at, restored_at, window_until, outbound_paused, paused_reason, paused_at)
		VALUES (true, '', now(), now(), now(), true, $1, now())
		ON CONFLICT (one) DO UPDATE SET outbound_paused=true, paused_reason=EXCLUDED.paused_reason, paused_at=now()`, reason)
	return err
}

// PauseOutbound pauses the outbound jobs on a database that no restore
// paused: a point in time copy or an HA drill host, before its first
// start (limdm-server backup pause). Audited; it reports whether they ran.
func (s *Server) PauseOutbound(ctx context.Context, actor, reason string) (bool, error) {
	paused := false
	err := s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		var already bool
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT outbound_paused FROM restore_state), false)`).Scan(&already); err != nil || already {
			return "", "", "", "", err
		}
		if err := pauseOutbound(ctx, tx, reason); err != nil {
			return "", "", "", "", err
		}
		// an older binary on the copy would ignore the pause (H-2)
		if err := guardOldBinaries(ctx, tx); err != nil {
			return "", "", "", "", err
		}
		paused = true
		return actor, "backup.pause_outbound", "", outboundScope + " paused: " + reason, nil
	})
	return paused, err
}

func init() { auditActions["backup.pause_outbound"] = "Outbound jobs paused" }

// outboundState is GET /api/v1/backup/state.
type outboundState struct {
	Paused   bool       `json:"outbound_paused"`
	Reason   string     `json:"paused_reason"`
	PausedAt *time.Time `json:"paused_at"`
}

func (s *Server) outboundState(ctx context.Context) (outboundState, error) {
	var st outboundState
	err := s.db.QueryRow(ctx, `SELECT outbound_paused, paused_reason, paused_at FROM restore_state`).Scan(&st.Paused, &st.Reason, &st.PausedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return st, err
}

// backupManifest describes an archive. It lists every other entry with its
// SHA-256 and is signed with the command key (manifest.sig).
type backupManifest struct {
	Format     int       `json:"format"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	Reason     string    `json:"reason"`
	Server     string    `json:"server_version"`
	SchemaHash string    `json:"schema_hash"`
	// Database is the format of db/: COPY text, one file per table, in
	// restore order (referenced tables first).
	Database  string            `json:"database"`
	Tables    []backupTable     `json:"tables"`
	Sequences map[string]int64  `json:"sequences"`
	Files     map[string]string `json:"files"` // archive path -> SHA-256 (hex)
	// Keys is keys.json: the active and retiring key generation of every
	// kind, so the archive is restored with the matching key files.
	Keys       map[string]keyState `json:"keys"`
	CommandKey string              `json:"command_key"` // Ed25519 public key (hex) that signed this manifest
	DeviceCA   string              `json:"device_ca"`   // fingerprint of the active device CA
	// SessionKeyID identifies the LIMDM_SESSION_KEY the sealed values in the
	// database need. The key itself is never in the archive.
	SessionKeyID string `json:"session_key_id"`
	// SessionKeyIDs names every session key configured at backup time:
	// during a reseal some rows are still sealed with the old one
	SessionKeyIDs []string  `json:"session_key_ids,omitempty"`
	AuditHead     auditHead `json:"audit_head"`
}

type backupTable struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
}

type auditHead struct {
	ID   int64  `json:"id"`
	Hash string `json:"hash"`
}

// sessionKeyID derives a public identifier of a session key.
func sessionKeyID(key []byte) string {
	id, _ := hkdf.Key(sha256.New, key, nil, "limdm backup session key id v1", 8)
	return hex.EncodeToString(id)
}

// backupResult is one finished run.
type backupResult struct {
	Name    string
	Size    int64
	SHA256  string
	Targets []string // targets that hold the archive
	Failed  []string // targets that did not take it
	Errors  []string // per target failures
	// KeysHash identifies the key generations in the archive (keysHash)
	KeysHash, SessionKeyID, CommandKey string
}

var hostToken = regexp.MustCompile(`[^a-z0-9.-]+`)

// backupPrefix is limdm-<public host>-, the start of this server's
// archive names.
func (s *Server) backupPrefix() string {
	host := "server"
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Hostname() != "" {
		host = hostToken.ReplaceAllString(strings.ToLower(u.Hostname()), "-")
	}
	return "limdm-" + host + "-"
}

// ownArchive tells this server's archives from those of another server
// sharing the target (limdm-a- is also the start of limdm-a-b-).
func (s *Server) ownArchive(name string) bool {
	rest, ok := strings.CutPrefix(name, s.backupPrefix())
	return ok && backupStampRe.MatchString(rest)
}

var backupStampRe = regexp.MustCompile(`^\d{8}T\d{6}Z(-|\.lbk$)`)

// backupName is limdm-<public host>-<UTC time>[-<schedule>].lbk.
func (s *Server) backupName(at time.Time, schedule string) string {
	name := s.backupPrefix() + at.UTC().Format("20060102T150405Z")
	if schedule != "" {
		name += "-" + schedule
	}
	return name + backupSuffix
}

var backupNameRe = regexp.MustCompile(`^limdm-[a-z0-9.-]+-(\d{8}T\d{6}Z)(?:-([a-z0-9_]{1,32}))?\.lbk$`)

// backupTime reads the time and the schedule from an archive name.
func backupTime(name string) (time.Time, bool) {
	t, _, ok := parseBackupName(name)
	return t, ok
}

func parseBackupName(name string) (time.Time, string, bool) {
	m := backupNameRe.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, "", false
	}
	t, err := time.Parse("20060102T150405Z", m[1])
	return t, m[2], err == nil
}

// backupRunLimit ends a run, lock wait included, that has not finished.
var backupRunLimit = 6 * time.Hour

// errBackupRunning: another run holds the backup lock. It is no failure:
// nothing is recorded and nobody is notified.
var errBackupRunning = &userError{http.StatusConflict, "A backup is already running; wait for it to finish."}

// runBackup creates an archive, stores it on every target, prunes old
// archives (GFS), and records and audits the run. A failure notifies.
// schedule names the schedule whose targets get the archive; "" sends it
// to every target (manual, key rotation, upgrade). A run before an
// upgrade waits for a running one instead of failing the upgrade.
func (s *Server) runBackup(ctx context.Context, actor, reason, schedule string) (backupResult, error) {
	// a target that trickles bytes below the stall limit or a snapshot that
	// waits on a lock must not hold the lock and the schedule loop forever
	ctx, cancel := context.WithTimeout(ctx, backupRunLimit)
	defer cancel()
	wait := 5 * time.Second
	if reason == "upgrade" {
		wait = time.Hour
	}
	unlock, err := clusterLock(ctx, s.db, lockBackup, wait)
	if errors.Is(err, errLockBusy) {
		return backupResult{}, errBackupRunning
	} else if err != nil {
		return backupResult{}, err
	}
	defer unlock()
	return s.runBackupLocked(ctx, actor, reason, schedule, 0)
}

// runBackupLocked is runBackup for a caller holding lockBackup. id is the
// row startBackup inserted, 0 to insert it here.
func (s *Server) runBackupLocked(ctx context.Context, actor, reason, schedule string, id int64) (backupResult, error) {
	var res backupResult
	plan, err := s.backupPlan(ctx, schedule)
	if errors.Is(err, errOutboundPaused) && id == 0 { // waits for the resume, no failure
		return res, err
	}
	now := time.Now()
	res.Name = s.backupName(now, schedule)
	if id == 0 {
		var rowErr error
		if id, rowErr = s.startRow(ctx, res.Name, actor, reason, schedule); rowErr != nil {
			return res, rowErr
		}
	} else if _, rowErr := s.db.Exec(ctx, `UPDATE backups SET name=$2 WHERE id=$1`, id, res.Name); rowErr != nil {
		return res, rowErr
	}
	if err == nil {
		res, err = s.backupOnce(ctx, res.Name, reason, now, plan)
	}
	status, detail := "ok", fmt.Sprintf("%s reason=%q size=%d sha256=%s targets=%v", res.Name, reason, res.Size, res.SHA256, res.Targets)
	if err != nil {
		status, detail = "failed", fmt.Sprintf("%s reason=%q: %v", res.Name, reason, err)
	}
	targets := res.Targets
	if targets == nil {
		targets = []string{} // NULL violates backups.targets NOT NULL and loses the failed run
	}
	// recorded also when the run was cancelled or timed out
	fctx := context.WithoutCancel(ctx)
	if _, dbErr := s.db.Exec(fctx, `UPDATE backups SET size=$2, sha256=$3, targets=$4, status=$5, error=$6, keys_hash=$7, finished_at=now(),
		session_key_id=$8, command_key=$9 WHERE id=$1`, id, res.Size, res.SHA256, targets, status, errText(err), res.KeysHash, res.SessionKeyID, res.CommandKey); dbErr != nil {
		s.log.Error("record backup", "err", dbErr)
	}
	action := "backup.create"
	if err != nil {
		action = "backup.fail"
	}
	if aErr := s.auditAction(fctx, actor, action, res.Name, detail, func(pgx.Tx) error { return nil }); aErr != nil {
		s.log.Error("audit backup", "err", aErr)
	}
	if err != nil {
		s.log.Error("backup failed", "err", err)
		backupFailures.Add(1)
		s.notify(notice{Type: "backup.failed", Severity: "critical", Title: "Backup failed",
			Text: "The backup run failed: (" + reason + ") " + truncate(err.Error(), 500), URL: s.cfg.PublicURL + "/settings/backup"})
		// targets that took the new archive are still pruned, or they fill
		// up while another target is down; failed targets are left alone
		if len(res.Targets) > 0 {
			if pErr := s.pruneBackups(ctx, actor, res.Failed); pErr != nil {
				s.log.Error("prune backups", "err", pErr)
			}
		}
		return res, err
	}
	if pErr := s.pruneBackups(ctx, actor, nil); pErr != nil {
		s.log.Error("prune backups", "err", pErr)
	}
	return res, nil
}

// startRow records a run as running at its start. Rows still running from
// an earlier process are failed first: the caller holds lockBackup, so no
// other run is going on.
func (s *Server) startRow(ctx context.Context, name, actor, reason, schedule string) (int64, error) {
	if err := s.failStaleRuns(ctx); err != nil {
		return 0, err
	}
	var id int64
	err := s.db.QueryRow(ctx, `INSERT INTO backups(name, reason, actor, status, server_version, started_at, schedule)
		VALUES ($1,$2,$3,'running',$4, now(), $5) RETURNING id`, name, reason, actor, Version, schedule).Scan(&id)
	return id, err
}

// failStaleRuns fails rows still running; the caller holds lockBackup.
func (s *Server) failStaleRuns(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `UPDATE backups SET status='failed', error='interrupted: the server stopped during the run', finished_at=now()
		WHERE status='running'`)
	return err
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return truncate(err.Error(), 2000)
}

// backupRun is what a run needs: the recipients and the targets.
type backupRun struct {
	recipients []age.Recipient
	targets    []StoreTarget
}

// errBackupSetup: a run without recipient or target.
var errBackupSetup = &userError{http.StatusUnprocessableEntity, "Configure at least one age recipient and one target first (Settings, Backup)."}

// backupPlan checks that a run can start: outbound jobs not paused after
// a restore, recipients and targets configured.
func (s *Server) backupPlan(ctx context.Context, schedule string) (backupRun, error) {
	var p backupRun
	if s.outboundPaused(ctx) {
		return p, errOutboundPaused
	}
	cfg, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return p, err
	}
	if p.recipients, err = parseRecipients(cfg.Recipients); err != nil {
		return p, err
	}
	p.targets = cfg.Targets
	if schedule != "" {
		i := slices.IndexFunc(cfg.Schedules, func(sc BackupSchedule) bool { return sc.Name == schedule })
		if i < 0 {
			return p, fmt.Errorf("no schedule %q", schedule)
		}
		p.targets = slices.DeleteFunc(slices.Clone(p.targets), func(t StoreTarget) bool { return !slices.Contains(cfg.Schedules[i].Targets, t.Name) })
	}
	if len(p.recipients) == 0 || len(p.targets) == 0 {
		return p, errBackupSetup
	}
	return p, nil
}

func (s *Server) backupOnce(ctx context.Context, name, reason string, now time.Time, p backupRun) (backupResult, error) {
	res := backupResult{Name: name, SessionKeyID: sessionKeyID(s.cfg.SessionKey), CommandKey: pubHex(s.cmdKey)}
	f, err := os.CreateTemp("", "limdm-backup-*"+backupSuffix)
	if err != nil {
		return res, fmt.Errorf("temporary file (set TMPDIR to a writable directory): %w", err)
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	n, keys, err := s.writeArchiveKeys(ctx, io.MultiWriter(f, h), p.recipients, res.Name, reason, now)
	if err = errors.Join(err, f.Close()); err != nil {
		return res, err
	}
	res.Size, res.SHA256, res.KeysHash = n, hex.EncodeToString(h.Sum(nil)), keys
	for _, t := range p.targets {
		st, err := s.openStore(t)
		if err == nil {
			err = st.Put(ctx, res.Name, f.Name())
		}
		if err != nil {
			res.Errors = append(res.Errors, t.Name+": "+err.Error())
			res.Failed = append(res.Failed, t.Name)
			continue
		}
		res.Targets = append(res.Targets, t.Name)
	}
	if len(res.Errors) > 0 {
		return res, errors.New(strings.Join(res.Errors, "; "))
	}
	return res, nil
}

// countWriter counts the bytes written through it.
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// writeArchive writes the encrypted archive to w and returns its size.
func (s *Server) writeArchive(ctx context.Context, w io.Writer, recipients []age.Recipient, name, reason string, at time.Time) (int64, error) {
	n, _, err := s.writeArchiveKeys(ctx, w, recipients, name, reason, at)
	return n, err
}

// writeArchiveKeys is writeArchive that also returns the keys hash of
// what the archive holds (backupKeysHash in the snapshot).
func (s *Server) writeArchiveKeys(ctx context.Context, w io.Writer, recipients []age.Recipient, name, reason string, at time.Time) (int64, string, error) {
	cw := &countWriter{w: w}
	enc, err := age.Encrypt(cw, recipients...)
	if err != nil {
		return 0, "", err
	}
	gz := gzip.NewWriter(enc)
	tw := tar.NewWriter(gz)
	m := backupManifest{Format: backupFormat, Name: name, CreatedAt: at.UTC(), Reason: reason, Server: Version, SchemaHash: schemaHash(),
		Database: "copy-text-v1", Files: map[string]string{}, Sequences: map[string]int64{}, CommandKey: pubHex(s.cmdKey),
		SessionKeyID: sessionKeyID(s.cfg.SessionKey), SessionKeyIDs: s.sessionKeyIDs()}
	if s.ca != nil {
		m.DeviceCA = s.tlsCA().Fingerprint()
	}
	snap, err := s.backupSnapshot(ctx)
	if err != nil {
		return 0, "", err
	}
	defer snap.tx.Rollback(context.WithoutCancel(ctx))
	m.Keys = snap.keys
	if err := exportDatabase(ctx, snap.tx, tw, &m); err != nil {
		return 0, "", fmt.Errorf("database: %w", err)
	}
	// the snapshot is not needed for the rest: holding it longer keeps
	// vacuum from cleaning up behind it
	_ = snap.tx.Rollback(ctx)
	for _, f := range snap.ca {
		if err := addReader(tw, &m, "ca/"+f.name, bytes.NewReader(f.data), int64(len(f.data)), f.mod); err != nil {
			return 0, "", fmt.Errorf("CA directory: %w", err)
		}
	}
	if dir := s.localArtifactDir(ctx); dir != "" {
		if err := addDir(tw, &m, "artifacts", dir, ""); err != nil {
			return 0, "", fmt.Errorf("package store: %w", err)
		}
	}
	doc, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return 0, "", err
	}
	sig, err := signEd25519(s.cmdKey, append([]byte(manifestDomain), doc...))
	if err != nil {
		return 0, "", fmt.Errorf("sign manifest: %w", err)
	}
	if err := errors.Join(addBytes(tw, manifestName, doc), addBytes(tw, manifestSig, []byte(hex.EncodeToString(sig)))); err != nil {
		return 0, "", err
	}
	if err := errors.Join(tw.Close(), gz.Close(), enc.Close()); err != nil {
		return 0, "", err
	}
	return cw.n, snap.keysHash, nil
}

func addBytes(tw *tar.Writer, name string, b []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: time.Now()}); err != nil {
		return err
	}
	_, err := tw.Write(b)
	return err
}

// addFile copies a file into the archive and records its hash.
func addFile(tw *tar.Writer, m *backupManifest, name, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	return addReader(tw, m, name, f, st.Size(), st.ModTime())
}

// addReader adds size bytes from r as name and records their hash.
func addReader(tw *tar.Writer, m *backupManifest, name string, r io.Reader, size int64, mod time.Time) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: mod}); err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tw, h), r); err != nil {
		return err
	}
	m.Files[name] = hex.EncodeToString(h.Sum(nil))
	return nil
}

// addDir adds the regular files below dir as prefix/..., without skip and
// without staged files (*.tmp, and .put-* of localStore.Put, which grow
// while they are written). A file removed during the walk (a package
// deleted or an upload renamed into place) is left out.
func addDir(tw *tar.Writer, m *backupManifest, prefix, dir, skip string) error {
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) && p != dir {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip != "" && filepath.Clean(p) == filepath.Clean(skip) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasSuffix(p, ".tmp") || strings.HasPrefix(d.Name(), ".put-") {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if err := addFile(tw, m, prefix+"/"+filepath.ToSlash(rel), p); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// caFile is a file of the CA directory, held in memory: private keys of
// the archive never lie unencrypted in a temporary directory.
type caFile struct {
	name string // slash separated, relative to the CA directory
	data []byte
	mod  time.Time
}

// snapshot is what an archive holds, fixed at one moment.
type snapshot struct {
	tx       pgx.Tx
	ca       []caFile
	keys     map[string]keyState
	keysHash string
}

// backupSnapshot fixes what an archive holds: the files of the CA
// directory (without the release directory), keys.json, the keys hash and
// a read only database snapshot. All are taken under lockStartup, which
// key rotations (RotateKey, FinishKey) hold as well, so the key files,
// keys.json and the rows signed or sealed with those keys belong to the
// same moment. The lock is released before the long export; the snapshot
// and the copy stay.
func (s *Server) backupSnapshot(ctx context.Context) (snapshot, error) {
	var snap snapshot
	unlock, err := clusterLock(ctx, s.db, lockStartup, 2*time.Minute)
	if err != nil {
		return snap, fmt.Errorf("waiting for a key rotation or an instance start: %w", err)
	}
	defer unlock()
	if snap.ca, err = readCADir(s.cfg.CADir, s.cfg.ReleaseDir); err != nil {
		return snap, fmt.Errorf("CA directory: %w", err)
	}
	if snap.keys, err = readKeyStates(s.cfg.CADir); err != nil {
		return snap, err
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return snap, err
	}
	// the snapshot stays open, idle, while each table is compressed and
	// encrypted into the archive; SELECT 1 takes it while the lock is held
	// (SET alone does not)
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0; SELECT 1`); err != nil {
		_ = tx.Rollback(ctx)
		return snap, err
	}
	if snap.keysHash, err = s.backupKeysHash(ctx, tx); err != nil {
		_ = tx.Rollback(ctx)
		return snap, err
	}
	snap.tx = tx
	return snap, nil
}

// keyFileNames are the key files a backup must hold as they are; a
// symlink among them is refused instead of left out silently.
var keyFileNames = []string{keysFile, auditKeysFile, auditKeyedFile, wgKeyFile}

// readCADir reads the regular files below src into memory, without the
// directory skip and without staged files (*.tmp, .put-*). Files are
// opened through os.Root: a symlink swapped in during the walk cannot lead
// outside src.
// ponytail: the CA directory is small (keys, certificates, a few KiB
// each); a directory of many MiB would need a streaming copy.
func readCADir(src, skip string) ([]caFile, error) {
	root, err := os.OpenRoot(src)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	var out []caFile
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && p != "." {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip != "" && filepath.Join(src, p) == filepath.Clean(skip) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 && (slices.Contains(keyFileNames, p) || strings.HasSuffix(p, ".key")) {
			return fmt.Errorf("%s is a symbolic link; the backup needs the file itself", filepath.Join(src, p))
		}
		if !d.Type().IsRegular() || strings.HasSuffix(p, ".tmp") || strings.HasPrefix(d.Name(), ".put-") {
			return nil
		}
		b, err := root.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, caFile{name: p, data: b, mod: info.ModTime()})
		return nil
	})
	return out, err
}

// exportDatabase copies every table from the snapshot tx, in an order
// that loads referenced tables first. A table goes through a temporary
// file (the tar entry needs its size first), encrypted with a key that
// exists only in memory: no table data lies there in plain text.
func exportDatabase(ctx context.Context, tx pgx.Tx, tw *tar.Writer, m *backupManifest) error {
	var err error
	if m.Tables, err = dbTables(ctx, tx); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT sequencename, last_value FROM pg_sequences WHERE schemaname = current_schema() AND last_value IS NOT NULL`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var n string
		var v int64
		if err := rows.Scan(&n, &v); err != nil {
			rows.Close()
			return err
		}
		m.Sequences[n] = v
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var hash []byte
	if err := tx.QueryRow(ctx, `SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&m.AuditHead.ID, &hash); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	m.AuditHead.Hash = hex.EncodeToString(hash)
	tmp, err := os.CreateTemp("", "limdm-table-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	for _, t := range m.Tables {
		key, err := age.GenerateX25519Identity()
		if err != nil {
			return err
		}
		if err := tmp.Truncate(0); err != nil {
			return err
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		enc, err := age.Encrypt(tmp, key.Recipient())
		if err != nil {
			return err
		}
		plain := &countWriter{w: enc}
		sql := `COPY (SELECT ` + columnList(t.Columns) + ` FROM ` + pgx.Identifier{t.Name}.Sanitize() + `) TO STDOUT`
		if _, err := tx.Conn().PgConn().CopyTo(ctx, plain, sql); err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
		if err := enc.Close(); err != nil {
			return err
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		dec, err := age.Decrypt(tmp, key)
		if err != nil {
			return err
		}
		if err := addReader(tw, m, "db/"+t.Name+".tsv", dec, plain.n, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

func columnList(cols []string) string {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = pgx.Identifier{c}.Sanitize()
	}
	return strings.Join(q, ", ")
}

// dbTables lists the tables of the schema with their columns, referenced
// tables before the tables that reference them.
func dbTables(ctx context.Context, q querier) ([]backupTable, error) {
	rows, err := q.Query(ctx, `SELECT c.relname, array_agg(a.attname::text ORDER BY a.attnum)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
		WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') AND NOT c.relispartition
		GROUP BY c.relname ORDER BY c.relname`)
	if err != nil {
		return nil, err
	}
	var all []backupTable
	for rows.Next() {
		var t backupTable
		if err := rows.Scan(&t.Name, &t.Columns); err != nil {
			rows.Close()
			return nil, err
		}
		if !slices.Contains(backupSkip, t.Name) {
			all = append(all, t)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `SELECT a.relname, b.relname FROM pg_constraint k
		JOIN pg_class a ON a.oid = k.conrelid JOIN pg_class b ON b.oid = k.confrelid
		JOIN pg_namespace n ON n.oid = a.relnamespace
		WHERE k.contype = 'f' AND n.nspname = current_schema() AND k.conrelid <> k.confrelid`)
	if err != nil {
		return nil, err
	}
	deps := map[string][]string{}
	for rows.Next() {
		var from, to string
		if err := rows.Scan(&from, &to); err != nil {
			rows.Close()
			return nil, err
		}
		deps[from] = append(deps[from], to)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return orderTables(all, deps)
}

// orderTables sorts tables so every table follows those it references.
// References within one table need no order: COPY checks them at its end.
func orderTables(all []backupTable, deps map[string][]string) ([]backupTable, error) {
	byName := map[string]backupTable{}
	for _, t := range all {
		byName[t.Name] = t
	}
	done := map[string]bool{}
	var out []backupTable
	for len(out) < len(all) {
		progress := false
		for _, t := range all {
			if done[t.Name] {
				continue
			}
			ready := true
			for _, d := range deps[t.Name] {
				if _, known := byName[d]; known && !done[d] {
					ready = false
				}
			}
			if ready {
				done[t.Name], progress = true, true
				out = append(out, t)
			}
		}
		if !progress {
			return nil, errors.New("tables reference each other in a cycle")
		}
	}
	return out, nil
}

// keysHash identifies the key generations: keys.json, the audit key files
// and the WireGuard hub key. A change (rotation, a new hub key) triggers a
// backup.
func (s *Server) keysHash() (string, error) {
	h := sha256.New()
	for _, f := range []string{keysFile, auditKeysFile, auditKeyedFile, wgKeyFile} {
		b, err := os.ReadFile(filepath.Join(s.cfg.CADir, f))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		h.Write([]byte(f + "\x00"))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sessionKeyIDs names every configured session key: during a reseal rows
// are sealed with the old key and the new one, an archive needs both.
func (s *Server) sessionKeyIDs() []string {
	var out []string
	for _, k := range s.sessionKeys() {
		out = append(out, sessionKeyID(k))
	}
	return out
}

// backupKeysHash is keysHash plus the session keys configured and the log
// data keys (log_keys) in q: a session key rotation, its finish or a new
// log data key (a tenant's first archived day, Rotate) changes it and
// triggers a backup, so a retained archive holds the keys its rows need.
func (s *Server) backupKeysHash(ctx context.Context, q querier) (string, error) {
	files, err := s.keysHash()
	if err != nil {
		return "", err
	}
	var logKeys string
	if err := q.QueryRow(ctx, `SELECT coalesce(string_agg(id || ':' || kek_id, ',' ORDER BY id), '') FROM log_keys`).Scan(&logKeys); err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "files\x00%s\x00session\x00%s\x00log_keys\x00%s", files, strings.Join(s.sessionKeyIDs(), ","), logKeys)
	return keysHashV2 + hex.EncodeToString(h.Sum(nil)), nil
}

// keysHashV2 marks backupKeysHash values; a row without it holds the
// format of 0.46 and older, which this one replaces without a backup run.
const keysHashV2 = "v2:"

// pruneBackups deletes archives their retention rule no longer keeps, on
// every target: each schedule's archives by its rule, archives outside a
// schedule (or of a deleted one) by the general rule. An archive under
// Object Lock cannot be deleted before its lock ends; that is logged and
// retried at the next run. Targets in skip (those that just failed to
// take the new archive) are left alone. An archive whose checksum did not
// match neither keeps a slot of the rule nor gets deleted; one that could
// not be read (verifyTransferError) stays in retention.
func (s *Server) pruneBackups(ctx context.Context, actor string, skip []string) error {
	cfg, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return err
	}
	rules := map[string]KeepRule{}
	for _, sc := range cfg.Schedules {
		rules[sc.Name] = sc.Keep
	}
	stored, err := s.storedArchives(ctx)
	if err != nil {
		return err
	}
	loc, now := cfg.location(), time.Now()
	var errs []error
	for _, t := range cfg.Targets {
		if slices.Contains(skip, t.Name) {
			continue
		}
		st, err := s.openStore(t)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		list, err := st.List(ctx, "")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.Name, err))
			continue
		}
		type arch struct {
			name string
			at   time.Time
		}
		groups := map[string][]arch{}
		for _, o := range list {
			// archives of another server on a shared target follow its rules.
			// Only archives this server recorded as stored on this target,
			// with the recorded size, count: an object that merely carries a
			// valid name (an upload cut off, a copy from elsewhere) neither
			// keeps a slot of the rule nor gets deleted.
			if at, sched, ok := parseBackupName(o.Name); ok && s.ownArchive(o.Name) && stored.has(o.Name, t.Name, o.Size) {
				if _, known := rules[sched]; !known {
					sched = ""
				}
				groups[sched] = append(groups[sched], arch{o.Name, at})
			}
		}
		var deleted []string
		for sched, archives := range groups {
			rule, ok := rules[sched]
			if !ok {
				rule = cfg.Keep
			}
			slices.SortFunc(archives, func(a, b arch) int { return b.at.Compare(a.at) })
			times := make([]time.Time, len(archives))
			for i, a := range archives {
				times[i] = a.at
			}
			for i, keep := range keepArchives(times, rule, now, loc) {
				if keep {
					continue
				}
				if err := st.Delete(ctx, archives[i].name); err != nil {
					errs = append(errs, fmt.Errorf("%s: delete %s: %w", t.Name, archives[i].name, err))
					continue
				}
				deleted = append(deleted, archives[i].name)
			}
		}
		if len(deleted) > 0 {
			slices.Sort(deleted)
			if err := s.auditAction(ctx, actor, "backup.prune", t.Name, "deleted "+strings.Join(deleted, ", "), func(tx pgx.Tx) error {
				// targets lists where the archive still is; it is deleted
				// once the last copy is gone
				_, err := tx.Exec(ctx, `UPDATE backups SET targets=array_remove(targets, $2),
					deleted_at=CASE WHEN cardinality(array_remove(targets, $2)) = 0 THEN now() END
					WHERE name = ANY($1) AND deleted_at IS NULL`, deleted, t.Name)
				return err
			}); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		pruneFailures.Add(1)
	}
	return errors.Join(errs...)
}

// archiveRecords are the archives the backups table records: name to size
// and the targets that hold a complete copy.
type archiveRecords map[string]struct {
	size    int64
	targets []string
}

func (r archiveRecords) has(name, target string, size int64) bool {
	a, ok := r[name]
	return ok && a.size == size && slices.Contains(a.targets, target)
}

// verifyTransferError starts the verify_error of a verification that
// could not read the archive (no mismatch, no missing target): the
// archive stays in retention.
const verifyTransferError = "not readable, kept: "

// storedArchives reads the archives that reached at least one target, also
// of runs that failed on another target.
func (s *Server) storedArchives(ctx context.Context) (archiveRecords, error) {
	rows, err := s.db.Query(ctx, `SELECT name, size, targets FROM backups WHERE cardinality(targets) > 0 AND deleted_at IS NULL
		AND (verify_error = '' OR starts_with(verify_error, $1))`, verifyTransferError)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := archiveRecords{}
	for rows.Next() {
		var name string
		var size int64
		var targets []string
		if err := rows.Scan(&name, &size, &targets); err != nil {
			return nil, err
		}
		out[name] = struct {
			size    int64
			targets []string
		}{size, targets}
	}
	return out, rows.Err()
}

// verifyStored downloads an archive from each of its targets and compares
// its SHA-256 with the recorded one. It needs no private key: the content
// check (decryption, manifest, restore) is limdm-server backup verify and
// restore-test. A mismatch is recorded, audited and notified, and returned
// as an error.
func (s *Server) verifyStored(ctx context.Context, id int64, actor string) error {
	var name, want string
	var targets []string
	if err := s.db.QueryRow(ctx, `SELECT name, sha256, targets FROM backups WHERE id=$1 AND status='ok'`, id).Scan(&name, &want, &targets); err != nil {
		return err
	}
	cfg, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return err
	}
	var errs []string
	checked, damaged := 0, false
	for _, t := range cfg.Targets {
		if !slices.Contains(targets, t.Name) {
			continue
		}
		checked++
		err := func() error {
			st, err := s.openStore(t)
			if err != nil {
				return err
			}
			rc, err := st.Get(ctx, name)
			if err != nil {
				return err
			}
			defer rc.Close()
			h := sha256.New()
			if _, err := io.Copy(h, rc); err != nil {
				return err
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				damaged = true
				return fmt.Errorf("checksum %s, expected %s", got[:12], want[:12])
			}
			return nil
		}()
		if err != nil {
			damaged = damaged || errors.Is(err, os.ErrNotExist) // gone from the target, not unreachable
			errs = append(errs, t.Name+": "+err.Error())
		}
	}
	if checked == 0 {
		errs = append(errs, "no configured target holds the archive")
		damaged = true
	}
	verr := strings.Join(errs, "; ")
	if verr != "" && !damaged { // a target down for a while: the archive keeps its retention slot
		verr = verifyTransferError + verr
	}
	action := "backup.verify"
	if verr != "" {
		action = "backup.verify_fail"
		s.notify(notice{Type: "backup.failed", Severity: "critical", Title: "Stored backup damaged or missing",
			Text: name + ": " + truncate(verr, 500), URL: s.cfg.PublicURL + "/settings/backup"})
	}
	if err := s.auditAction(ctx, actor, action, name, firstNonEmpty(verr, "checksum matches on "+strings.Join(targets, ", ")), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE backups SET verified_at=now(), verify_error=$2 WHERE id=$1`, id, verr)
		return err
	}); err != nil {
		return err
	}
	if verr != "" {
		return &userError{http.StatusUnprocessableEntity, name + ": " + verr}
	}
	return nil
}

// backupLoop (leader) runs the daily backup, a backup after every key
// rotation, and a weekly checksum verification of the newest archive.
func (s *Server) backupLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		if err := s.backupTick(ctx, time.Now()); err != nil && ctx.Err() == nil {
			s.log.Error("backup schedule", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) backupTick(ctx context.Context, now time.Time) error {
	// a running row nobody holds the lock for is left from a crash: failed
	// now, not at the next run, which may wait for a resume (the console
	// would keep Back up now disabled)
	if unlock, err := clusterLock(ctx, s.db, lockBackup, 0); err == nil {
		err = s.failStaleRuns(ctx)
		unlock()
		if err != nil {
			return err
		}
	} else if !errors.Is(err, errLockBusy) {
		return err
	}
	cfg, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return err
	}
	loc := cfg.location()
	for _, sc := range cfg.Schedules {
		if sc.Paused {
			continue
		}
		var lastOK, lastTry *time.Time
		if err := s.db.QueryRow(ctx, `SELECT (SELECT max(started_at) FROM backups WHERE schedule=$1 AND status='ok'),
			(SELECT max(started_at) FROM backups WHERE schedule=$1)`, sc.Name).Scan(&lastOK, &lastTry); err != nil {
			return err
		}
		base := sc.Since
		if lastOK != nil && lastOK.After(base) {
			base = *lastOK
		}
		if base.IsZero() {
			base = now.Add(-time.Minute) // created before Since existed: from now on
		}
		due := sc.next(base, loc)
		s.backupOverdue(sc.Name, due, now)
		// a failed run is retried an hour later, not every five minutes
		if due.IsZero() || now.Before(due) || lastTry != nil && !lastTry.Before(due) && now.Sub(*lastTry) < time.Hour {
			continue
		}
		// another run or the pause after a restore is no failure: no log every 5 minutes
		if _, err := s.runBackup(ctx, "system", "schedule "+sc.Name, sc.Name); err != nil && !errors.Is(err, errBackupRunning) && !errors.Is(err, errOutboundPaused) {
			s.log.Error("scheduled backup", "schedule", sc.Name, "err", err)
		}
	}
	var lastKeys *string
	var lastID int64
	if err := s.db.QueryRow(ctx, `SELECT id, keys_hash FROM backups WHERE status='ok' ORDER BY started_at DESC LIMIT 1`).Scan(&lastID, &lastKeys); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	keys, err := s.backupKeysHash(ctx, s.db)
	if err != nil {
		return err
	}
	// the hash of an older release: recorded, no "key rotation" run for a
	// changed format
	if lastKeys != nil && *lastKeys != "" && !strings.HasPrefix(*lastKeys, keysHashV2) {
		if _, err := s.db.Exec(ctx, `UPDATE backups SET keys_hash=$2 WHERE id=$1`, lastID, keys); err != nil {
			return err
		}
		lastKeys = &keys
	}
	if lastKeys != nil && *lastKeys != keys && len(cfg.Recipients) > 0 && len(cfg.Targets) > 0 {
		var lastTry *time.Time
		if err := s.db.QueryRow(ctx, `SELECT max(started_at) FROM backups WHERE reason='key rotation'`).Scan(&lastTry); err != nil {
			return err
		}
		if lastTry == nil || now.Sub(*lastTry) > time.Hour {
			if _, err := s.runBackup(ctx, "system", "key rotation", ""); err != nil && !errors.Is(err, errBackupRunning) && !errors.Is(err, errOutboundPaused) {
				return err
			}
		}
	}
	var id int64
	err = s.db.QueryRow(ctx, `SELECT id FROM backups WHERE status='ok' AND deleted_at IS NULL
		AND (verified_at IS NULL OR verified_at < now() - interval '7 days') AND started_at > now() - interval '2 days'
		AND cardinality(targets) > 0
		ORDER BY started_at DESC LIMIT 1`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.verifyStored(ctx, id, "system")
}

// backupOverdueAfter is how long a schedule's due run may lack success
// before it is announced (once a day).
const backupOverdueAfter = 24 * time.Hour

var overdueNoticed sync.Map // schedule name -> time of the last notice

// backupOverdue announces a schedule whose due run has not succeeded for a
// day: failures that are not recorded as failed runs (a run that never
// starts, a lock held by a hung run) and schedules that never succeeded.
func (s *Server) backupOverdue(schedule string, due, now time.Time) {
	if due.IsZero() || now.Sub(due) < backupOverdueAfter {
		return
	}
	if last, ok := overdueNoticed.Load(schedule); ok && now.Sub(last.(time.Time)) < 24*time.Hour {
		return
	}
	if s.outboundPaused(context.Background()) { // notify would drop it: announce it after the resume
		return
	}
	overdueNoticed.Store(schedule, now)
	s.notify(notice{Type: "backup.failed", Severity: "critical", Title: "Backup overdue",
		Text: "No successful backup since the due run: " + schedule + ", " + due.UTC().Format(time.RFC3339), URL: s.cfg.PublicURL + "/settings/backup"})
}

// backupFailures counts failed runs of this process, pruneFailures failed
// prune passes.
var backupFailures, pruneFailures atomic.Int64

// backupMetrics adds the backup state to /metrics. Timestamps are always
// present, 0 when nothing ever succeeded, so an alert on their age also
// fires for a backup that never worked.
func (s *Server) backupMetrics(ctx context.Context, p *promWriter) error {
	cfg, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return err
	}
	var lastOK, restoreTested *time.Time
	var size int64
	var lastFailed, verifyFailed bool
	if err := s.db.QueryRow(ctx, `SELECT (SELECT max(started_at) FROM backups WHERE status='ok'),
		coalesce((SELECT size FROM backups WHERE status='ok' ORDER BY started_at DESC LIMIT 1), 0),
		coalesce((SELECT status = 'failed' FROM backups WHERE status <> 'running' ORDER BY started_at DESC LIMIT 1), false),
		coalesce((SELECT verify_error <> '' FROM backups WHERE verified_at IS NOT NULL ORDER BY verified_at DESC LIMIT 1), false),
		(SELECT max(restore_tested_at) FROM backups WHERE restore_test_error = '')`).Scan(&lastOK, &size, &lastFailed, &verifyFailed, &restoreTested); err != nil {
		return err
	}
	unix := func(t *time.Time) float64 {
		if t == nil {
			return 0
		}
		return float64(t.Unix())
	}
	flag := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	p.family("limdm_backup_last_success_timestamp_seconds", "gauge", "Start of the last successful backup run, 0 for none.")
	p.sample("limdm_backup_last_success_timestamp_seconds", unix(lastOK))
	p.family("limdm_backup_last_size_bytes", "gauge", "Size of the last successful backup archive.")
	p.sample("limdm_backup_last_size_bytes", float64(size))
	p.family("limdm_backup_last_run_failed", "gauge", "1 when the last backup run failed.")
	p.sample("limdm_backup_last_run_failed", flag(lastFailed))
	p.family("limdm_backup_failures_total", "counter", "Failed backup runs of this instance since its start.")
	p.sample("limdm_backup_failures_total", float64(backupFailures.Load()))
	p.family("limdm_backup_prune_failures_total", "counter", "Retention passes of this instance since its start that could not delete every expired archive.")
	p.sample("limdm_backup_prune_failures_total", float64(pruneFailures.Load()))
	p.family("limdm_backup_last_verify_failed", "gauge", "1 when the last checksum verification of a stored archive failed.")
	p.sample("limdm_backup_last_verify_failed", flag(verifyFailed))
	p.family("limdm_backup_last_restore_test_timestamp_seconds", "gauge", "Time of the last successful restore test, 0 for none.")
	p.sample("limdm_backup_last_restore_test_timestamp_seconds", unix(restoreTested))
	p.family("limdm_backup_outbound_paused", "gauge", "1 while outbound jobs are paused after a restore or limdm-server backup pause: backups to targets, log archive uploads and pruning, notifications, reports, syslog forwarding and S3 package store writes.")
	p.sample("limdm_backup_outbound_paused", flag(s.outboundPaused(ctx)))
	p.family("limdm_backup_schedule_last_success_timestamp_seconds", "gauge", "Start of the last successful run per schedule, 0 for none.")
	for _, sc := range cfg.Schedules {
		var at *time.Time
		if err := s.db.QueryRow(ctx, `SELECT max(started_at) FROM backups WHERE schedule=$1 AND status='ok'`, sc.Name).Scan(&at); err != nil {
			return err
		}
		p.sample("limdm_backup_schedule_last_success_timestamp_seconds", unix(at), "schedule", sc.Name)
	}
	// a target that took the archive of a run, also of a run another target failed
	p.family("limdm_backup_target_last_success_timestamp_seconds", "gauge", "Start of the last run whose archive reached the target, 0 for none.")
	for _, t := range cfg.Targets {
		var at *time.Time
		if err := s.db.QueryRow(ctx, `SELECT max(started_at) FROM backups WHERE $1 = ANY(targets)`, t.Name).Scan(&at); err != nil {
			return err
		}
		p.sample("limdm_backup_target_last_success_timestamp_seconds", unix(at), "target", t.Name)
	}
	return nil
}
