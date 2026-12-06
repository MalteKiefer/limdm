package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Settings, Backup: targets, schedule, recipients and history (global
// admins only). Restores run on the command line (https://docs.limdm.com/operations/backup/).

// backupAdmin: backups hold every key and all data; only global admins see them.
func backupAdmin(sess session) bool { return sess.Role == "admin" && !sess.TenantOnly() }

// saveBackupConfig validates, stores and audits the configuration.
func (s *Server) saveBackupConfig(ctx context.Context, actor string, c BackupConfig, what string) error {
	if err := c.validate(); err != nil {
		return invalid("backup", err)
	}
	doc, _ := json.Marshal(c)
	var scheds []string
	for _, sc := range c.Schedules {
		scheds = append(scheds, fmt.Sprintf("%s(%s paused=%v targets=%v keep=%+v)", sc.Name, sc.describe(), sc.Paused, sc.Targets, sc.Keep))
	}
	return s.auditAction(ctx, actor, "backup.settings", what, fmt.Sprintf("recipients=%v time_zone=%q keep=%+v targets=%v schedules=%v",
		recipientFingerprints(c.Recipients), c.TimeZone, c.Keep, targetDescriptions(c.Targets), scheds), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('backup', $1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, string(doc))
		return err
	})
}

// recipientFingerprints names recipients in audit entries and approvals:
// the start of the key and a SHA-256 prefix (hybrid keys are 2 KB long).
func recipientFingerprints(list []string) []string {
	out := []string{}
	for _, r := range list {
		r = strings.TrimSpace(r)
		sum := sha256.Sum256([]byte(r))
		out = append(out, truncate(r, 12)+"#"+hex.EncodeToString(sum[:8]))
	}
	return out
}

// targetDescriptions names where each target writes: kind, endpoint or
// host, bucket, prefix or directory, the account and the object lock.
func targetDescriptions(list []StoreTarget) []string {
	out := []string{}
	for _, t := range list {
		var where []string
		for _, v := range []string{t.Endpoint, t.Region, t.Bucket, t.Prefix, t.Dir} {
			if v != "" {
				where = append(where, v)
			}
		}
		if t.PathStyle {
			where = append(where, "path_style")
		}
		if t.Host != "" {
			where = append(where, fmt.Sprintf("%s@%s:%d", t.User, t.Host, t.Port))
		} else if t.User != "" { // WebDAV: the account the password belongs to
			where = append(where, "user="+t.User)
		}
		if t.AccessKey != "" {
			where = append(where, "access_key="+t.AccessKey)
		}
		if t.LockMode != "" {
			where = append(where, fmt.Sprintf("lock=%s/%dd", t.LockMode, t.LockDays))
		}
		out = append(out, t.Name+"("+t.Kind+" "+strings.Join(where, " ")+")")
	}
	return out
}

// backupDestinations lists who can open the archives and where they go:
// one line per recipient and per target with its credentials (as a hash of
// the sealed values). A line that is new after a change is a new
// recipient, a new target or a changed destination or credential.
func backupDestinations(c BackupConfig) []string {
	out := []string{}
	for _, r := range recipientFingerprints(c.Recipients) {
		out = append(out, "recipient "+r)
	}
	for i, d := range targetDescriptions(c.Targets) {
		t := c.Targets[i]
		cred := ""
		if t.SecretEnc != "" || t.KeyEnc != "" || t.HostKey != "" {
			sum := sha256.Sum256([]byte(t.SecretEnc + "\x00" + t.KeyEnc + "\x00" + t.HostKey))
			cred = " credentials#" + hex.EncodeToString(sum[:4])
		}
		out = append(out, "target "+d+cred)
	}
	return out
}

// backupApproval is the payload of a backup.config request: the whole
// configuration to store (secrets sealed), what changed, and the
// configuration it was made against.
type backupApproval struct {
	Config  BackupConfig `json:"config"`
	What    string       `json:"what"`
	Changes []string     `json:"changes"`
	Base    string       `json:"base"`
}

// backupHash identifies a state of the backup configuration.
func backupHash(c BackupConfig) string {
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var errBackupAdmin = &userError{http.StatusForbidden, "backups are managed by global administrators"}

// changeBackup loads the backup configuration, lets fn change it and
// stores it (audited as what). The console forms and the admin API call
// the functions below, which all go through here. A new recipient or a
// new or changed target decides who can read every key of the
// installation: with four eyes on it waits for another global admin
// (backup.config request), and storing it alerts every channel.
func (s *Server) changeBackup(ctx context.Context, sess session, what string, fn func(c *BackupConfig) error) error {
	if !backupAdmin(sess) {
		return errBackupAdmin
	}
	// held from reading to storing: two changes at once (two admins, two
	// instances) must not overwrite each other
	unlock, err := clusterLock(ctx, s.db, lockSettings, 30*time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	c, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return err
	}
	base, before, had := backupHash(c), backupDestinations(c), backupSafeguards(c)
	if err := fn(&c); err != nil {
		return err
	}
	after := backupDestinations(c)
	var added, removed []string
	for _, d := range after {
		if !slices.Contains(before, d) {
			added = append(added, d)
		}
	}
	for _, d := range before {
		if !slices.Contains(after, d) {
			removed = append(removed, "removed "+d)
		}
	}
	// the approver and the alert see what goes too; losing the last
	// schedule, off-site or locked target alerts without an addition
	var lost []string
	for _, g := range had {
		if !slices.Contains(backupSafeguards(c), g) {
			lost = append(lost, "no "+g+" left")
		}
	}
	changes := slices.Concat(added, removed, lost)
	if len(added) > 0 {
		if err := c.validate(); err != nil {
			return invalid("backup", err)
		}
		if rt := s.rt.Load(); rt != nil && rt.set.FourEyes {
			id, err := s.requestApproval(ctx, sess, "backup.config", "backup", backupApproval{Config: c, What: what, Changes: changes, Base: base}, "")
			if err != nil {
				return err
			}
			return approvalPending(id)
		}
	}
	if err := s.saveBackupConfig(ctx, sess.Email, c, what); err != nil {
		return err
	}
	if len(added) > 0 || len(lost) > 0 {
		s.alertBackupChange(sess.Email, "", changes)
	}
	return nil
}

// backupSafeguards names what keeps backups going and safe: an active
// schedule, an off-site target, a locked target.
func backupSafeguards(c BackupConfig) []string {
	var out []string
	if slices.ContainsFunc(c.Schedules, func(sc BackupSchedule) bool { return !sc.Paused }) {
		out = append(out, "active schedule")
	}
	if slices.ContainsFunc(c.Targets, func(t StoreTarget) bool { return t.Kind != "local" }) {
		out = append(out, "off-site target")
	}
	if slices.ContainsFunc(c.Targets, func(t StoreTarget) bool { return t.LockMode != "" }) {
		out = append(out, "locked target")
	}
	return out
}

// applyBackupApproval stores an approved backup.config request, audited
// for the requester, if the configuration did not change since.
func (s *Server) applyBackupApproval(ctx context.Context, sess session, a approval) error {
	if !backupAdmin(sess) {
		return errBackupAdmin
	}
	var p backupApproval
	if err := json.Unmarshal(a.Payload, &p); err != nil {
		return err
	}
	unlock, err := clusterLock(ctx, s.db, lockSettings, 30*time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return err
	}
	if backupHash(cur) != p.Base {
		return &userError{http.StatusConflict, "The backup configuration changed since this request; approving it would undo those changes. Reject it and file it again."}
	}
	if pin := recipientPin(); len(pin) > 0 {
		p.Config.Recipients = pin
	}
	if err := s.saveBackupConfig(ctx, a.RequestedBy, p.Config, fmt.Sprintf("%s (approval #%d by %s)", p.What, a.ID, sess.Email)); err != nil {
		return err
	}
	s.alertBackupChange(a.RequestedBy, sess.Email, p.Changes)
	return nil
}

// alertBackupChange tells every channel that recipients or targets
// changed: whoever controls them can read every key of the installation.
func (s *Server) alertBackupChange(actor, approver string, changes []string) {
	if len(changes) == 0 {
		return
	}
	by := actor
	if approver != "" {
		by += ", approved by " + approver
	}
	s.notify(notice{Type: "backup.config", Severity: "critical", Title: "Backup recipients or targets changed",
		Text: "Check the change in the audit log: " + by + ": " + truncate(strings.Join(changes, "; "), 1500), URL: s.cfg.PublicURL + "/settings/backup"})
}

// errRecipientsPinned: LIMDM_BACKUP_RECIPIENTS fixes the recipients.
var errRecipientsPinned = &userError{http.StatusConflict, "The backup recipients are pinned in server.env (LIMDM_BACKUP_RECIPIENTS); change them there."}

// saveBackupGeneral stores recipients, time zone and the retention of
// archives outside a schedule.
func (s *Server) saveBackupGeneral(ctx context.Context, sess session, recipients []string, tz string, keep KeepRule) error {
	if pin := recipientPin(); len(pin) > 0 {
		var got []string
		for _, r := range recipients {
			if r = strings.TrimSpace(r); r != "" {
				got = append(got, r)
			}
		}
		if !slices.Equal(got, pin) {
			return errRecipientsPinned
		}
	}
	return s.changeBackup(ctx, sess, "general", func(c *BackupConfig) error {
		c.Recipients, c.TimeZone, c.Keep = recipients, strings.TrimSpace(tz), keep
		return nil
	})
}

// targetInput is a target as a form or the API sends it, with new secrets
// in plain text (empty: keep the stored ones).
type targetInput struct {
	StoreTarget
	Secret     string `json:"secret,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
}

// target normalizes in; empty secret fields keep the stored ones as long
// as the target still points at the same server (a stored secret is never
// sent to a host it was not entered for).
func (s *Server) target(in targetInput, prev *StoreTarget) (StoreTarget, error) {
	t := in.StoreTarget
	t.Name = strings.ToLower(strings.TrimSpace(t.Name))
	t.Dir, t.Region, t.Bucket = strings.TrimSpace(t.Dir), strings.TrimSpace(t.Region), strings.TrimSpace(t.Bucket)
	t.Endpoint, t.Prefix = strings.TrimRight(strings.TrimSpace(t.Endpoint), "/"), strings.Trim(strings.TrimSpace(t.Prefix), "/")
	t.AccessKey, t.Host, t.User, t.HostKey = strings.TrimSpace(t.AccessKey), strings.TrimSpace(t.Host), strings.TrimSpace(t.User), strings.TrimSpace(t.HostKey)
	t.SecretEnc, t.KeyEnc = "", "" // never taken from the request
	if t.LockMode == "" {
		t.LockDays = 0
	}
	// the user and the pinned host key belong to the identity too: a
	// password must not reach another account or an unpinned host
	same := prev != nil && prev.Kind == t.Kind && prev.Endpoint == t.Endpoint && prev.Region == t.Region && prev.Host == t.Host && prev.Port == t.Port &&
		prev.User == t.User && prev.HostKey == t.HostKey
	if same {
		t.SecretEnc, t.KeyEnc = prev.SecretEnc, prev.KeyEnc
	}
	var err error
	if in.Secret != "" {
		if t.SecretEnc, err = s.sealField("store."+t.Name+".secret", in.Secret); err != nil {
			return t, err
		}
	}
	if v := strings.TrimSpace(in.PrivateKey); v != "" {
		if t.KeyEnc, err = s.sealField("store."+t.Name+".key", v+"\n"); err != nil {
			return t, err
		}
	}
	// the stored secret was dropped with the old connection: saving without
	// one would only fail at the next run
	if prev != nil && !same && (prev.SecretEnc != "" || prev.KeyEnc != "") && t.SecretEnc == "" && t.KeyEnc == "" {
		return t, &fieldError{"secret", "The connection changed: enter the secret or private key again."}
	}
	if err := t.validate(); err != nil {
		return t, invalid("target", err)
	}
	if t.Kind == "local" {
		if err := s.localTargetProblem(t.Dir); err != nil {
			return t, invalid("dir", err)
		}
	}
	return t, nil
}

// saveTarget adds or replaces a backup target.
func (s *Server) saveTarget(ctx context.Context, sess session, in targetInput) error {
	name := strings.ToLower(strings.TrimSpace(in.Name))
	return s.changeBackup(ctx, sess, "target "+name, func(c *BackupConfig) error {
		i := slices.IndexFunc(c.Targets, func(t StoreTarget) bool { return t.Name == name })
		var prev *StoreTarget
		if i >= 0 {
			prev = &c.Targets[i]
		}
		t, err := s.target(in, prev)
		if err != nil {
			return err
		}
		if i >= 0 {
			c.Targets[i] = t
		} else {
			c.Targets = append(c.Targets, t)
		}
		return nil
	})
}

var errNoTarget = &userError{http.StatusNotFound, "backup target not found"}

// testTarget writes, reads and deletes a test object on a target.
func (s *Server) testTarget(ctx context.Context, sess session, name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !backupAdmin(sess) {
		return "", errBackupAdmin
	}
	if s.outboundPaused(ctx) { // a test object on a locked production bucket stays for its lock time
		return "", errPausedRun
	}
	c, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(c.Targets, func(t StoreTarget) bool { return t.Name == name })
	if i < 0 {
		return "", errNoTarget
	}
	tctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	st, err := s.openStore(c.Targets[i])
	note := ""
	if err == nil {
		note, err = testStore(tctx, st)
	}
	if err != nil {
		return "", &userError{http.StatusUnprocessableEntity, name + ": " + err.Error()}
	}
	return note, nil
}

// deleteTarget removes a target no schedule and no log archive uses; its
// archives stay.
func (s *Server) deleteTarget(ctx context.Context, sess session, name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	return s.changeBackup(ctx, sess, "target "+name+" removed", func(c *BackupConfig) error {
		i := slices.IndexFunc(c.Targets, func(t StoreTarget) bool { return t.Name == name })
		if i < 0 {
			return errNoTarget
		}
		for _, sc := range c.Schedules {
			if slices.Contains(sc.Targets, name) {
				return &userError{http.StatusConflict, "Schedule " + sc.Name + " still uses this target; change the schedule first."}
			}
		}
		if rt := s.rt.Load(); rt != nil && rt.set.Logs.ArchiveTarget == name {
			return &userError{http.StatusConflict, "The log archive (Settings, Logs) still uses this target; change it first."}
		}
		var archived bool
		if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM log_archives WHERE target=$1)`, name).Scan(&archived); err != nil {
			return err
		}
		if archived {
			return &userError{http.StatusConflict, "Archived log days are stored on this target; they could no longer be restored or pruned."}
		}
		c.Targets = slices.Delete(c.Targets, i, i+1)
		return nil
	})
}

var errStateUnavailable = &userError{http.StatusServiceUnavailable, "The database did not answer; try again in a moment."}

var errPausedRun = &userError{http.StatusConflict, "Outbound jobs are paused after a restore; resume them in the console banner or with limdm-server backup resume first."}

// startBackup runs a backup in the background (all targets, or those of
// a schedule) and returns the id of its history row. What would stop it
// at once is answered now: outbound jobs paused after a restore (409),
// no recipient or target (422), another run going on (409).
func (s *Server) startBackup(ctx context.Context, sess session, schedule string) (int64, error) {
	if !backupAdmin(sess) {
		return 0, errBackupAdmin
	}
	// outboundPaused reads a database error as paused: answered as such here
	if _, _, err := restoreFlags(ctx, s.db); err != nil {
		s.log.Error("restore state", "err", err)
		return 0, errStateUnavailable
	}
	if _, err := s.backupPlan(ctx, schedule); errors.Is(err, errOutboundPaused) {
		return 0, errPausedRun
	} else if err != nil {
		return 0, err
	}
	reason := "manual"
	if schedule != "" {
		reason = "manual, schedule " + schedule
	}
	unlock, err := clusterLock(ctx, s.db, lockBackup, 0)
	if errors.Is(err, errLockBusy) {
		return 0, errBackupRunning
	} else if err != nil {
		return 0, err
	}
	id, err := s.startRow(ctx, s.backupName(time.Now(), schedule), sess.Email, reason, schedule)
	if err != nil {
		unlock()
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backupRunLimit)
	go func() { // minutes for large databases: the history shows the result
		defer unlock()
		defer cancel()
		_, _ = s.runBackupLocked(ctx, sess.Email, reason, schedule, id)
	}()
	return id, nil
}

// saveSchedule creates or replaces a backup schedule.
func (s *Server) saveSchedule(ctx context.Context, sess session, sc BackupSchedule) error {
	sc.Name = strings.ToLower(strings.TrimSpace(sc.Name))
	sc.Cron = strings.Join(strings.Fields(sc.Cron), " ")
	sc.Since = time.Now().UTC()
	return s.changeBackup(ctx, sess, "schedule "+sc.Name, func(c *BackupConfig) error {
		if i := slices.IndexFunc(c.Schedules, func(x BackupSchedule) bool { return x.Name == sc.Name }); i >= 0 {
			if !c.Schedules[i].Since.IsZero() {
				sc.Since = c.Schedules[i].Since // an edit does not run missed slots of the old timing again
			}
			c.Schedules[i] = sc
		} else {
			c.Schedules = append(c.Schedules, sc)
		}
		return nil
	})
}

var noSchedule = &userError{http.StatusNotFound, "backup schedule not found"}

// runSchedule starts a run of a schedule now (startBackup).
func (s *Server) runSchedule(ctx context.Context, sess session, name string) (int64, error) {
	if !backupAdmin(sess) {
		return 0, errBackupAdmin
	}
	c, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return 0, err
	}
	if !slices.ContainsFunc(c.Schedules, func(x BackupSchedule) bool { return x.Name == name }) {
		return 0, noSchedule
	}
	return s.startBackup(ctx, sess, name)
}

// scheduleOp runs, pauses, resumes or deletes a schedule.
func (s *Server) scheduleOp(ctx context.Context, sess session, name, op string) error {
	if !slices.Contains([]string{"run", "pause", "resume", "delete"}, op) {
		return &userError{http.StatusNotFound, "not found"}
	}
	if op == "run" {
		_, err := s.runSchedule(ctx, sess, name)
		return err
	}
	return s.changeBackup(ctx, sess, "schedule "+name+" "+op, func(c *BackupConfig) error {
		i := slices.IndexFunc(c.Schedules, func(x BackupSchedule) bool { return x.Name == name })
		if i < 0 {
			return noSchedule
		}
		switch op {
		case "pause":
			c.Schedules[i].Paused = true
		case "resume":
			c.Schedules[i].Paused = false
			c.Schedules[i].Since = time.Now().UTC() // no catching up on slots missed while paused
		case "delete":
			c.Schedules = slices.Delete(c.Schedules, i, i+1)
		}
		return nil
	})
}
