package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// A new recipient, a changed destination and a re-entered secret are new
// destination lines (four eyes, alert); removing a target is not.
func TestBackupDestinations(t *testing.T) {
	x, _ := age.GenerateX25519Identity()
	y, _ := age.GenerateX25519Identity()
	base := BackupConfig{Recipients: []string{x.Recipient().String()},
		Targets: []StoreTarget{{Name: "s3", Kind: "s3", Endpoint: "https://s3.example.com", Bucket: "b", SecretEnc: "sealed1"}, {Name: "local", Kind: "local", Dir: "/srv/b"}}}
	added := func(next BackupConfig) []string {
		var out []string
		before := backupDestinations(base)
		for _, d := range backupDestinations(next) {
			if !slices.Contains(before, d) {
				out = append(out, d)
			}
		}
		return out
	}
	if a := added(base); len(a) != 0 {
		t.Fatalf("unchanged config: %v", a)
	}
	c := base
	c.Recipients = append(slices.Clone(base.Recipients), y.Recipient().String())
	if a := added(c); len(a) != 1 || !strings.HasPrefix(a[0], "recipient age1") {
		t.Fatalf("new recipient: %v", a)
	}
	for name, change := range map[string]func(*StoreTarget){
		"endpoint": func(t *StoreTarget) { t.Endpoint = "https://evil.example.net" },
		"bucket":   func(t *StoreTarget) { t.Bucket = "other" },
		"secret":   func(t *StoreTarget) { t.SecretEnc = "sealed2" },
	} {
		c := base
		c.Targets = slices.Clone(base.Targets)
		change(&c.Targets[0])
		if a := added(c); len(a) != 1 || !strings.HasPrefix(a[0], "target s3(") {
			t.Errorf("%s: %v", name, a)
		}
	}
	c = base
	c.Targets = base.Targets[1:]
	if a := added(c); len(a) != 0 {
		t.Fatalf("removing a target needs no approval: %v", a)
	}
}

// Changing the user or the pinned host key drops the stored secret, and
// saving without a new one is refused instead of failing at the next run.
func TestTargetSecretIdentity(t *testing.T) {
	s := &Server{}
	prev := &StoreTarget{Name: "box", Kind: "sftp", Host: "backup.example.com", Port: 22, User: "limdm", HostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Dir: "/b", KeyEnc: "sealed"}
	form := func(user, hostKey string) targetInput {
		return targetInput{StoreTarget: StoreTarget{Name: "box", Kind: "sftp", Host: "backup.example.com", Port: 22, User: user, HostKey: hostKey, Dir: "/b"}}
	}
	if tg, err := s.target(form("limdm", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), prev); err != nil || tg.KeyEnc != "sealed" {
		t.Fatalf("key lost on an unchanged target: %v", err)
	}
	for _, in := range []targetInput{form("root", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), form("limdm", "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")} {
		var fe *fieldError
		if _, err := s.target(in, prev); !errors.As(err, &fe) || fe.Field != "secret" {
			t.Fatalf("identity changed, secret silently dropped: %v", err)
		}
	}
}

// A local target inside the CA directory is refused when it is saved,
// not only at the next run.
func TestTargetLocalInsideCA(t *testing.T) {
	ca := t.TempDir()
	s := &Server{cfg: Config{CADir: ca}}
	var fe *fieldError
	if _, err := s.target(targetInput{StoreTarget: StoreTarget{Name: "l", Kind: "local", Dir: filepath.Join(ca, "b")}}, nil); !errors.As(err, &fe) || fe.Field != "dir" {
		t.Fatalf("local target inside the CA directory: %v", err)
	}
	if _, err := s.target(targetInput{StoreTarget: StoreTarget{Name: "l", Kind: "local", Dir: t.TempDir()}}, nil); err != nil {
		t.Fatal(err)
	}
}

// LIMDM_BACKUP_RECIPIENTS replaces the stored recipients; the console
// cannot change them.
func TestRecipientPin(t *testing.T) {
	x, _ := age.GenerateX25519Identity()
	y, _ := age.GenerateX25519Identity()
	t.Setenv("LIMDM_BACKUP_RECIPIENTS", x.Recipient().String()+", "+y.Recipient().String())
	if got := recipientPin(); len(got) != 2 || got[1] != y.Recipient().String() {
		t.Fatalf("pin %v", got)
	}
	s := &Server{}
	err := s.saveBackupGeneral(context.Background(), session{Role: "admin", Email: "a@b"}, []string{x.Recipient().String()}, "", KeepRule{Last: 1})
	if !errors.Is(err, errRecipientsPinned) {
		t.Fatalf("pinned recipients changed: %v", err)
	}
}

// readCADir keeps the CA files in memory, without the release directory
// and staged files, and refuses a symlinked key file instead of leaving it
// out of the archive.
func TestReadCADir(t *testing.T) {
	dir := t.TempDir()
	rel := filepath.Join(dir, "releases")
	os.MkdirAll(rel, 0o700)
	os.WriteFile(filepath.Join(rel, "agent.deb"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "ca.key"), []byte("key"), 0o600)
	os.WriteFile(filepath.Join(dir, "keys.json.tmp"), []byte("staged"), 0o600)
	files, err := readCADir(dir, rel)
	if err != nil || len(files) != 1 || files[0].name != "ca.key" || string(files[0].data) != "key" {
		t.Fatalf("%+v %v", files, err)
	}
	other := filepath.Join(t.TempDir(), "hub.key")
	os.WriteFile(other, []byte("k"), 0o600)
	if err := os.Symlink(other, filepath.Join(dir, wgKeyFile)); err != nil {
		t.Skip(err)
	}
	if _, err := readCADir(dir, rel); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlinked hub key: %v", err)
	}
}

// The history charts mark audit actions that exist (backup.fail, not the
// notice type backup.failed).
func TestAnnotatedActionsExist(t *testing.T) {
	for _, a := range annotatedActions {
		if _, ok := auditActions[a]; !ok {
			t.Errorf("%s is no audit action", a)
		}
	}
	if !slices.Contains(annotatedActions, "backup.fail") || !slices.Contains(annotatedActions, "backup.verify_fail") {
		t.Fatal("backup failures not marked")
	}
}

// backupFixture is a server with a local target and one recipient.
func backupFixture(t *testing.T) (*Server, func(sess session, method, path, body string) (int, string)) {
	t.Helper()
	s, _, call := dashServer(t)
	s.cfg.CADir = t.TempDir()
	os.WriteFile(filepath.Join(s.cfg.CADir, "ca.key"), []byte("key"), 0o600)
	t.Setenv("LIMDM_ARTIFACT_DIR", filepath.Join(t.TempDir(), "none"))
	id, _ := age.GenerateX25519Identity()
	store := t.TempDir()
	bc := defaultBackupConfig()
	bc.Recipients = []string{id.Recipient().String()}
	bc.Targets = []StoreTarget{{Name: "local", Kind: "local", Dir: store}}
	bc.Schedules = []BackupSchedule{{Name: "hourly", Kind: "interval", Every: 1, Targets: []string{"local"}, Keep: KeepRule{Last: 2},
		Since: time.Now().Add(-2 * time.Hour)}}
	if err := s.saveBackupConfig(context.Background(), "admin@firma.de", bc, "test"); err != nil {
		t.Fatal(err)
	}
	return s, call
}

var (
	bkAdmin = session{Email: "admin@firma.de", Role: "admin"}
	bkBoss  = session{Email: "boss@firma.de", Role: "admin"}
)

// With four eyes on, a new recipient waits for another global admin; a
// change without a new destination is stored at once. The approved change
// is audited with the fingerprints.
func TestBackupFourEyes(t *testing.T) {
	s, call := backupFixture(t)
	ctx := context.Background()
	before, _ := s.backupConfig(ctx, s.db)
	y, _ := age.GenerateX25519Identity()
	body := `{"recipients":["` + before.Recipients[0] + `","` + y.Recipient().String() + `"],"time_zone":"","keep":{"last":3}}`
	code, out := call(bkAdmin, "PUT", "/api/v1/backup", body)
	if code != 202 || !strings.Contains(out, "approval_id") {
		t.Fatalf("new recipient stored without approval: %d %s", code, out)
	}
	if c, _ := s.backupConfig(ctx, s.db); len(c.Recipients) != 1 {
		t.Fatal("recipient stored before the approval")
	}
	var id int64
	if err := s.db.QueryRow(ctx, `SELECT id FROM approvals WHERE action='backup.config' AND status='pending'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var detail string
	s.db.QueryRow(ctx, `SELECT detail FROM audit_log WHERE action='approval.request' ORDER BY id DESC LIMIT 1`).Scan(&detail)
	if strings.Contains(detail, "secret_enc") || !strings.Contains(detail, "recipient age1") {
		t.Fatalf("request detail %q", detail)
	}
	if _, _, err := s.decideApproval(ctx, bkAdmin, id, "approve", ""); err == nil {
		t.Fatal("requester approved the own request")
	}
	if _, _, err := s.decideApproval(ctx, bkBoss, id, "approve", ""); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.backupConfig(ctx, s.db); len(c.Recipients) != 2 {
		t.Fatalf("approved recipients not stored: %v", c.Recipients)
	}
	var target, actor string
	s.db.QueryRow(ctx, `SELECT actor, target, detail FROM audit_log WHERE action='backup.settings' ORDER BY id DESC LIMIT 1`).Scan(&actor, &target, &detail)
	if actor != "admin@firma.de" || !strings.Contains(target, "approval #") || !strings.Contains(detail, "local(local ") || !strings.Contains(detail, "recipients=[age1") {
		t.Fatalf("audit entry without requester, approval, fingerprints or targets: %s %q %q", actor, target, detail)
	}
	// only the time zone: no new destination, stored at once
	body = strings.Replace(body, `"time_zone":""`, `"time_zone":"Europe/Berlin"`, 1)
	if code, out := call(bkAdmin, "PUT", "/api/v1/backup", body); code != 204 {
		t.Fatalf("time zone change: %d %s", code, out)
	}
}

// After a restore, backups and notifications stay off until a global admin
// resumes them; the resume is audited.
func TestOutboundPause(t *testing.T) {
	s, call := backupFixture(t)
	ctx := context.Background()
	if err := pauseOutbound(ctx, s.db, "restore"); err != nil {
		t.Fatal(err)
	}
	if code, out := call(bkAdmin, "GET", "/api/v1/backup/state", ""); code != 200 || !strings.Contains(out, `"outbound_paused":true`) || !strings.Contains(out, `"paused_reason":"restore"`) {
		t.Fatalf("state %d %s", code, out)
	}
	if code, out := call(bkAdmin, "POST", "/api/v1/backup/run", ""); code != 409 {
		t.Fatalf("backup ran while paused: %d %s", code, out)
	}
	if _, err := s.runBackup(ctx, "system", "key rotation", ""); !errors.Is(err, errOutboundPaused) {
		t.Fatalf("run while paused: %v", err)
	}
	var rows int
	s.db.QueryRow(ctx, `SELECT count(*) FROM backups`).Scan(&rows)
	if rows != 0 {
		t.Fatal("a paused run was recorded as a failure")
	}
	// a due schedule and changed keys: the tick waits for the resume and
	// goes on to the weekly verify instead of failing
	if _, err := s.db.Exec(ctx, `INSERT INTO backups(name, status, keys_hash, started_at) VALUES ('before', 'ok', 'v2:old', now() - interval '3 days')`); err != nil {
		t.Fatal(err)
	}
	if err := s.backupTick(ctx, time.Now()); err != nil {
		t.Fatalf("tick while paused: %v", err)
	}
	if code, out := call(bkAuditor(), "POST", "/api/v1/backup/resume-outbound", ""); code != 403 {
		t.Fatalf("auditor resumed: %d %s", code, out)
	}
	if code, out := call(bkAdmin, "POST", "/api/v1/backup/resume-outbound", ""); code != 204 {
		t.Fatalf("resume %d %s", code, out)
	}
	var audited bool
	s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action='backup.resume_outbound' AND actor='admin@firma.de')`).Scan(&audited)
	if !audited || s.outboundPaused(ctx) {
		t.Fatalf("resume not audited (%v) or still paused", audited)
	}
	// every run ends at the overall deadline, also scheduled and CLI ones
	defer func(d time.Duration) { backupRunLimit = d }(backupRunLimit)
	backupRunLimit = time.Nanosecond
	if _, err := s.runBackup(ctx, "system", "manual", ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("run past the deadline: %v", err)
	}
}

func bkAuditor() session { return session{Email: "audit@firma.de", Role: "auditor"} }

// backupTick with a fixed clock: a due schedule runs once (running row,
// then ok with finish time, session key and command key), a run that
// holds the lock is no failure, a new log data key triggers a backup, a
// stale running row is failed by the next run.
func TestBackupTick(t *testing.T) {
	s, call := backupFixture(t)
	ctx := context.Background()
	now := time.Now()
	if err := s.backupTick(ctx, now); err != nil {
		t.Fatal(err)
	}
	var status, sessID, cmdKey, keys string
	var finished *time.Time
	if err := s.db.QueryRow(ctx, `SELECT status, session_key_id, command_key, keys_hash, finished_at FROM backups WHERE schedule='hourly'`).
		Scan(&status, &sessID, &cmdKey, &keys, &finished); err != nil || status != "ok" || finished == nil || sessID != sessionKeyID(s.cfg.SessionKey) || cmdKey != pubHex(s.cmdKey) {
		t.Fatalf("scheduled run: %s %v %s %s %v", status, finished, sessID, cmdKey, err)
	}
	if want, _ := s.backupKeysHash(ctx, s.db); keys != want {
		t.Fatal("keys hash of the archive differs from the live one")
	}
	if err := s.backupTick(ctx, now); err != nil {
		t.Fatal(err)
	}
	var n int
	s.db.QueryRow(ctx, `SELECT count(*) FROM backups`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d runs for one due slot", n)
	}
	// a new log data key (a tenant's first archived day) is a key change
	if _, err := s.db.Exec(ctx, `INSERT INTO log_keys(id, tenant_id, wrapped, kek_id) VALUES ('k2', 1, '\x00', 'kek')`); err != nil {
		t.Fatal(err)
	}
	if err := s.backupTick(ctx, now); err != nil {
		t.Fatal(err)
	}
	if s.db.QueryRow(ctx, `SELECT count(*) FROM backups WHERE reason='key rotation' AND status='ok'`).Scan(&n); n != 1 {
		t.Fatal("new log data key did not trigger a backup")
	}
	// lock held by another run: answered at once, nothing recorded
	unlock, err := clusterLock(ctx, s.db, lockBackup, 0)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := call(bkAdmin, "POST", "/api/v1/backup/run", ""); code != 409 {
		t.Fatalf("second run while one is going: %d %s", code, out)
	}
	if _, err := s.runBackup(ctx, "system", "manual", ""); !errors.Is(err, errBackupRunning) {
		t.Fatalf("lock busy: %v", err)
	}
	unlock()
	s.db.QueryRow(ctx, `SELECT count(*) FROM backups WHERE status='failed'`).Scan(&n)
	if n != 0 {
		t.Fatal("lock contention recorded as a failed backup")
	}
	// a run killed with the server stays running until the next run
	if _, err := s.db.Exec(ctx, `INSERT INTO backups(name, status) VALUES ('killed', 'running')`); err != nil {
		t.Fatal(err)
	}
	code, out := call(bkAdmin, "POST", "/api/v1/backup/run", "")
	if code != 202 || !strings.Contains(out, `"id"`) {
		t.Fatalf("run: %d %s", code, out)
	}
	deadline := time.Now().Add(30 * time.Second)
	for s.db.QueryRow(ctx, `SELECT count(*) FROM backups WHERE status='running'`).Scan(&n); n > 0 && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
		s.db.QueryRow(ctx, `SELECT count(*) FROM backups WHERE status='running'`).Scan(&n)
	}
	s.db.QueryRow(ctx, `SELECT status FROM backups WHERE name='killed'`).Scan(&status)
	if status != "failed" {
		t.Fatalf("stale running row: %s", status)
	}
	// verification: unknown id 404, a damaged archive 422 in the history
	if code, _ := call(bkAdmin, "POST", "/api/v1/backup/99999/verify", ""); code != 404 {
		t.Fatalf("verify unknown id: %d", code)
	}
	var id int64
	s.db.QueryRow(ctx, `UPDATE backups SET sha256='00000000000000000000' WHERE schedule='hourly' RETURNING id`).Scan(&id)
	if err := s.verifyStored(ctx, id, "admin"); err == nil {
		t.Fatal("checksum mismatch verified")
	}
}

// Paused by limdm-server backup pause (a point in time copy, a drill
// host): every outbound path refuses, notices are not marked as sent, and
// the resume names the backup changes made during the pause.
func TestOutboundPauseScope(t *testing.T) {
	s, call := backupFixture(t)
	ctx := context.Background()
	if ok, err := s.PauseOutbound(ctx, "root", "pitr drill"); err != nil || !ok {
		t.Fatalf("pause: %v %v", ok, err)
	}
	if ok, err := s.PauseOutbound(ctx, "root", "again"); err != nil || ok {
		t.Fatalf("second pause: %v %v", ok, err)
	}
	// an older binary refuses the paused copy until the resume (R-OUT-3)
	guard := func() (n int) {
		s.db.QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname='limdm_restore_guard'`).Scan(&n)
		return n
	}
	if guard() != 1 {
		t.Fatal("pause without the old binary guard")
	}
	var audited int
	s.db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='backup.pause_outbound' AND actor='root'`).Scan(&audited)
	if audited != 1 {
		t.Fatalf("%d pause audit entries", audited)
	}
	if code, out := call(bkAdmin, "POST", "/api/v1/backup/targets/local/test", ""); code != 409 {
		t.Fatalf("target test while paused: %d %s", code, out)
	}
	if err := s.testChannel(ctx, bkAdmin, 1); !errors.Is(err, errPausedRun) {
		t.Fatalf("channel test while paused: %v", err)
	}
	if err := s.deliver(ctx, channel{Kind: "webhook"}, notice{Type: "test"}); !errors.Is(err, errPausedRun) {
		t.Fatalf("delivery while paused: %v", err)
	}
	if _, err := s.runReport(ctx, 1, "admin@firma.de"); !errors.Is(err, errPausedRun) {
		t.Fatalf("report run while paused: %v", err)
	}
	set := s.settings()
	set.Logs.Archive, set.Logs.ArchiveTarget = true, "local"
	s.rt.Store(&runtimeState{set: set, auth: &oidcAuth{}})
	if code, out := call(bkAdmin, "POST", "/api/v1/logs/archive/run", ""); code != 409 {
		t.Fatalf("log archive run while paused: %d %s", code, out)
	}
	if err := s.packageStorePaused(ctx); err != nil {
		t.Fatalf("local package store refused: %v", err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('packages', '{"s3":{"name":"pkg","kind":"s3","endpoint":"https://s3.example.com","region":"x","bucket":"pkg","access_key":"a"}}')`); err != nil {
		t.Fatal(err)
	}
	if err := s.packageStorePaused(ctx); !errors.Is(err, errPausedRun) {
		t.Fatalf("S3 package store written while paused: %v", err)
	}
	overdueNoticed.Delete("hourly")
	s.backupOverdue("hourly", time.Now().Add(-48*time.Hour), time.Now())
	if _, ok := overdueNoticed.Load("hourly"); ok {
		t.Fatal("overdue notice dropped by the pause but marked as sent")
	}
	// a running row nobody holds the lock for is failed by the tick
	if _, err := s.db.Exec(ctx, `INSERT INTO backups(name, status, started_at) VALUES ('stale', 'running', now())`); err != nil {
		t.Fatal(err)
	}
	if err := s.backupTick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	var status string
	s.db.QueryRow(ctx, `SELECT status FROM backups WHERE name='stale'`).Scan(&status)
	if status != "failed" {
		t.Fatalf("stale running row: %s", status)
	}
	// a change during the pause is named at the resume
	body := `{"recipients":` + string(mustJSON(mustConfig(t, s).Recipients)) + `,"time_zone":"Europe/Berlin","keep":{"last":3}}`
	if code, out := call(bkAdmin, "PUT", "/api/v1/backup", body); code != 204 {
		t.Fatalf("save while paused: %d %s", code, out)
	}
	n := s.resumeNotice(ctx, "admin@firma.de")
	if n.Type != "backup.config" || n.Severity != "critical" || !strings.Contains(n.Text, "backup.settings general") {
		t.Fatalf("resume notice %+v", n)
	}
	if code, out := call(bkAdmin, "POST", "/api/v1/backup/resume-outbound", ""); code != 204 {
		t.Fatalf("resume %d %s", code, out)
	}
	if guard() != 0 {
		t.Fatal("old binary guard kept after the resume")
	}
	var detail string
	s.db.QueryRow(ctx, `SELECT detail FROM audit_log WHERE action='backup.resume_outbound'`).Scan(&detail)
	if !strings.Contains(detail, "syslog forwarding and S3 package store writes") {
		t.Fatalf("resume detail names the old scope: %q", detail)
	}
	if code, out := call(bkAdmin, "POST", "/api/v1/backup/resume-outbound", ""); code != 409 {
		t.Fatalf("resume when not paused: %d %s", code, out)
	}
	// an unreadable pause state is no "paused" 409
	if _, err := s.db.Exec(ctx, `ALTER TABLE restore_state RENAME TO restore_state_x`); err != nil {
		t.Fatal(err)
	}
	if code, out := call(bkAdmin, "POST", "/api/v1/backup/run", ""); code != 503 {
		t.Fatalf("run with an unreadable pause state: %d %s", code, out)
	}
}

func mustConfig(t *testing.T, s *Server) BackupConfig {
	t.Helper()
	c, err := s.backupConfig(context.Background(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// PUT /api/v1/backup replaces recipients, time zone and keep: a body
// without one of them is refused, not stored as empty.
func TestBackupSaveNeedsEveryField(t *testing.T) {
	s, call := backupFixture(t)
	rec := string(mustJSON(mustConfig(t, s).Recipients))
	for _, body := range []string{`{"time_zone":"","keep":{"last":3}}`, `{"recipients":` + rec + `,"keep":{"last":3}}`, `{"recipients":` + rec + `,"time_zone":""}`} {
		if code, out := call(bkAdmin, "PUT", "/api/v1/backup", body); code != 422 {
			t.Fatalf("%s: %d %s", body, code, out)
		}
	}
	if c := mustConfig(t, s); len(c.Recipients) != 1 {
		t.Fatal("recipients changed by a refused save")
	}
}

// A replaced recipient shows as removed to the approver; losing the last
// active schedule, off-site or locked target is a safeguard lost.
func TestBackupRemovals(t *testing.T) {
	s, call := backupFixture(t)
	ctx := context.Background()
	y, _ := age.GenerateX25519Identity()
	body := `{"recipients":["` + y.Recipient().String() + `"],"time_zone":"","keep":{"last":3}}`
	if code, out := call(bkAdmin, "PUT", "/api/v1/backup", body); code != 202 {
		t.Fatalf("replace recipient: %d %s", code, out)
	}
	var payload string
	if err := s.db.QueryRow(ctx, `SELECT payload::text FROM approvals WHERE action='backup.config' AND status='pending'`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, "removed recipient age1") {
		t.Fatalf("removal not shown to the approver: %s", payload)
	}
	c := BackupConfig{Schedules: []BackupSchedule{{Name: "d"}}, Targets: []StoreTarget{{Kind: "local"}, {Kind: "s3", LockMode: "COMPLIANCE"}}}
	if g := backupSafeguards(c); len(g) != 3 {
		t.Fatalf("safeguards %v", g)
	}
	c.Schedules[0].Paused, c.Targets = true, c.Targets[:1]
	if g := backupSafeguards(c); len(g) != 0 {
		t.Fatalf("safeguards left %v", g)
	}
}

// A keys hash of an older release is recorded in the new format without a
// "key rotation" run.
func TestKeysHashFormat(t *testing.T) {
	s, _ := backupFixture(t)
	ctx := context.Background()
	if err := s.scheduleOp(ctx, bkAdmin, "hourly", "pause"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO backups(name, status, keys_hash, started_at) VALUES ('old', 'ok', 'abc123', now() - interval '3 days')`); err != nil {
		t.Fatal(err)
	}
	if err := s.backupTick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	var runs int
	var keys string
	s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM backups WHERE reason='key rotation'), (SELECT keys_hash FROM backups WHERE name='old')`).Scan(&runs, &keys)
	if want, _ := s.backupKeysHash(ctx, s.db); runs != 0 || keys != want {
		t.Fatalf("format change: %d runs, hash %q", runs, keys)
	}
}

// A verification that cannot reach a target keeps the archive in
// retention; a missing archive takes it out.
func TestVerifyTransferErrorKeepsArchive(t *testing.T) {
	s, _ := backupFixture(t)
	ctx := context.Background()
	c := mustConfig(t, s)
	c.Targets = append(c.Targets, StoreTarget{Name: "far", Kind: "s3", Endpoint: "https://s3.example.com", Region: "x", Bucket: "bkt", AccessKey: "a", SecretEnc: "sealed under a lost key"})
	if err := s.saveBackupConfig(ctx, "admin@firma.de", c, "test"); err != nil {
		t.Fatal(err)
	}
	var far, gone int64
	if err := s.db.QueryRow(ctx, `INSERT INTO backups(name, status, size, sha256, targets, started_at) VALUES ('limdm-far', 'ok', 1, 'aa', '{far}', now()) RETURNING id`).Scan(&far); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(ctx, `INSERT INTO backups(name, status, size, sha256, targets, started_at) VALUES ('limdm-gone', 'ok', 1, 'aa', '{local}', now()) RETURNING id`).Scan(&gone); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{far, gone} {
		if err := s.verifyStored(ctx, id, "system"); err == nil {
			t.Fatalf("%d verified", id)
		}
	}
	stored, err := s.storedArchives(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["limdm-far"]; !ok {
		t.Fatal("unreachable target took the archive out of retention")
	}
	if _, ok := stored["limdm-gone"]; ok {
		t.Fatal("missing archive kept in retention")
	}
}
