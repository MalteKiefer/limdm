package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestLogQueryLanguage(t *testing.T) {
	a := &vulnArgs{}
	conds, err := logQueryConds(`device:mail unit:postfix* prio<=err "connection refused" -healthcheck /timeout after \d+/ field._PID:42 source:docker https://x.test:443`, a)
	if err != nil {
		t.Fatal(err)
	}
	sql := strings.Join(conds, " AND ")
	for _, want := range []string{"lower(d.hostname) = lower($1)", "l.unit LIKE $3", "l.priority <= 3", "l.message ILIKE $4", "NOT (l.message ILIKE $5)",
		"l.message ~* $6", "l.fields->>$7 = $8", "l.source = 'container'", "l.message ILIKE $9"} {
		if !strings.Contains(sql, want) {
			t.Errorf("missing %q in %s", want, sql)
		}
	}
	if a.list[2] != "postfix%" || a.list[3] != "%connection refused%" || a.list[5] != `timeout after \d+` || a.list[8] != "%https://x.test:443%" {
		t.Errorf("args %q", a.list)
	}
	if c, _ := logQueryConds(`unit:a_b%`, &vulnArgs{}); len(c) != 1 {
		t.Fatal("unit")
	}
	for _, bad := range []string{`"open`, `/(/`, `prio:loud`, `source:x`, `device:`, `field.a$:1`, `tag<3`, `/` + strings.Repeat("a", 201) + `/`} {
		if _, err := logQueryConds(bad, &vulnArgs{}); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	if histogramBucket(time.Hour) != time.Minute || histogramBucket(24*time.Hour) != 15*time.Minute || histogramBucket(7*24*time.Hour) != 3*time.Hour {
		t.Error("buckets")
	}
	if d, at, dd, ok := parseLogID("d1~1700000000000000000~0aff"); !ok || d != "d1" || at.Unix() != 1700000000 || len(dd) != 2 {
		t.Error("id")
	}
}

func TestLogArchiveCrypto(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	plain := bytes.Repeat([]byte("line of log\n"), 20000) // several chunks
	var buf bytes.Buffer
	w, err := newLogSealer(&buf, "lk-1-x", key, "logs/t1/d1/2026-11-27.ndjson.gz.enc")
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plain[:100])
	w.Write(plain[100:])
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("line of log")) {
		t.Fatal("plain text in the archive")
	}
	read := func(b []byte) ([]byte, error) {
		r, id, err := openLogArchive(bytes.NewReader(b), func(string) ([]byte, error) { return key, nil }, "logs/t1/d1/2026-11-27.ndjson.gz.enc")
		if err != nil {
			return nil, err
		}
		if id != "lk-1-x" {
			t.Fatalf("key id %s", id)
		}
		return io.ReadAll(r)
	}
	if got, err := read(buf.Bytes()); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: %v", err)
	}
	enc := buf.Bytes()
	for name, b := range map[string][]byte{
		"truncated": enc[:len(enc)-100],
		"cut chunk": enc[:len(enc)-20],
		"appended":  append(append([]byte{}, enc...), 1, 2, 3),
		"flipped":   append(append(append([]byte{}, enc[:300]...), enc[300]^1), enc[301:]...),
	} {
		if _, err := read(b); err == nil {
			t.Errorf("%s archive read", name)
		}
	}
	// a wrong key fails
	if r, _, err := openLogArchive(bytes.NewReader(enc), func(string) ([]byte, error) { return bytes.Repeat([]byte{1}, 32), nil }, ""); err == nil {
		if _, err := io.ReadAll(r); err == nil {
			t.Error("wrong key read")
		}
	}
}

func TestLogArchiveObjectKeys(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	seal := func(name string) []byte {
		var buf bytes.Buffer
		w, err := newLogSealer(&buf, "lk-1-x", key, name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("same plain text"))
		w.Close()
		return buf.Bytes()
	}
	a, b := seal("logs/t1/d1/2026-11-27.ndjson.gz.enc"), seal("logs/t1/d1/2026-11-27.ndjson.gz.enc")
	// a fresh salt per object: the same plain text under the same data key
	// never gives the same cipher text (no shared nonce space)
	if bytes.Equal(a[len(a)-40:], b[len(b)-40:]) {
		t.Fatal("two objects share their key stream")
	}
	// an object moved to another tenant, device or day is refused
	if _, _, err := openLogArchive(bytes.NewReader(a), func(string) ([]byte, error) { return key, nil }, "logs/t2/d1/2026-11-27.ndjson.gz.enc"); err == nil {
		t.Fatal("object opened under another name")
	}
	// a changed name in the header breaks the authentication
	i := bytes.Index(a, []byte("logs/t1"))
	c := append([]byte{}, a...)
	c[i+6] = '2'
	if r, _, err := openLogArchive(bytes.NewReader(c), func(string) ([]byte, error) { return key, nil }, ""); err == nil {
		if _, err := io.ReadAll(r); err == nil {
			t.Fatal("changed header accepted")
		}
	}
	// format version 1 objects stay readable
	block, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(block)
	h := append([]byte(logArchiveMagicV1), 6)
	h = append(append(h, "lk-1-x"...), 1, 2, 3, 4)
	nonce := binary.BigEndian.AppendUint64([]byte{1, 2, 3, 4}, 0)
	sealed := g.Seal(nil, nonce, []byte("old"), append(append([]byte{}, h...), 1))
	v1 := append(append(h, binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))...), sealed...)
	r, _, err := openLogArchive(bytes.NewReader(v1), func(string) ([]byte, error) { return key, nil }, "logs/t1/d1/x")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != "old" {
		t.Fatalf("v1 object: %q %v", got, err)
	}
}

func TestLogSettingsAndPersonal(t *testing.T) {
	ok := LogSettings{}.withDefaults()
	if ok.validate() != "" || ok.RetentionDays != 7 || ok.DeviceMBPerDay != 200 {
		t.Fatal(ok)
	}
	for _, bad := range []LogSettings{{RetentionDays: 91}, {Archive: true}, {TenantQuotas: map[string]int{"x": 1}}, {MinFreePct: 60}, {RetentionDays: 30, ArchiveRetentionDays: 7}} {
		if bad.withDefaults().validate() == "" {
			t.Errorf("%+v accepted", bad)
		}
	}
	q := LogSettings{TenantMBPerDay: 10, TenantQuotas: map[string]int{"2": 0}}
	if q.tenantQuota(1) != 10<<20 || q.tenantQuota(2) != 0 {
		t.Error("quotas")
	}
	on := json.RawMessage(`{"enabled":true,"journald":true}`)
	if string(refuseLogging(on, api.TemplateVars{Tags: []string{"personal"}})) == string(on) {
		t.Error("personal device collects")
	}
	if string(refuseLogging(on, api.TemplateVars{Attributes: map[string]string{"ownership": "company"}})) != string(on) {
		t.Error("company device refused")
	}
	allowed := json.RawMessage(`{"enabled":true,"journald":true,"allow_personal":true}`)
	if string(refuseLogging(allowed, api.TemplateVars{Attributes: map[string]string{"ownership": "personal"}})) != string(allowed) {
		t.Error("allow_personal ignored")
	}
}

// memStore is a blob store in memory (the archive target of the tests).
type memStore struct{ m map[string][]byte }

func (s *memStore) Put(_ context.Context, name, file string) error {
	b, err := os.ReadFile(file)
	s.m[name] = b
	return err
}
func (s *memStore) Get(_ context.Context, name string) (io.ReadCloser, error) {
	b, ok := s.m[name]
	if !ok {
		return nil, &os.PathError{Op: "get", Path: name, Err: os.ErrNotExist}
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}
func (s *memStore) List(context.Context, string) ([]blobInfo, error) { return nil, nil }
func (s *memStore) Delete(_ context.Context, name string) error      { delete(s.m, name); return nil }

func TestLogs(t *testing.T) {
	s, db, call := dashServer(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO tenants(id, name) VALUES (2, 'Zweig');
		INSERT INTO console_users(email, role, tenant_id) VALUES ('admin@zweig.test', 'admin', 2);
		INSERT INTO devices(id, cert_serial, cert_not_after, hostname, tags, last_seen, checks, failing, tenant_id)
			VALUES ('t2', 's', now(), 'mail.zweig.test', '{}', now(), '[]', 0, 2)`)
	now := time.Now().UTC()
	line := func(src, unit, msg, cur string, prio int, at time.Time) api.LogLine {
		return api.LogLine{Time: at, Source: src, Unit: unit, Priority: prio, Message: msg, Cursor: cur, Fields: map[string]string{"_PID": "42", "bad key": "x"}}
	}
	res, _, err := s.storeLogLines(ctx, "d1", 1, 7, []api.LogLine{
		line("journald", "postfix@-.service", "connect to mx: Connection refused", "c1", 3, now.Add(-10*time.Minute)),
		line("journald", "sshd.service", "Accepted publickey for root", "c2", 6, now.Add(-5*time.Minute)),
		line("container", "paperless", "GET /healthcheck 200", "c3", 6, now.Add(-4*time.Minute)),
		line("journald", "old.service", "too old", "c4", 6, now.AddDate(0, 0, -30)),
		line("bogus", "x", "bad source", "c5", 6, now),
	}, now)
	if err != nil || res.Stored != 3 || res.Skipped != 2 {
		t.Fatalf("store: %+v %v", res, err)
	}
	if res, _, _ := s.storeLogLines(ctx, "d1", 1, 7, []api.LogLine{line("journald", "sshd.service", "again", "c2", 6, now.Add(-5*time.Minute))}, now); res.Duplicates != 1 {
		t.Fatalf("dedup: %+v", res)
	}
	if _, _, err := s.storeLogLines(ctx, "t2", 2, 7, []api.LogLine{line("journald", "postfix.service", "Connection refused in tenant two", "x1", 3, now.Add(-time.Minute))}, now); err != nil {
		t.Fatal(err)
	}
	// a device clock ahead: the resent batch is still stored once
	ahead := []api.LogLine{line("journald", "cron.service", "clock ahead", "x2", 6, now.Add(20*time.Minute))}
	s.storeLogLines(ctx, "t2", 2, 7, ahead, now)
	if res, _, err := s.storeLogLines(ctx, "t2", 2, 7, ahead, now.Add(time.Minute)); err != nil || res.Duplicates != 1 {
		t.Fatalf("resend with the clock ahead: %+v %v", res, err)
	}

	get := func(sess session, path string, want int) string {
		t.Helper()
		code, body := call(sess, "GET", path, "")
		if code != want {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		return body
	}
	q := func(s string) string { return url.QueryEscape(s) }
	// global search over the scope; tenant isolation
	body := get(dashAuditor, "/api/v1/logs?q="+q(`"connection refused"`), 200)
	if strings.Count(body, `"id"`) != 2 || !strings.Contains(body, `"_PID":"42"`) || strings.Contains(body, "bad key") {
		t.Fatalf("search: %s", body)
	}
	tenant2 := session{Email: "admin@zweig.test", Role: "admin", Tenant: 2}
	if body := get(tenant2, "/api/v1/logs?q="+q("refused"), 200); strings.Count(body, `"id"`) != 1 || !strings.Contains(body, "tenant two") {
		t.Fatalf("tenant: %s", body)
	}
	if body := get(dashAuditor, "/api/v1/logs?q="+q(`device:alpha prio<=err`), 200); strings.Count(body, `"id"`) != 1 {
		t.Fatalf("device and prio: %s", body)
	}
	if body := get(dashAuditor, "/api/v1/logs?q="+q(`/accepted \w+ for/ -container:x`), 200); !strings.Contains(body, "publickey") {
		t.Fatalf("regex: %s", body)
	}
	page := get(dashAuditor, "/api/v1/logs?device=d1&limit=2", 200)
	var p struct {
		Items []logItem `json:"items"`
		Next  string    `json:"next_cursor"`
	}
	json.Unmarshal([]byte(page), &p)
	if len(p.Items) != 2 || p.Next == "" || p.Items[0].Message != "GET /healthcheck 200" {
		t.Fatalf("page: %s", page)
	}
	if body := get(dashAuditor, "/api/v1/logs?device=d1&limit=2&cursor="+q(p.Next), 200); strings.Count(body, `"id"`) != 1 {
		t.Fatalf("next page: %s", body)
	}
	get(dashAuditor, "/api/v1/logs?q="+q(`prio:loud`), 422)
	// helpdesk: only single devices, only with the setting
	get(dashHelpdesk, "/api/v1/logs", 403)
	get(dashHelpdesk, "/api/v1/logs?device=d1", 403)
	set := s.settings()
	set.Logs.HelpdeskDevice = true
	s.rt.Store(&runtimeState{set: set, auth: &oidcAuth{}})
	get(dashHelpdesk, "/api/v1/logs?device=d1", 200)
	get(dashHelpdesk, "/api/v1/logs", 403)

	if body := get(dashAuditor, "/api/v1/logs/histogram?device=d1", 200); !strings.Contains(body, `"bucket_seconds":60`) || !strings.Contains(body, `"counts":[0,0,0,1,0,0,0,0]`) {
		t.Fatalf("histogram: %s", body)
	}
	if body := get(dashAuditor, "/api/v1/logs/facets", 200); !strings.Contains(body, `"unit":"paperless"`) {
		t.Fatalf("facets: %s", body)
	}
	if body := get(dashAuditor, "/api/v1/logs/context?n=1&id="+q(p.Items[1].ID), 200); strings.Count(body, `"id"`) != 4 { // 3 lines and the id field
		t.Fatalf("context: %s", body)
	}
	get(tenant2, "/api/v1/logs/context?id="+q(p.Items[1].ID), 200) // empty: not its device
	if body := get(tenant2, "/api/v1/logs/context?id="+q(p.Items[1].ID), 200); strings.Contains(body, "publickey") {
		t.Fatal("context across tenants")
	}
	csvBody := get(dashAuditor, "/api/v1/logs/export?format=csv&q="+q("refused"), 200)
	if !strings.HasPrefix(csvBody, "time,device_id") || !strings.Contains(csvBody, ",err,") {
		t.Fatalf("csv: %s", csvBody)
	}
	var audited int
	db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='logs.export'`).Scan(&audited)
	if audited != 1 {
		t.Fatal("export not audited")
	}

	// ingest through the agent endpoint: gzip, quota
	post := func(b api.LogBatch) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		json.NewEncoder(zw).Encode(b)
		zw.Close()
		r := httptest.NewRequest("POST", "/api/v1/logs", &buf)
		r.Header.Set("Content-Encoding", "gzip")
		r = r.WithContext(context.WithValue(r.Context(), deviceKey, "d2"))
		w := httptest.NewRecorder()
		s.agentLogs(w, r)
		return w
	}
	if w := post(api.LogBatch{Lines: []api.LogLine{line("file", "/var/log/app.log", "hello", "1:0", 6, now)}, Dropped: 5}); w.Code != 200 || !strings.Contains(w.Body.String(), `"stored":1`) {
		t.Fatalf("ingest: %d %s", w.Code, w.Body)
	}
	exec(`UPDATE log_usage SET bytes = 300 << 20 WHERE device_id = 'd2'`)
	if w := post(api.LogBatch{Lines: []api.LogLine{line("file", "/var/log/app.log", "more", "1:6", 6, now)}}); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("quota: %d", w.Code)
	}

	// alert rules
	code, body := call(dashAdmin, "POST", "/api/v1/logs/alerts", `{"name":"MX down","query":"\"connection refused\"","threshold":1,"window_minutes":60,"enabled":true}`)
	var alert logAlert
	if json.Unmarshal([]byte(body), &alert); code != 200 || alert.ID == 0 || alert.Severity != "warning" {
		t.Fatalf("alert: %d %s", code, body)
	}
	if code, _ := call(dashAdmin, "POST", "/api/v1/logs/alerts", `{"name":"x","query":"prio:loud","threshold":1,"window_minutes":5}`); code != 422 {
		t.Fatal("bad alert query accepted")
	}
	// valid in Go, refused by PostgreSQL, which runs it
	if code, body := call(dashAdmin, "POST", "/api/v1/logs/alerts", `{"name":"x","query":"/panic\\z/","threshold":1,"window_minutes":5}`); code != 422 || !strings.Contains(body, "regular expression") {
		t.Fatalf("PostgreSQL regex check: %d %s", code, body)
	}
	if code, body := call(dashAdmin, "POST", "/api/v1/logs/alerts/"+strconv.FormatInt(alert.ID, 10)+"/test", ""); code != 200 || !strings.Contains(body, `"matches":true`) {
		t.Fatalf("alert test: %d %s", code, body)
	}
	if code, _ := call(tenant2, "DELETE", "/api/v1/logs/alerts/"+strconv.FormatInt(alert.ID, 10), ""); code != 404 {
		t.Fatal("tenant deleted a global alert")
	}
	if err := s.evalLogAlerts(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	var fired *time.Time
	db.QueryRow(ctx, `SELECT last_fired_at FROM log_alerts WHERE id=$1`, alert.ID).Scan(&fired)
	if fired == nil {
		t.Fatal("alert did not fire")
	}

	// alert scope: a rule counts only the devices of the account that saved it
	if _, _, err := s.storeLogLines(ctx, "d3", 1, 7, []api.LogLine{line("journald", "x.service", "scope probe refused", "s1", 3, now.Add(-time.Minute))}, now); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO log_alerts(tenant_id, name, query, threshold, window_minutes, created_by, scope_tags)
		VALUES (1, 'scoped', '"scope probe"', 1, 60, 'audit@firma.de', '{prod}'), (NULL, 'orphan', '"scope probe"', 1, 60, 'x', '{}')`)
	code, body = call(tenant2, "POST", "/api/v1/logs/alerts", `{"name":"tenant two","query":"refused","threshold":10,"window_minutes":60,"enabled":true}`)
	var t2alert logAlert
	if json.Unmarshal([]byte(body), &t2alert); code != 200 {
		t.Fatalf("tenant alert: %d %s", code, body)
	}
	if err := s.evalLogAlerts(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	rows, _ := db.Query(ctx, `SELECT name, coalesce(last_count, -1) FROM log_alerts`)
	for rows.Next() {
		var n string
		var c int
		rows.Scan(&n, &c)
		counts[n] = c
	}
	rows.Close()
	if counts["scoped"] != 0 || counts["orphan"] != 0 || counts["tenant two"] != 1 || counts["MX down"] != 1 {
		t.Fatalf("alert scope: %v", counts)
	}
	// the test button counts with the caller's scope within the rule's tenant:
	// the global admin does not count other tenants' lines into its notice
	if code, body := call(tenant2, "POST", "/api/v1/logs/alerts/"+strconv.FormatInt(t2alert.ID, 10)+"/test", ""); code != 200 || !strings.Contains(body, `"count":1`) {
		t.Fatalf("tenant test: %d %s", code, body)
	}
	if code, body := call(dashAdmin, "POST", "/api/v1/logs/alerts/"+strconv.FormatInt(t2alert.ID, 10)+"/test", ""); code != 200 || !strings.Contains(body, `"count":1`) {
		t.Fatalf("global test: %d %s", code, body)
	}

	// partitions: an old day is archived (encrypted, verified), then dropped, then restored
	keyDir := t.TempDir()
	kekA, err := loadLogKEK(KeyProvider{}, keyDir, "logs", true)
	if err != nil {
		t.Fatal(err)
	}
	s.kr.logKEK = kekA
	store := &memStore{m: map[string][]byte{}}
	logTargetHook = func(string) blobStore { return store }
	defer func() { logTargetHook = nil }()
	old := now.Truncate(24*time.Hour).AddDate(0, 0, -9)
	if err := ensureLogPartitions(ctx, db, old, old); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.storeLogLines(ctx, "d1", 1, 30, []api.LogLine{line("journald", "cron.service", "nightly job ran", "o1", 6, old.Add(time.Hour))}, now); err != nil {
		t.Fatal(err)
	}
	set = s.settings()
	set.Logs = LogSettings{Archive: true, ArchiveTarget: "arch"}.withDefaults()
	s.rt.Store(&runtimeState{set: set, auth: &oidcAuth{}})
	if err := s.maintainLogs(ctx, now); err != nil {
		t.Fatal(err)
	}
	var exists bool
	db.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, logPartition(old)).Scan(&exists)
	man := store.m[logManifestName("", 1, old)]
	obj := store.m[logObjectName("", 1, "d1", old)]
	if exists || len(man) == 0 || len(obj) == 0 || bytes.Contains(obj, []byte("nightly")) {
		t.Fatalf("archive and drop: partition %v manifest %d object %d", exists, len(man), len(obj))
	}
	if code, body := call(dashAdmin, "POST", "/api/v1/logs/archive/restore", `{"day":"`+old.Format(time.DateOnly)+`"}`); code != 200 || !strings.Contains(body, `"lines":1`) {
		t.Fatalf("restore: %d %s", code, body)
	}
	from := old.Format(time.RFC3339)
	if body := get(dashAuditor, "/api/v1/logs?from="+q(from)+"&q=nightly", 200); !strings.Contains(body, "nightly job ran") {
		t.Fatalf("restored day not searchable: %s", body)
	}
	if err := s.maintainLogs(ctx, now); err != nil { // the restore holds the day
		t.Fatal(err)
	}
	if body := get(dashAuditor, "/api/v1/logs?from="+q(from)+"&q=nightly", 200); !strings.Contains(body, "nightly") {
		t.Fatal("restored day dropped early")
	}
	// a partial restore (fewer lines than the archive) is not archived again
	exec(`UPDATE log_archives SET lines = lines + 1`)
	if todo, err := s.unarchived(ctx, old); err != nil || len(todo) != 0 {
		t.Fatalf("partial restore counts as unarchived: %v %v", todo, err)
	}
	exec(`UPDATE log_archives SET lines = lines - 1`)
	// one archive run at a time
	busy, err := clusterLock(ctx, db, lockLogArchive, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.archiveLogs(ctx, set.Logs, now.Truncate(24*time.Hour)); !errors.Is(err, errArchiveRunning) {
		t.Fatalf("concurrent archive run: %v", err)
	}
	busy()
	// archive retention keeps the archive while the day has a partition
	if err := s.pruneLogArchives(ctx, now); err != nil || store.m[logManifestName("", 1, old)] == nil {
		t.Fatalf("archive of a kept partition pruned: %v", err)
	}
	// a damaged object is refused
	store.m[logObjectName("", 1, "d1", old)] = append(obj[:len(obj)-1:len(obj)-1], obj[len(obj)-1]^1)
	if _, err := s.restoreLogDay(ctx, "test", old, 0); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("damaged object: %v", err)
	}
	// key rotation: a new key, the old one still opens its archives
	if code, body := call(dashAdmin, "POST", "/api/v1/logs/keys/rotate", ""); code != 200 || !strings.Contains(body, `"rotated":1`) {
		t.Fatalf("rotate: %d %s", code, body)
	}
	if body := get(dashAuditor, "/api/v1/logs/status", 200); strings.Count(body, `"active":true`) != 1 || strings.Count(body, `"active":false`) != 1 || !strings.Contains(body, `"verified_at":"`) {
		t.Fatalf("status: %s", body)
	}
	// rotation of the key kind logs: after the restart the new key is active,
	// the old one retiring; the data keys are rewrapped and the archive of the
	// old key is restored with the old data key
	kekB, err := loadLogKEK(KeyProvider{}, keyDir, "logs-2", true)
	if err != nil || kekB.id == kekA.id {
		t.Fatalf("second key: %v", err)
	}
	// a data key of an earlier build, wrapped with the session key
	sa, _ := s.aead(infoLogKeys)
	exec(`INSERT INTO log_keys(id, tenant_id, wrapped, active, kek_id) VALUES ('lk-9-legacy', 9, $1, false, '')`, seal(sa, bytes.Repeat([]byte{5}, 32), []byte("lk-9-legacy")))
	s.kr.logKEK, s.kr.logPrev = kekB, kekA
	if n, err := s.rewrapLogKeys(ctx); err != nil || n != 3 {
		t.Fatalf("rewrap: %d %v", n, err)
	}
	var left int
	db.QueryRow(ctx, `SELECT count(*) FROM log_keys WHERE kek_id <> $1`, kekB.id).Scan(&left)
	if left != 0 {
		t.Fatal("data keys left on the old key")
	}
	if k, err := s.openLogKey(ctx, "lk-9-legacy"); err != nil || !bytes.Equal(k, bytes.Repeat([]byte{5}, 32)) {
		t.Fatalf("legacy key: %v", err)
	}
	s.kr.logPrev = nil // rotation finished: the old key file is gone
	store.m[logObjectName("", 1, "d1", old)] = obj
	if n, err := s.restoreLogDay(ctx, "test", old, 0); err != nil || n != 1 {
		t.Fatalf("restore after the rotation: %d %v", n, err)
	}
	// after the drop the archive past its retention is deleted, objects first
	exec(`DROP TABLE ` + logPartition(old))
	if err := s.pruneLogArchives(ctx, now); err != nil || len(store.m) != 0 {
		t.Fatalf("prune: %v, left %d objects", err, len(store.m))
	}
	// a restored copy archives under a name part of its own, never over the
	// objects of the installation it was restored from
	day2 := old.AddDate(0, 0, 1)
	if err := ensureLogPartitions(ctx, db, day2, day2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.storeLogLines(ctx, "d1", 1, 30, []api.LogLine{line("journald", "cron.service", "after the restore", "o2", 6, day2.Add(time.Hour))}, now); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO restore_state(one, backup_name, backup_at, restored_at, window_until) VALUES (true, 'b', now(), now(), now())`)
	copyID, err := s.logCopy(ctx)
	if err != nil || len(copyID) != 13 || copyID[0] != 'r' {
		t.Fatalf("copy name part %q %v", copyID, err)
	}
	if err := s.archiveLogs(ctx, set.Logs, now.Truncate(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if store.m[logObjectName(copyID, 1, "d1", day2)] == nil || store.m[logObjectName("", 1, "d1", day2)] != nil || !logTenantObject(logObjectName(copyID, 1, "d1", day2), 1) {
		t.Fatalf("restored copy wrote %v", slices.Collect(maps.Keys(store.m)))
	}
	// a prune cut off after the objects and the manifest were deleted
	// finishes: missing objects count as deleted
	delete(store.m, logObjectName(copyID, 1, "d1", day2))
	delete(store.m, logManifestName(copyID, 1, day2))
	exec(`DROP TABLE ` + logPartition(day2))
	var left2 int
	if err := s.pruneLogArchives(ctx, now); err != nil || db.QueryRow(ctx, `SELECT count(*) FROM log_archives WHERE day = $1`, day2).Scan(&left2) != nil || left2 != 0 {
		t.Fatalf("prune of a half pruned day: %v, rows %d", err, left2)
	}
	exec(`DELETE FROM restore_state`)
	// without any loaded key encryption key nothing opens
	s.kr.logKEK = nil
	if _, err := s.openLogKey(ctx, "lk-9-legacy"); err == nil {
		t.Fatal("data key opened without its key encryption key")
	}
	get(tenant2, "/api/v1/logs/status", 403)
}

// writeToBody is a store body that only streams through WriteTo, as SFTP
// does with reads in flight; a plain Read fails.
type writeToBody struct{ b []byte }

func (w writeToBody) Read([]byte) (int, error) { return 0, errors.New("sequential read") }
func (w writeToBody) WriteTo(dst io.Writer) (int64, error) {
	n, err := dst.Write(w.b)
	return int64(n), err
}
func (w writeToBody) Close() error { return nil }

type writeToStore struct{ blobStore }

func (writeToStore) Get(context.Context, string) (io.ReadCloser, error) {
	return writeToBody{[]byte("object")}, nil
}

// M-13: a log restore keeps the WriteTo of the body.
func TestRestoreObjectUsesWriteTo(t *testing.T) {
	sum := sha256.Sum256([]byte("object"))
	_, err := (&Server{}).restoreObject(context.Background(), writeToStore{}, t.TempDir(), 1, logObject{Name: "o", SHA256: hex.EncodeToString(sum[:]), Size: 6})
	if err == nil || strings.Contains(err.Error(), "sequential read") || strings.Contains(err.Error(), "checksum") {
		t.Fatalf("restore object: %v", err)
	}
}
