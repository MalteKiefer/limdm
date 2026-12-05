package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// restoreFixture is a server with data, whose backup method writes an
// archive of it, and a second database to restore into.
type restoreFixture struct {
	s      *Server
	cfg    Config
	id     *age.X25519Identity
	target string // URL of the database to restore into
}

func newRestoreFixture(t *testing.T) *restoreFixture {
	t.Helper()
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	name := db.Config().ConnConfig.Database + "_rtarget"
	db.Exec(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{name}.Sanitize()+` WITH (FORCE)`)
	if _, err := db.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Skip("cannot create a second database:", err)
	}
	db.Close()
	t.Cleanup(func() {
		if c, err := pgx.Connect(context.Background(), dsn); err == nil {
			c.Exec(context.Background(), `DROP DATABASE IF EXISTS `+pgx.Identifier{name}.Sanitize()+` WITH (FORCE)`)
			c.Close(context.Background())
		}
	})
	// OpenKeys sets the package wide keys; the other tests expect theirs
	k1, k2, k3, k4, k5, k6, k7 := itemKey, itemPrevKey, itemSecrets, auditKey, auditKeyCur, auditKeys, auditKeyedFrom
	t.Cleanup(func() {
		itemKey, itemPrevKey, itemSecrets, auditKey, auditKeyCur, auditKeys, auditKeyedFrom = k1, k2, k3, k4, k5, k6, k7
	})
	cfg := Config{DatabaseURL: dsn, CADir: filepath.Join(t.TempDir(), "ca"), ReleaseDir: t.TempDir(), PublicURL: "https://mdm.test",
		SessionKey: bytes.Repeat([]byte{7}, 32)}
	s, err := OpenKeys(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	f := &restoreFixture{s: s, cfg: cfg}
	if f.target, err = withDatabase(dsn, name); err != nil {
		t.Fatal(err)
	}
	if f.id, err = age.GenerateX25519Identity(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"d1", "d2"} {
		if _, err := s.db.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ($1, 'old', now(), $1)`, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.auditAction(ctx, "admin", "test.before", "x", "before the backup", nil); err != nil {
		t.Fatal(err)
	}
	return f
}

// backup writes an archive of the server's current state and returns its path.
func (f *restoreFixture) backup(t *testing.T) string {
	t.Helper()
	name := f.s.backupName(time.Now(), "")
	var buf bytes.Buffer
	if _, err := f.s.writeArchive(context.Background(), &buf, []age.Recipient{f.id.Recipient()}, name, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// rewriteArchive decrypts src, lets edit change its entries and manifest,
// signs the manifest with signer (nil: keep the signature) and encrypts the
// result for f.id. It builds archives an older version or an attacker
// would write.
func (f *restoreFixture) rewriteArchive(t *testing.T, src, dstName string, signer crypto.Signer, edit func(entries map[string][]byte, m *backupManifest)) string {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	dec, err := age.Decrypt(in, f.id)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(dec)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	entries := map[string][]byte{}
	var order []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		entries[h.Name] = b
		order = append(order, h.Name)
	}
	var m backupManifest
	if err := json.Unmarshal(entries[manifestName], &m); err != nil {
		t.Fatal(err)
	}
	edit(entries, &m)
	if signer != nil {
		m.CommandKey = pubHex(signer)
		doc, _ := json.MarshalIndent(m, "", "  ")
		sig, err := signEd25519(signer, append([]byte(manifestDomain), doc...))
		if err != nil {
			t.Fatal(err)
		}
		entries[manifestName], entries[manifestSig] = doc, []byte(hex.EncodeToString(sig))
	}
	dst := filepath.Join(t.TempDir(), dstName)
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := age.Encrypt(out, f.id.Recipient())
	gw := gzip.NewWriter(enc)
	tw := tar.NewWriter(gw)
	written := map[string]bool{}
	write := func(n string) {
		if b, ok := entries[n]; ok && !written[n] {
			written[n] = true
			tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(b)), Typeflag: tar.TypeReg})
			tw.Write(b)
		}
	}
	for _, n := range order {
		if n != manifestName && n != manifestSig {
			write(n)
		}
	}
	for n := range entries { // added by edit
		if n != manifestName && n != manifestSig {
			write(n)
		}
	}
	write(manifestName)
	write(manifestSig)
	if err := errors.Join(tw.Close(), gw.Close(), enc.Close(), out.Close()); err != nil {
		t.Fatal(err)
	}
	return dst
}

func dropTables(entries map[string][]byte, m *backupManifest, tables ...string) {
	for _, n := range tables {
		delete(entries, "db/"+n+".tsv")
		delete(m.Files, "db/"+n+".tsv")
		for i, tb := range m.Tables {
			if tb.Name == n {
				m.Tables = append(m.Tables[:i], m.Tables[i+1:]...)
				break
			}
		}
	}
}

func (f *restoreFixture) restore(t *testing.T, archive, caDir string, force bool) error {
	t.Helper()
	open := func() (io.ReadCloser, error) { return os.Open(archive) }
	rc, _ := open()
	m, err := readArchive(rc, []age.Identity{f.id}, nil)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	return restoreArchive(context.Background(), open, []age.Identity{f.id}, m, restoreOptions{DatabaseURL: f.target, CADir: caDir, Force: force, Window: time.Hour})
}

// An archive of a version before the catalogs (migration 15) and tenants:
// the restore runs migration 15 on the restored rows inside the restore
// transaction, and the seeds of the fresh schema do not collide with it
// (C-01). A forced restore over a used database empties the tables the
// archive does not have (C-09).
func TestRestoreOlderSchema(t *testing.T) {
	f := newRestoreFixture(t)
	ctx := context.Background()
	// the source as a 0.41 server left it: no catalog rows, migrations 15 and later not run
	if _, err := f.s.db.Exec(ctx, `TRUNCATE catalogs CASCADE; DELETE FROM schema_migrations WHERE version >= 15`); err != nil {
		t.Fatal(err)
	}
	full := f.backup(t)
	old := f.rewriteArchive(t, full, filepath.Base(full), f.s.cmdKey, func(e map[string][]byte, m *backupManifest) {
		dropTables(e, m, "catalogs", "catalog_entries", "tenants", "restore_state")
		m.Server = "0.41.0"
	})
	ca := filepath.Join(t.TempDir(), "ca")
	if err := f.restore(t, old, ca, false); err != nil {
		t.Fatalf("restore of an older archive: %v", err)
	}
	target, err := pgxpool.New(ctx, f.target)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	check := func(when string) {
		t.Helper()
		var catalogs, devices, tenants int
		var m15, paused, incomplete bool
		if err := target.QueryRow(ctx, `SELECT (SELECT count(*) FROM catalogs), (SELECT count(*) FROM devices), (SELECT count(*) FROM tenants),
			EXISTS(SELECT 1 FROM schema_migrations WHERE version=15), (SELECT outbound_paused FROM restore_state), (SELECT incomplete FROM restore_state)`).
			Scan(&catalogs, &devices, &tenants, &m15, &paused, &incomplete); err != nil {
			t.Fatal(when, err)
		}
		if catalogs != 1 || devices != 2 || tenants != 1 || !m15 || !paused || incomplete {
			t.Fatalf("%s: catalogs %d devices %d tenants %d migration 15 %v paused %v incomplete %v", when, catalogs, devices, tenants, m15, paused, incomplete)
		}
		if entries, err := os.ReadDir(ca); err != nil || len(entries) == 0 {
			t.Fatalf("%s: CA directory not placed: %v", when, err)
		}
		if _, err := os.Stat(ca + ".restore"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: staged CA directory left behind: %v", when, err)
		}
	}
	check("first restore")

	// rows the restored server wrote since, in a table the archive lacks
	if _, err := target.Exec(ctx, `INSERT INTO catalogs(tenant_id, name) VALUES (1, 'Later')`); err != nil {
		t.Fatal(err)
	}
	if err := f.restore(t, old, ca, false); err == nil {
		t.Fatal("restored over a used database without -force")
	}
	if err := f.restore(t, old, ca, true); err != nil {
		t.Fatalf("forced restore: %v", err)
	}
	check("forced restore")
	asides, _ := filepath.Glob(ca + ".pre-restore-*")
	if len(asides) != 1 {
		t.Fatalf("previous CA directory not moved aside: %v", asides)
	}
}

// A migration that fails on the restored rows leaves the target as it was:
// nothing committed, no staged CA files (C-01).
func TestRestoreFailedMigrationChangesNothing(t *testing.T) {
	f := newRestoreFixture(t)
	ctx := context.Background()
	full := f.backup(t)
	// an archive that claims migration 15 has not run while its catalogs
	// table already holds the Standard catalog: migration 15 fails
	bad := f.rewriteArchive(t, full, filepath.Base(full), f.s.cmdKey, func(e map[string][]byte, m *backupManifest) {
		var keep []string
		for _, l := range strings.Split(strings.TrimSuffix(string(e["db/schema_migrations.tsv"]), "\n"), "\n") {
			if !strings.HasPrefix(l, "15\t") {
				keep = append(keep, l)
			}
		}
		e["db/schema_migrations.tsv"] = []byte(strings.Join(keep, "\n") + "\n")
		sum := sha256.Sum256(e["db/schema_migrations.tsv"])
		m.Files["db/schema_migrations.tsv"] = hex.EncodeToString(sum[:])
	})
	ca := filepath.Join(t.TempDir(), "ca")
	err := f.restore(t, bad, ca, false)
	if err == nil || !strings.Contains(err.Error(), "migration 15") {
		t.Fatalf("restore with a failing migration: %v", err)
	}
	target, err := pgxpool.New(ctx, f.target)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var devices int
	if err := target.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("failed restore committed %d devices: %v", devices, err)
	}
	for _, p := range []string{ca, ca + ".restore"} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind: %v", p, err)
		}
	}
}

// Forged and damaged archives are refused before anything is written.
func TestReadArchiveForged(t *testing.T) {
	f := newRestoreFixture(t)
	full := f.backup(t)
	name := filepath.Base(full)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]string{
		"changed entry": f.rewriteArchive(t, full, name, nil, func(e map[string][]byte, m *backupManifest) {
			e["db/devices.tsv"] = append(e["db/devices.tsv"], []byte("d9\n")...)
		}),
		"changed manifest, old signature": f.rewriteArchive(t, full, name, nil, func(e map[string][]byte, m *backupManifest) {
			e[manifestName] = bytes.Replace(e[manifestName], []byte(`"reason": "test"`), []byte(`"reason": "tset"`), 1)
		}),
		"extra entry": f.rewriteArchive(t, full, name, f.s.cmdKey, func(e map[string][]byte, m *backupManifest) {
			e["ca/extra.key"] = []byte("x")
		}),
		"path traversal": f.rewriteArchive(t, full, name, f.s.cmdKey, func(e map[string][]byte, m *backupManifest) {
			e["ca/../../etc/passwd"] = []byte("x")
			m.Files["ca/../../etc/passwd"] = fmt.Sprintf("%x", sha256.Sum256([]byte("x")))
		}),
		"missing signature": f.rewriteArchive(t, full, name, nil, func(e map[string][]byte, m *backupManifest) {
			delete(e, manifestSig)
		}),
	}
	for what, p := range cases {
		rc, _ := os.Open(p)
		_, err := readArchive(rc, []age.Identity{f.id}, nil)
		rc.Close()
		if err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	// signed by another key: intact, but the pin refuses it (BackupCommand)
	foreign := f.rewriteArchive(t, full, name, other, func(map[string][]byte, *backupManifest) {})
	rc, _ := os.Open(foreign)
	m, err := readArchive(rc, []age.Identity{f.id}, nil)
	rc.Close()
	if err != nil || m.CommandKey == pubHex(f.s.cmdKey) {
		t.Fatalf("foreign signer: %v", err)
	}
}

// The command line on a new host: verify and restore read a local file
// without opening the server, so verify leaves the CA directory and the
// database empty and the restore needs no -force (C-02). The session key
// check has its own override (C-07), the signed name must match the file
// (C-20), and an unpinned verify fails (L-02).
func TestBackupCommandNewHost(t *testing.T) {
	f := newRestoreFixture(t)
	ctx := context.Background()
	if err := f.s.saveBackupConfig(ctx, "admin", BackupConfig{Recipients: []string{f.id.Recipient().String()},
		Targets: []StoreTarget{{Name: "l", Kind: "local", Dir: t.TempDir()}}, Keep: KeepRule{Last: 1}}, "test"); err != nil {
		t.Fatal(err)
	}
	archive := f.backup(t)
	identity := filepath.Join(t.TempDir(), "age.key")
	os.WriteFile(identity, []byte(f.id.String()+"\n"), 0o600)
	ca := filepath.Join(t.TempDir(), "ca")
	t.Setenv("LIMDM_DATABASE_URL", f.target)
	t.Setenv("LIMDM_CA_DIR", ca)
	t.Setenv("LIMDM_RELEASE_DIR", t.TempDir())
	t.Setenv("LIMDM_PUBLIC_URL", "https://mdm.test")
	t.Setenv("LIMDM_AGENT_URL", "https://mdm.test:8443")
	t.Setenv("LIMDM_LOCAL_LOGIN", "true")
	t.Setenv("LIMDM_SESSION_KEY", hex.EncodeToString(bytes.Repeat([]byte{9}, 32))) // not the backup's
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := BackupCommand(ctx, log, args, &out)
		return out.String(), err
	}
	pin := pubHex(f.s.cmdKey)
	if out, err := run("verify", "-identity", identity, archive); err == nil || !strings.Contains(out, "archive intact") {
		t.Fatalf("unpinned verify: %v\n%s", err, out)
	}
	if out, err := run("verify", "-identity", identity, "-command-key", pin, archive); err != nil {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	if _, err := os.Stat(ca); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verify created the CA directory: %v", err)
	}
	target, err := pgxpool.New(ctx, f.target)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	var tables int
	if err := target.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname='public'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("verify created %d tables: %v", tables, err)
	}
	if _, err := run("restore-test", "-identity", identity, archive); err == nil {
		t.Fatal("restore-test opened a server without keys")
	}
	if _, err := os.Stat(ca); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore-test created the CA directory: %v", err)
	}
	// renamed: an older archive copied over a newer name
	renamed := filepath.Join(t.TempDir(), "limdm-mdm-test-29991231T000000Z.lbk")
	b, _ := os.ReadFile(archive)
	os.WriteFile(renamed, b, 0o600)
	if _, err := run("restore", "-identity", identity, "-command-key", pin, "-ignore-session-key", renamed); err == nil || !strings.Contains(err.Error(), "copied over") {
		t.Fatalf("restored an archive under another name: %v", err)
	}
	if _, err := run("restore", "-identity", identity, "-command-key", pin, "-force", archive); err == nil || !strings.Contains(err.Error(), "-ignore-session-key") {
		t.Fatalf("-force passed the session key check: %v", err)
	}
	t.Setenv("LIMDM_SESSION_KEY", hex.EncodeToString(bytes.Repeat([]byte{9}, 32))+","+hex.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	out, err := run("restore", "-identity", identity, "-command-key", pin, archive)
	if err != nil {
		t.Fatalf("restore on a new host: %v\n%s", err, out)
	}
	var restored int
	if err := target.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='tenant.restored' AND tenant_id=1`).Scan(&restored); err != nil || restored != 1 {
		t.Fatalf("tenant.restored entries %d: %v", restored, err)
	}
	if !strings.Contains(out, "paused") {
		t.Fatalf("restore output does not mention the paused outbound jobs:\n%s", out)
	}
	// the package upgrade hook on the restored host: no backup, no failure
	if out, err := run("create", "-reason", "upgrade", "-if-configured"); err != nil || !strings.Contains(out, "paused after a restore") {
		t.Fatalf("upgrade backup while paused: %v\n%s", err, out)
	}
	if out, err := run("resume"); err != nil || !strings.Contains(out, "resumed") {
		t.Fatalf("resume: %v\n%s", err, out)
	}
	if out, err := run("resume"); err != nil || !strings.Contains(out, "not paused") {
		t.Fatalf("second resume: %v\n%s", err, out)
	}
	var actor string
	if err := target.QueryRow(ctx, `SELECT actor FROM audit_log WHERE action='backup.resume_outbound'`).Scan(&actor); err != nil || !strings.HasPrefix(actor, "cli:") {
		t.Fatalf("resume audit actor %q: %v", actor, err)
	}
}

// Replay re-applies only entries that continue the backup's audit chain;
// a forged entry and those after it go to the manual list (C-21).
func TestVerifyReplay(t *testing.T) {
	f := newRestoreFixture(t)
	ctx := context.Background()
	var head auditHead
	var hash []byte
	if err := f.s.db.QueryRow(ctx, `SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&head.ID, &hash); err != nil {
		t.Fatal(err)
	}
	head.Hash = hex.EncodeToString(hash)
	for _, d := range []string{"d1", "d2"} {
		if err := f.s.auditAction(ctx, "admin", "device.retire", d, "client certificate revoked", nil); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := f.s.db.Query(ctx, `SELECT id, at, actor, action, target, detail, prev, hash, tenant_id FROM audit_log WHERE id > $1 ORDER BY id`, head.ID)
	if err != nil {
		t.Fatal(err)
	}
	var export bytes.Buffer
	enc := json.NewEncoder(&export)
	for rows.Next() {
		var a auditRow
		if err := rows.Scan(&a.ID, &a.At, &a.Actor, &a.Action, &a.Target, &a.Detail, &a.Prev, &a.Hash, &a.Tenant); err != nil {
			t.Fatal(err)
		}
		enc.Encode(auditLine{ID: a.ID, AtUS: a.At.UnixMicro(), Actor: a.Actor, Action: a.Action, Target: a.Target, Detail: a.Detail,
			Prev: hex.EncodeToString(a.Prev), Hash: hex.EncodeToString(a.Hash), Tenant: a.Tenant})
	}
	rows.Close()
	// the same entries twice (export and syslog copy) count once
	_, lines, err := parseReplayLines(io.MultiReader(bytes.NewReader(export.Bytes()), bytes.NewReader(export.Bytes())))
	if err != nil || len(lines) != 2 {
		t.Fatalf("parse: %d %v", len(lines), err)
	}
	if got := verifyReplay(head, lines); got != head.ID+2 {
		t.Fatalf("authentic chain verified up to %d, want %d", got, head.ID+2)
	}
	forged := strings.Replace(export.String(), `"target":"d2"`, `"target":"d3"`, 1)
	_, lines, _ = parseReplayLines(strings.NewReader(forged))
	if got := verifyReplay(head, lines); got != head.ID+1 {
		t.Fatalf("forged entry verified: up to %d", got)
	}
	entries, _ := parseReplay(strings.NewReader("{\"id\":9,\"action\":\"a\"}\n{\"id\":3,\"action\":\"b\"}\n{\"id\":9,\"action\":\"a\"}\n"))
	if len(entries) != 2 || entries[0].ID != 3 {
		t.Fatalf("not sorted and deduplicated: %+v", entries)
	}
}

func TestSameDatabase(t *testing.T) {
	if !sameDatabase("postgres://u@h/db?sslmode=disable", "postgres://u@h:5432/db") {
		t.Fatal("default port not recognised")
	}
	if sameDatabase("postgres://u@h/db", "postgres://u@h/db_restore_test") {
		t.Fatal("different databases taken as one")
	}
}

func TestMissingSessionKeys(t *testing.T) {
	newKey, oldKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	newID, oldID := sessionKeyID(newKey), sessionKeyID(oldKey)
	during := &backupManifest{SessionKeyID: newID, SessionKeyIDs: []string{newID, oldID}} // made during a reseal
	legacy := &backupManifest{SessionKeyID: oldID}                                        // no list: older archive
	for _, c := range []struct {
		name string
		cfg  Config
		m    *backupManifest
		want []string
	}{
		{"new only, archive needs both", Config{SessionKey: newKey}, during, []string{oldID}},
		{"new and old", Config{SessionKey: newKey, OldSessionKeys: [][]byte{oldKey}}, during, nil},
		{"old first", Config{SessionKey: oldKey, OldSessionKeys: [][]byte{newKey}}, during, nil},
		{"legacy archive, key held as old", Config{SessionKey: newKey, OldSessionKeys: [][]byte{oldKey}}, legacy, nil},
		{"legacy archive, key missing", Config{SessionKey: newKey}, legacy, []string{oldID}},
	} {
		if got := missingSessionKeys(c.cfg, c.m); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
