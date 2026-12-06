package server

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// Reading, verifying and restoring archives (https://docs.limdm.com/operations/backup/).

// readArchive decrypts an archive and passes every data entry to fn (nil
// reads only). It checks every entry against the manifest and the manifest
// signature, and returns the manifest only when all of it holds.
func readArchive(r io.Reader, ids []age.Identity, fn func(name string, body io.Reader) error) (*backupManifest, error) {
	dec, err := age.Decrypt(r, ids...)
	if err != nil {
		return nil, fmt.Errorf("decrypt (wrong identity?): %w", err)
	}
	gz, err := gzip.NewReader(dec)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	seen := map[string]string{}
	var doc, sig []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || !validEntry(hdr.Name) {
			return nil, fmt.Errorf("archive: unexpected entry %q", hdr.Name)
		}
		switch hdr.Name {
		case manifestName:
			doc, err = io.ReadAll(io.LimitReader(tr, 64<<20))
		case manifestSig:
			sig, err = io.ReadAll(io.LimitReader(tr, 1024))
		default:
			if _, dup := seen[hdr.Name]; dup {
				return nil, fmt.Errorf("archive: %s twice", hdr.Name)
			}
			h := sha256.New()
			body := io.TeeReader(tr, h)
			if fn != nil {
				err = fn(hdr.Name, body)
			}
			if err == nil {
				_, err = io.Copy(io.Discard, body)
			}
			seen[hdr.Name] = hex.EncodeToString(h.Sum(nil))
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", hdr.Name, err)
		}
	}
	if doc == nil || sig == nil {
		return nil, errors.New("archive: manifest or signature missing (incomplete archive?)")
	}
	var m backupManifest
	if err := json.Unmarshal(doc, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if m.Format != backupFormat || m.Database != "copy-text-v1" {
		return nil, fmt.Errorf("archive format %d (%s) is not supported by this version", m.Format, m.Database)
	}
	pub, err := hex.DecodeString(m.CommandKey)
	rawSig, err2 := hex.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, append([]byte(manifestDomain), doc...), rawSig) {
		return nil, errors.New("manifest signature invalid")
	}
	for name, want := range m.Files {
		if got, ok := seen[name]; !ok || got != want {
			return nil, fmt.Errorf("%s: missing or changed", name)
		}
	}
	if len(seen) != len(m.Files) {
		return nil, errors.New("archive has entries the manifest does not list")
	}
	return &m, nil
}

var entryRe = regexp.MustCompile(`^(manifest\.json|manifest\.sig|db/[a-z0-9_]+\.tsv|(ca|artifacts)/[A-Za-z0-9._/-]+)$`)

func validEntry(name string) bool {
	return entryRe.MatchString(name) && path.Clean(name) == name && !strings.Contains(name, "..")
}

func readIdentities(file string) ([]age.Identity, error) {
	if file == "" {
		return nil, errors.New("-identity FILE (age private key) is required")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return age.ParseIdentities(f)
}

// openArchive opens a local file, or an archive by name on a target of the
// server configuration (from).
func openArchive(ctx context.Context, s *Server, from, name string) (io.ReadCloser, error) {
	if from == "" {
		return os.Open(name)
	}
	if s == nil {
		return nil, errors.New("-from needs the server database (use a local file on a new host)")
	}
	cfg, err := s.backupConfig(ctx, s.db)
	if err != nil {
		return nil, err
	}
	for _, t := range cfg.Targets {
		if t.Name == from {
			st, err := s.openStore(t)
			if err != nil {
				return nil, err
			}
			return st.Get(ctx, path.Base(name))
		}
	}
	return nil, fmt.Errorf("no target %q", from)
}

// restoreOptions control a restore.
type restoreOptions struct {
	DatabaseURL     string
	CADir           string
	Force           bool // restore into a database and CA directory in use
	IgnoreInstances bool // restore although server instances sent a heartbeat a moment ago
	Window          time.Duration
	SkipCA          bool // restore-test: CA files go to CADir, a temporary directory
	Locked          bool // the caller holds restoreLocks for the whole restore (BackupCommand)
	Out             io.Writer
}

// Log prints a note of the restore.
func (o restoreOptions) Log(msg string) {
	if o.Out != nil {
		fmt.Fprintln(o.Out, msg)
	}
}

// pausedReason is restore_state.paused_reason after a restore: outbound
// jobs (outboundScope) wait for
// a global admin to resume them, so a restored copy does not act as
// production (a drill host would write to production targets).
const pausedReason = "restore"

// restoreArchive loads an archive into an empty database and CA directory.
// The database is replaced in one transaction: every table of this
// version is emptied (the append only guards of audit_log and device_events
// refuse truncation, so user triggers are off meanwhile), schema.sql puts
// its seeds back as an upgrade from the backup's version finds them, the
// archive's tables are loaded, and the schema and the migrations newer than
// the archive run on the restored rows, all before the commit: a failing
// migration leaves the database as it was. A restore window lets devices
// that renewed their certificate after the backup in again (deviceAuth,
// restoreRepin). restore_state marks the restore incomplete until the CA
// directory is in place (the server refuses to start meanwhile) and pauses
// the outbound jobs.
func restoreArchive(ctx context.Context, open func() (io.ReadCloser, error), ids []age.Identity, m *backupManifest, o restoreOptions) error {
	// ca/ would stage into the directory itself (H-1)
	o.CADir = filepath.Clean(o.CADir)
	if !filepath.IsAbs(o.CADir) {
		return errors.New("the CA directory must be an absolute path (LIMDM_CA_DIR or -ca)")
	}
	if err := ensureEmptyDir(o.CADir, o.Force); err != nil {
		return err
	}
	// checked before anything changes: the CA files are staged next to the
	// directory and renamed into place, which a mount point refuses
	if err := refuseMountPoint(o.CADir); err != nil {
		return err
	}
	pc, err := pgxPoolConfig(o.DatabaseURL, 4)
	if err != nil {
		return err
	}
	db, err := newPool(ctx, pc)
	if err != nil {
		return err
	}
	defer db.Close()
	// the locks and the instance check come before the schema: a running
	// older instance must not see this version's migrations (L-23)
	if !o.Locked {
		unlock, err := restoreLocks(ctx, db)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if !o.IgnoreInstances {
		var live int
		var have bool
		if err := db.QueryRow(ctx, `SELECT to_regclass('server_instances') IS NOT NULL`).Scan(&have); err != nil {
			return err
		}
		if have {
			if err := db.QueryRow(ctx, `SELECT count(*) FROM server_instances WHERE seen_at > now() - interval '1 minute'`).Scan(&live); err != nil {
				return err
			}
		}
		if live > 0 {
			return fmt.Errorf("%d server instances sent a heartbeat in the last minute; stop every instance before the restore (or -ignore-instances)", live)
		}
	}
	if err := migrate(ctx, db); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	var used bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM devices) OR EXISTS(SELECT 1 FROM audit_log)`).Scan(&used); err != nil {
		return err
	}
	if used && !o.Force {
		return errors.New("the database already holds devices or audit entries; restore into a new, empty database (or -force)")
	}
	// staged holds the CA files of a committed restore until they are in
	// place, and may be their only copy then: this run writes to fresh and
	// replaces staged only after its own commit (L-9)
	staged := o.CADir + ".restore"
	fresh := staged + ".new"
	// a committed restore whose swap failed has its CA files only in
	// fresh: they become staged before this run empties fresh
	if _, incomplete, err := restoreFlags(ctx, db); err != nil {
		return err
	} else if incomplete && !dirExists(staged) && dirExists(fresh) {
		if err := os.Rename(fresh, staged); err != nil {
			return err
		}
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// idle while the CA files and packages of the archive are written; a
	// table lock held by a forgotten client fails the restore, not stalls it
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = 0; SET LOCAL idle_in_transaction_session_timeout = 0; SET LOCAL lock_timeout = '30s'`); err != nil {
		return err
	}
	current, err := dbTables(ctx, tx)
	if err != nil {
		return err
	}
	cols := map[string][]string{}
	var all []string // every table of this version but the per database ones
	for _, t := range current {
		cols[t.Name] = t.Columns
		if !slices.Contains(backupSkip, t.Name) {
			all = append(all, pgx.Identifier{t.Name}.Sanitize())
		}
	}
	var names []string
	for _, t := range m.Tables {
		have, ok := cols[t.Name]
		if !ok || slices.Contains(backupSkip, t.Name) {
			return fmt.Errorf("table %s of the backup does not exist in this version", t.Name)
		}
		for _, c := range t.Columns {
			if !slices.Contains(have, c) {
				return fmt.Errorf("column %s.%s of the backup does not exist in this version", t.Name, c)
			}
		}
		names = append(names, pgx.Identifier{t.Name}.Sanitize())
	}
	triggers := func(state string) error {
		for _, n := range all {
			if _, err := tx.Exec(ctx, `ALTER TABLE `+n+` `+state+` TRIGGER USER`); err != nil {
				return err
			}
		}
		return nil
	}
	// all tables, not only the archive's: rows of tables the backup's
	// version did not have (seeds of newer migrations, or live rows under
	// -force) would collide with the migrations that run below
	if err := triggers("DISABLE"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `TRUNCATE `+strings.Join(all, ", ")+` RESTART IDENTITY CASCADE`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, schema); err != nil { // the default tenant
		return fmt.Errorf("apply schema: %w", err)
	}
	if err := triggers("DISABLE"); err != nil { // schema.sql may create triggers again
		return err
	}
	for i := len(names) - 1; i >= 0; i-- { // seeds the archive brings itself
		if _, err := tx.Exec(ctx, `DELETE FROM `+names[i]); err != nil {
			return err
		}
	}
	// foreign keys are checked at the end of the load, not per row: the
	// table order of an older archive predates later references (the
	// tenant_id columns, B-1), and DISABLE TRIGGER USER leaves the
	// referential checks on
	fks, err := deferForeignKeys(ctx, tx)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(fresh); err != nil {
		return err
	}
	// uploaded packages land next to the CA directory; nothing of a failed
	// or unverified restore stays behind, and staged is kept once the
	// database is committed: then it may be the only copy of the CA
	artDir := filepath.Join(filepath.Dir(o.CADir), "artifacts.restore")
	if !o.SkipCA {
		if err := os.RemoveAll(artDir); err != nil {
			return err
		}
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(fresh)
			if !o.SkipCA {
				os.RemoveAll(artDir)
			}
		}
	}()
	byName := map[string]backupTable{}
	for _, t := range m.Tables {
		byName[t.Name] = t
	}
	rc, err := open()
	if err != nil {
		return err
	}
	defer rc.Close()
	// hashed as BackupCommand does: the archive's own row gets its sum
	h := sha256.New()
	sum := &countWriter{w: h}
	m2, err := readArchive(io.TeeReader(rc, sum), ids, func(name string, body io.Reader) error {
		dir, rest, _ := strings.Cut(name, "/")
		switch dir {
		case "db":
			t, ok := byName[strings.TrimSuffix(rest, ".tsv")]
			if !ok {
				return errors.New("table not in the manifest")
			}
			if t.Name == "device_logs" {
				return restoreLogs(ctx, tx, body, t.Columns)
			}
			_, err := tx.Conn().PgConn().CopyFrom(ctx, body, `COPY `+pgx.Identifier{t.Name}.Sanitize()+` (`+columnList(t.Columns)+`) FROM STDIN`)
			return err
		case "ca":
			return writeStaged(filepath.Join(fresh, filepath.FromSlash(rest)), body, true)
		case "artifacts":
			if o.SkipCA {
				return nil
			}
			// next to the CA directory; the operator moves them (https://docs.limdm.com/operations/backup/)
			return writeStaged(filepath.Join(artDir, filepath.FromSlash(rest)), body, true)
		}
		return nil
	})
	if err == nil {
		_, err = io.Copy(sum, rc) // age's trailing bytes
	}
	if err != nil {
		return err
	}
	// the archive is opened twice: the second read must be the archive
	// whose signer and version were checked
	if !reflect.DeepEqual(m, m2) {
		return errors.New("the archive changed between verification and restore")
	}
	for _, d := range []string{fresh, artDir} {
		if err := syncTree(d); err != nil {
			return err
		}
	}
	for seq, v := range m.Sequences {
		if _, err := tx.Exec(ctx, `SELECT setval(to_regclass($1), $2) WHERE to_regclass($1) IS NOT NULL`, pgx.Identifier{seq}.Sanitize(), v); err != nil {
			return fmt.Errorf("sequence %s: %w", seq, err)
		}
	}
	if err := fks(); err != nil {
		return fmt.Errorf("the archive's rows do not satisfy the foreign keys: %w", err)
	}
	if err := triggers("ENABLE"); err != nil {
		return err
	}
	if err := upgradeRestored(ctx, tx); err != nil {
		return fmt.Errorf("migrate the restored data (nothing was changed): %w", err)
	}
	// the archive holds its own run as running (startRow commits it before
	// the snapshot), and runs of other processes may be cut off: neither
	// runs on the restored host. The own run gets the archive's sum and
	// size and counts as verified: this restore has just checked it end to
	// end, and the weekly verify would find no target and call it damaged
	if _, err := tx.Exec(ctx, `UPDATE backups SET status='ok', finished_at=greatest(started_at, $2), sha256=$3, size=$4, verified_at=now(), verify_error=''
		WHERE name=$1 AND status='running'`,
		m.Name, m.CreatedAt, hex.EncodeToString(h.Sum(nil)), sum.n); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE backups SET status='failed', error='interrupted: still running when the backup was taken', finished_at=now() WHERE status='running'`); err != nil {
		return err
	}
	if err := pauseOutbound(ctx, tx, pausedReason); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE restore_state SET backup_name=$1, backup_at=$2, restored_at=now(), window_until=now() + make_interval(secs => $3), incomplete=true`,
		m.Name, m.CreatedAt, o.Window.Seconds()); err != nil {
		return err
	}
	// limdm-server 0.46 and older know neither the pause nor the incomplete
	// mark: they refuse to start on the restored database (M-5)
	if err := guardOldBinaries(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	err = os.RemoveAll(staged)
	if err == nil {
		err = os.Rename(fresh, staged)
	}
	if err != nil {
		return fmt.Errorf("database restored, but the CA files stay in %s; do not start the server (it refuses while the restore is incomplete): "+
			"fix the cause and run the restore again with -force: %w", fresh, err)
	}
	aside, err := placeCA(staged, o.CADir, time.Now())
	if err != nil {
		return fmt.Errorf("database restored, but moving the CA files into %s failed; they are in %s. Do not start the server (it refuses while the restore is incomplete): "+
			"fix the cause and run the restore again with -force: %w", o.CADir, staged, err)
	}
	if aside != "" {
		o.Log("previous CA directory moved to " + aside + "; it holds the old private keys: shred it once the restored server runs")
	}
	if dirExists(artDir) {
		// as placeStaged does for the CA files
		if err := chownLike(artDir, filepath.Dir(o.CADir)); err != nil {
			return err
		}
	}
	if _, err := db.Exec(ctx, `UPDATE restore_state SET incomplete=false`); err != nil {
		return fmt.Errorf("CA directory placed, but clearing the incomplete mark failed (UPDATE restore_state SET incomplete=false): %w", err)
	}
	return nil
}

// deferForeignKeys makes every foreign key of the schema deferred for the
// rest of tx and returns the function that checks the rows loaded since
// and makes the keys as they were. ALTER TABLE refuses a table with
// pending checks, so it runs before anything else alters a table.
func deferForeignKeys(ctx context.Context, tx pgx.Tx) (func() error, error) {
	rows, err := tx.Query(ctx, `SELECT format('ALTER TABLE %s ALTER CONSTRAINT %I', conrelid::regclass, conname) FROM pg_constraint
		WHERE contype='f' AND conparentid=0 AND NOT condeferrable AND connamespace=current_schema()::regnamespace`)
	if err != nil {
		return nil, err
	}
	alters, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, a := range alters {
		if _, err := tx.Exec(ctx, a+` DEFERRABLE INITIALLY DEFERRED`); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL DEFERRED`); err != nil {
		return nil, err
	}
	return func() error {
		if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
			return err
		}
		for _, a := range alters {
			if _, err := tx.Exec(ctx, a+` NOT DEFERRABLE`); err != nil {
				return err
			}
		}
		return nil
	}, nil
}

// restoreLockWait is how long a restore waits for the locks.
var restoreLockWait = 30 * time.Second

// restoreLocks takes the startup and the backup lock: no instance may
// start, rotate keys or run a backup during a restore.
func restoreLocks(ctx context.Context, db *pgxpool.Pool) (func(), error) {
	const busy = "a server instance holds the startup or backup lock; stop every instance before the restore: %w"
	unlockStartup, err := clusterLock(ctx, db, lockStartup, restoreLockWait)
	if err != nil {
		return nil, fmt.Errorf(busy, err)
	}
	unlockBackup, err := clusterLock(ctx, db, lockBackup, restoreLockWait)
	if err != nil {
		unlockStartup()
		return nil, fmt.Errorf(busy, err)
	}
	return func() { unlockBackup(); unlockStartup() }, nil
}

// upgradeRestored brings restored rows to this version inside the restore
// transaction, as an upgrade from the backup's version does: schema.sql,
// then the migrations missing from the archive's schema_migrations.
func upgradeRestored(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, schema); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	for _, mg := range migrations {
		var done bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)`, mg.version).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		if err := mg.run(ctx, tx); err != nil {
			return fmt.Errorf("migration %d: %w", mg.version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1)`, mg.version); err != nil {
			return err
		}
	}
	return nil
}

// refuseMountPoint refuses a CA directory that is a mount point (a shared
// volume of a high availability setup, a bind mount): renaming it aside or
// into place fails there, after the database was replaced.
func refuseMountPoint(dir string) error {
	real, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var mount bool
	if info, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		// a bind mount of the same filesystem keeps st_dev, and a btrfs
		// subvolume changes it without being a mount point (M-9)
		mount = mountPointIn(info, real)
	} else {
		st, err := os.Stat(real)
		if err != nil {
			return err
		}
		parent, err := os.Stat(filepath.Dir(real))
		if err != nil {
			return err
		}
		a, ok1 := st.Sys().(*syscall.Stat_t)
		b, ok2 := parent.Sys().(*syscall.Stat_t)
		mount = ok1 && ok2 && a.Dev != b.Dev
	}
	if mount {
		return fmt.Errorf("%s is a mount point, which the restore cannot replace: restore into a local directory with -ca DIR, then copy its files onto the volume (https://docs.limdm.com/operations/backup/)", dir)
	}
	return nil
}

// mountUnesc undoes the octal escapes of a mountinfo path.
var mountUnesc = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// mountPointIn tells whether dir is the mount point of a line of
// /proc/self/mountinfo (field 5).
func mountPointIn(mountinfo []byte, dir string) bool {
	for _, l := range strings.Split(string(mountinfo), "\n") {
		if f := strings.Fields(l); len(f) > 4 && mountUnesc.Replace(f[4]) == dir {
			return true
		}
	}
	return false
}

// syncTree flushes the directories below dir, deepest first, so the
// entries of files written with writeStaged(sync) survive a power loss.
func syncTree(dir string) error {
	var dirs []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, p)
		}
		return err
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := syncDir(dirs[i]); err != nil {
			return err
		}
	}
	return nil
}

// restoreLogs loads device_logs: a new database has none of its daily
// partitions, so the rows go to a temporary table first and the
// partitions of their days are created before they move over.
func restoreLogs(ctx context.Context, tx pgx.Tx, body io.Reader, cols []string) error {
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE restore_logs (LIKE device_logs) ON COMMIT DROP`); err != nil {
		return err
	}
	list := columnList(cols)
	if _, err := tx.Conn().PgConn().CopyFrom(ctx, body, `COPY restore_logs (`+list+`) FROM STDIN`); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT date_trunc('day', at, 'UTC') FROM restore_logs`)
	if err != nil {
		return err
	}
	days, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return err
	}
	for _, d := range days {
		if err := ensureLogPartitions(ctx, tx, d, d); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO device_logs (`+list+`) SELECT `+list+` FROM restore_logs`)
	return err
}

// ensureEmptyDir accepts a missing or empty directory (or any with force).
func ensureEmptyDir(dir string, force bool) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) || err == nil && (len(entries) == 0 || force) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%s is not empty; restore into an empty CA directory (or -force)", dir)
}

// writeStaged writes a new file; with sync it is on disk when it returns
// (restored keys must survive a power loss; a backup's temporary copy
// need not).
func writeStaged(dst string, body io.Reader, sync ...bool) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil { //nolint:gosec // validEntry names below a staging directory
		return err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // validEntry names below a staging directory
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, body); err != nil {
		f.Close()
		return err
	}
	if len(sync) > 0 && sync[0] {
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

// placeCA is placeStaged; a test makes it fail after the commit.
var placeCA = placeStaged

// placeStaged puts the verified CA directory in place with one rename. A
// directory that is not empty (restore -force) is moved aside first, to
// dir.pre-restore-<UTC time>, and its path returned: files of the old key
// generations must not mix with the restored ones.
func placeStaged(staged, dir string, now time.Time) (aside string, err error) {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return "", err
	case len(entries) == 0:
		if err := os.Remove(dir); err != nil {
			return "", err
		}
	default:
		aside = dir + ".pre-restore-" + now.UTC().Format("20060102T150405Z")
		if err := os.Rename(dir, aside); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return aside, err
	}
	// a restore run as root hands the files to the owner of the state
	// directory (the service user, systemd StateDirectory=), as the
	// replaced directory had them
	if err := chownLike(staged, filepath.Dir(dir)); err != nil {
		return aside, err
	}
	if err := os.Rename(staged, dir); err != nil {
		if aside != "" { // put the old directory back
			err = errors.Join(err, os.Rename(aside, dir))
		}
		return "", err
	}
	return aside, syncDir(filepath.Dir(dir))
}

// chownLike gives everything below dir the owner and group of ref; only
// root can, and needs to. Through os.Root: no symlink leads outside dir.
func chownLike(dir, ref string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(ref)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return root.Lchown(p, int(sys.Uid), int(sys.Gid))
	})
}

// restoreRepin lets a device in whose certificate is newer than the
// restored backup: while the restore window is open, a certificate of our
// CA (verifyDevice checked the chain) issued after the backup becomes the
// device's pinned certificate. Retired and unknown devices stay out. Only
// a certificate that outlives the pinned one replaces it, so an older
// certificate of the same device (a stolen one, say) cannot take the pin
// back from the newest one.
func (s *Server) restoreRepin(ctx context.Context, id string, leaf *x509.Certificate) bool {
	var backupAt time.Time
	if err := s.db.QueryRow(ctx, `SELECT backup_at FROM restore_state WHERE window_until > now()`).Scan(&backupAt); err != nil {
		return false
	}
	// device certificates start five minutes before their issue (ca.go),
	// in whole seconds
	if leaf.NotBefore.Add(5 * time.Minute).Before(backupAt.Truncate(time.Second)) {
		return false
	}
	serial := leaf.SerialNumber.Text(16)
	err := s.auditAction(ctx, "device:"+id, "device.cert_repin", id,
		fmt.Sprintf("certificate %s issued %s, after the restored backup of %s, pinned during the restore window", serial, leaf.NotBefore.UTC().Format(time.RFC3339), backupAt.UTC().Format(time.RFC3339)),
		func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE devices SET cert_serial=$2, cert_not_after=$3, pending_serial=NULL, pending_not_after=NULL WHERE id=$1 AND NOT retired AND cert_not_after < $3`,
				id, serial, leaf.NotAfter)
			if err == nil && tag.RowsAffected() == 0 {
				err = pgx.ErrNoRows
			}
			return err
		})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		s.log.Error("pin renewed device certificate after restore", "device", id, "err", err)
	}
	return err == nil
}

// ---- replay after a restore ----

// replayEntry is an audit entry from an export or a syslog copy.
type replayEntry struct {
	ID                     int64
	Action, Target, Detail string
}

var (
	sdParamRe = regexp.MustCompile(`([a-z_]+)="((?:[^"\\]|\\.)*)"`)
	sdUnesc   = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\]`, `]`)
)

// parseReplay reads audit entries as JSON Lines (console export) or as
// RFC 5424 syslog messages the server forwarded (syslog.go), sorted by id
// and each id once.
func parseReplay(r io.Reader) ([]replayEntry, error) {
	out, _, err := parseReplayLines(r)
	return out, err
}

// parseReplayLines is parseReplay that also returns the hashed values of
// the JSON Lines entries by id (verifyReplay).
func parseReplayLines(r io.Reader) ([]replayEntry, map[int64]auditLine, error) {
	lines := map[int64]auditLine{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	var out []replayEntry
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		switch {
		case len(line) == 0:
		case line[0] == '{':
			var l auditLine
			if err := json.Unmarshal(line, &l); err != nil {
				return nil, nil, err
			}
			if prev, dup := lines[l.ID]; dup && !reflect.DeepEqual(prev, l) {
				return nil, nil, fmt.Errorf("audit entry #%d twice with different content", l.ID)
			}
			lines[l.ID] = l
			out = append(out, replayEntry{l.ID, l.Action, l.Target, l.Detail})
		default:
			i := bytes.Index(line, []byte("[limdm@32473 "))
			if i < 0 || !bytes.Contains(line[:i], []byte(" audit ")) {
				continue // device events and foreign lines
			}
			end := i
			for j := i; j < len(line); j++ { // the structured data ends at an unescaped ]
				if line[j] == '\\' {
					j++
					continue
				}
				if line[j] == ']' {
					end = j
					break
				}
			}
			e := replayEntry{Detail: strings.TrimSpace(string(line[min(end+1, len(line)):]))}
			for _, p := range sdParamRe.FindAllSubmatch(line[i:end], -1) {
				v := sdUnesc.Replace(string(p[2]))
				switch string(p[1]) {
				case "id":
					e.ID, _ = strconv.ParseInt(v, 10, 64)
				case "action":
					e.Action = v
				case "target":
					e.Target = v
				}
			}
			if e.ID != 0 {
				out = append(out, e)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	// sorted and once per id: an export and a syslog copy may overlap
	slices.SortStableFunc(out, func(a, b replayEntry) int { return cmp.Compare(a.ID, b.ID) })
	return slices.CompactFunc(out, func(a, b replayEntry) bool { return a.ID == b.ID }), lines, nil
}

// verifyReplay returns the last id up to which the entries continue the
// audit chain of the backup: from head on, each JSON Lines entry's hash is
// recomputed with the restored audit keys (load them first). The chain
// ends at the first gap or mismatch; syslog copies carry no hash. Entries
// up to the result are authentic, later ones are not proven.
func verifyReplay(head auditHead, lines map[int64]auditLine) int64 {
	prev, err := hex.DecodeString(head.Hash)
	if err != nil {
		return head.ID
	}
	id := head.ID
	for {
		l, ok := lines[id+1]
		if !ok {
			return id
		}
		p, err1 := hex.DecodeString(l.Prev)
		h, err2 := hex.DecodeString(l.Hash)
		if err1 != nil || err2 != nil || !bytes.Equal(p, prev) ||
			!hmac.Equal(h, auditHash(auditKeys.keyFor(l.ID), p, time.UnixMicro(l.AtUS), auditFields(l.Actor, l.Action, l.Target, l.Detail, l.Tenant)...)) {
			return id
		}
		prev, id = h, id+1
	}
}

// replayPlan splits the replay entries into those to apply and those to
// review by hand. A verified entry is applied as its hashed JSON Lines
// entry says, never as a syslog copy of the same id says (M-1).
func replayPlan(entries []replayEntry, lines map[int64]auditLine, head auditHead, unverified bool) (apply, manual []replayEntry) {
	upTo := verifyReplay(head, lines)
	for _, e := range entries {
		switch {
		case e.ID <= upTo:
			if l, ok := lines[e.ID]; ok {
				e = replayEntry{l.ID, l.Action, l.Target, l.Detail}
			}
			apply = append(apply, e)
		case unverified:
			apply = append(apply, e)
		case e.ID > head.ID:
			manual = append(manual, e)
		}
	}
	return apply, manual
}

// hexPrefixRe is the token hash prefix of a token.revoke entry; LIKE
// wildcards in a forged entry must not match every token.
var hexPrefixRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// replay applies the revocations among entries written after the backup
// (id above the backup's audit head) and returns the entries it did not
// apply for a manual review.
func (s *Server) replay(ctx context.Context, actor string, head int64, entries []replayEntry) (applied int, manual []replayEntry, err error) {
	for _, e := range entries {
		if e.ID <= head {
			continue
		}
		var sql string
		var args []any
		switch e.Action {
		case "device.retire":
			sql, args = `UPDATE devices SET retired=true, cert_serial='', pending_serial=NULL WHERE id=$1 AND NOT retired`, []any{e.Target}
		case "device.delete":
			sql, args = `UPDATE devices SET retired=true, cert_serial='', pending_serial=NULL WHERE id=$1 AND NOT retired`, []any{e.Target}
		case "token.revoke":
			if !hexPrefixRe.MatchString(e.Target) {
				manual = append(manual, e)
				continue
			}
			sql, args = `DELETE FROM enroll_tokens WHERE starts_with(encode(token_hash, 'hex'), $1)`, []any{e.Target}
		case "wg.peer.revoke":
			// "KIND ADDRESS: why" (wgRevoke): a peer revoked after the
			// backup must not come back with it
			kind, rest, _ := strings.Cut(e.Detail, " ")
			addr, _, _ := strings.Cut(rest, ":")
			sql, args = `UPDATE wg_peers SET revoked_at=now() WHERE revoked_at IS NULL AND kind=$1 AND host(address)=$2
				AND coalesce(device_id, login, left(encode(token_hash, 'hex'), 12), '')=$3`, []any{kind, addr, e.Target}
		case "api_token.revoke":
			sql, args = `UPDATE api_tokens SET revoked_at=now() WHERE prefix=$1 AND revoked_at IS NULL`, []any{strings.TrimPrefix(e.Detail, "prefix=")}
		default:
			manual = append(manual, e)
			continue
		}
		if err := s.auditAction(ctx, actor, "backup.replay", e.Target, fmt.Sprintf("%s from audit entry #%d applied again after the restore", e.Action, e.ID), func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, sql, args...)
			if err == nil && tag.RowsAffected() > 0 && strings.HasPrefix(sql, "UPDATE devices SET retired=true") {
				err = retireHistory(ctx, tx, e.Target) // comphistory.go
			}
			return err
		}); err != nil {
			return applied, manual, err
		}
		applied++
	}
	return applied, manual, nil
}

// ---- command line ----

// BackupCommand runs limdm-server backup SUBCOMMAND (https://docs.limdm.com/operations/backup/).
func BackupCommand(ctx context.Context, log *slog.Logger, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(backupUsage)
	}
	fs := flag.NewFlagSet("backup "+args[0], flag.ContinueOnError)
	reason := fs.String("reason", "manual", "why this backup runs (create), e.g. upgrade")
	ifConfigured := fs.Bool("if-configured", false, "create: do nothing when no recipient or target is set (package upgrade hook)")
	from := fs.String("from", "", "target name: read the archive from this target instead of a local file (needs the server's keys)")
	identity := fs.String("identity", "", "age identity file (private key) that decrypts the archive")
	cmdKey := fs.String("command-key", "", "expected command key (hex) that signed the manifest")
	dbURL := fs.String("db", "", "database URL to restore into (default LIMDM_DATABASE_URL; restore-test: a scratch database)")
	caDir := fs.String("ca", "", "CA directory to restore into (default LIMDM_CA_DIR)")
	force := fs.Bool("force", false, "restore into a database or CA directory that is not empty")
	ignoreSessionKey := fs.Bool("ignore-session-key", false, "restore although LIMDM_SESSION_KEY is not the key of the backup (sealed values stay closed)")
	ignoreInstances := fs.Bool("ignore-instances", false, "restore although a server instance sent a heartbeat in the last minute")
	acceptName := fs.Bool("accept-name", false, "accept an archive whose signed name differs from its file name")
	window := fs.Duration("window", 7*24*time.Hour, "restore window: devices with a certificate newer than the backup may reconnect")
	replayFile := fs.String("replay", "", "audit export (JSON Lines) or syslog file: re-apply revocations after the backup")
	replayUnverified := fs.Bool("replay-unverified", false, "also re-apply entries that do not continue the backup's audit chain (syslog copies)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *caDir != "" {
		// a relative or ca/ spelling stages inside the directory (H-1)
		if !filepath.IsAbs(*caDir) {
			return errors.New("-ca: give an absolute path")
		}
		*caDir = filepath.Clean(*caDir)
	}
	cfg, cfgErr := ConfigFromEnv()
	// the backup command never creates keys: OpenKeys would make a new CA
	// in an empty directory (and a schema in an empty database), after
	// which a restore there needs -force
	haveKeys := func() bool {
		entries, err := os.ReadDir(cfg.CADir)
		return cfgErr == nil && err == nil && len(entries) > 0
	}
	openServer := func() (*Server, error) {
		if cfgErr != nil {
			return nil, cfgErr
		}
		if !haveKeys() {
			return nil, fmt.Errorf("%s holds no server keys: this command needs an installed server (on a new host restore from a local file)", cfg.CADir)
		}
		return OpenKeys(ctx, cfg, log)
	}
	actor := cliActor()
	switch args[0] {
	case "create":
		if *ifConfigured && cfgErr == nil && !haveKeys() { // first installation: no server yet
			fmt.Fprintln(out, "backups are not configured; nothing to do")
			return nil
		}
		s, err := openServer()
		if err != nil {
			return err
		}
		defer s.Close()
		if *ifConfigured {
			c, err := s.backupConfig(ctx, s.db)
			if err != nil {
				return err
			}
			if len(c.Recipients) == 0 || len(c.Targets) == 0 {
				fmt.Fprintln(out, "backups are not configured; nothing to do")
				return nil
			}
		}
		res, err := s.runBackup(ctx, actor, *reason, "")
		if *ifConfigured && errors.Is(err, errOutboundPaused) { // restored host: the upgrade goes on
			fmt.Fprintln(out, "outbound jobs are paused after a restore; no backup before the upgrade")
			return s.auditAction(ctx, actor, "backup.skip_upgrade", "", "no backup before the upgrade ("+*reason+"): outbound jobs are paused", nil)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s: %d bytes, sha256 %s, stored on %s\n", res.Name, res.Size, res.SHA256, strings.Join(res.Targets, ", "))
		return nil
	case "list":
		s, err := openServer()
		if err != nil {
			return err
		}
		defer s.Close()
		return s.listBackups(ctx, *from, out)
	case "resume":
		s, err := openServer()
		if err != nil {
			return err
		}
		defer s.Close()
		resumed, err := s.ResumeOutbound(ctx, actor)
		if err != nil {
			return err
		}
		if !resumed {
			fmt.Fprintln(out, "outbound jobs are not paused; nothing to do")
			return nil
		}
		fmt.Fprintln(out, "outbound jobs resumed: "+outboundScope+" run again")
		return nil
	case "pause":
		// a point in time copy or an HA drill host before its first start:
		// no restore paused it (H-2)
		s, err := openServer()
		if err != nil {
			return err
		}
		defer s.Close()
		paused, err := s.PauseOutbound(ctx, actor, *reason)
		if err != nil {
			return err
		}
		if !paused {
			fmt.Fprintln(out, "outbound jobs are paused already; nothing to do")
			return nil
		}
		fmt.Fprintln(out, "outbound jobs paused: "+outboundScope+" wait until a global admin resumes them")
		return nil
	case "verify", "restore", "restore-test":
	default:
		return errors.New(backupUsage)
	}
	if fs.NArg() != 1 {
		return errors.New(backupUsage)
	}
	ids, err := readIdentities(*identity)
	if err != nil {
		return err
	}
	if args[0] == "restore" && cfgErr != nil {
		return fmt.Errorf("server environment: %w", cfgErr)
	}
	// replay entries are read before anything changes: a typo or a broken
	// file must not end the restore after the commit
	var entries []replayEntry
	var lines map[int64]auditLine
	if *replayFile != "" {
		if args[0] != "restore" {
			return errors.New("-replay: restore only")
		}
		f, err := os.Open(*replayFile)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		entries, lines, err = parseReplayLines(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
	}
	// the server is opened only where it is needed: a local file is
	// verified and restored with the archive alone
	var s *Server
	if args[0] == "restore-test" || *from != "" {
		if s, err = openServer(); err != nil {
			return err
		}
		defer func() {
			if s != nil {
				s.Close()
			}
		}()
	}
	file := fs.Arg(0)
	if *from != "" { // downloaded once, both passes read the copy
		local, err := fetchArchive(ctx, s, *from, file)
		if err != nil {
			return err
		}
		defer os.Remove(local)
		file = local
	}
	open := func() (io.ReadCloser, error) { return os.Open(file) }
	rc, err := open()
	if err != nil {
		return err
	}
	h := sha256.New()
	m, err := readArchive(io.TeeReader(rc, h), ids, nil)
	if err == nil {
		_, err = io.Copy(h, rc) // age's trailing bytes
	}
	rc.Close()
	if err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	fmt.Fprintf(out, "%s: created %s by server %s (%s), %d tables, %d files, audit head #%d, sha256 %s\n",
		m.Name, m.CreatedAt.Format(time.RFC3339), m.Server, m.Reason, len(m.Tables), len(m.Files), m.AuditHead.ID, sum)
	fmt.Fprintf(out, "manifest signed by command key %s\n", m.CommandKey)
	// an older signed archive copied over the newest name would roll back
	// revocations; the signed name and the recorded hash tell
	if base := path.Base(fs.Arg(0)); m.Name != base && !*acceptName {
		return fmt.Errorf("the archive is %s, not %s: an older archive may have been copied over the name (-accept-name if you renamed it yourself)", m.Name, base)
	}
	if s != nil {
		var recorded string
		err := s.db.QueryRow(ctx, `SELECT sha256 FROM backups WHERE name=$1 AND sha256 <> '' ORDER BY id DESC LIMIT 1`, m.Name).Scan(&recorded)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if recorded != "" && recorded != sum {
			return fmt.Errorf("the archive's SHA-256 differs from the one recorded for %s (%s)", m.Name, recorded)
		}
	}
	pinned := true
	switch {
	case *cmdKey != "" && !strings.EqualFold(*cmdKey, m.CommandKey):
		return errors.New("the manifest is signed by another command key than -command-key")
	case *cmdKey != "":
		fmt.Fprintln(out, "signer matches -command-key")
	case s != nil && m.CommandKey == pubHex(s.cmdKey):
		fmt.Fprintln(out, "signer is the active command key of this server")
	case args[0] != "verify":
		// age recipients are public: anyone who can write to a target can
		// build an archive for them, only the signer proves who made it
		return errors.New("the signer is not pinned: pass -command-key with the command key from your records")
	default:
		pinned = false
	}
	if cfgErr != nil {
		fmt.Fprintln(out, "session key not checked: server environment missing (-env FILE)")
	} else if missing := missingSessionKeys(cfg, m); len(missing) > 0 {
		fmt.Fprintf(out, "WARNING: LIMDM_SESSION_KEY lacks session key(s) %s of this backup: sealed values (recovery keys, secrets) will not open\n", strings.Join(missing, ", "))
		if args[0] != "verify" && !*ignoreSessionKey {
			return errors.New("set every LIMDM_SESSION_KEY of the backup (kept separately; comma separated, the current key first) or pass -ignore-session-key")
		}
	}
	if api.NewerVersion(m.Server, Version) && Version != "dev" {
		return fmt.Errorf("the backup is from server %s, newer than this %s: restore with that version or newer", m.Server, Version)
	}
	switch args[0] {
	case "verify":
		fmt.Fprintln(out, "archive intact: every entry matches the signed manifest")
		action, detail := "backup.verify", "decrypted and checked against the signed manifest"
		if !pinned {
			action, detail = "backup.verify_unpinned", "decrypted and checked, signer "+m.CommandKey+" not pinned"
		}
		if s != nil {
			_ = s.auditAction(ctx, actor, action, m.Name, detail, func(tx pgx.Tx) error { return nil })
		}
		if !pinned {
			return errors.New("signer not pinned: compare the key above with your records and pass -command-key")
		}
		return nil
	case "restore-test":
		return s.restoreTest(ctx, actor, open, ids, m, *dbURL, out)
	}
	// restore
	o := restoreOptions{DatabaseURL: firstNonEmpty(*dbURL, cfg.DatabaseURL), CADir: firstNonEmpty(*caDir, cfg.CADir), Force: *force,
		IgnoreInstances: *ignoreInstances, Window: *window, Out: out}
	if o.Window < time.Hour || o.Window > 30*24*time.Hour {
		return errors.New("-window: 1h to 720h")
	}
	if s != nil { // the pool of the downloading server is not needed any more
		s.Close()
		s = nil
	}
	o.CADir = filepath.Clean(o.CADir)
	// held until the replay is done: no instance starts on a half restored
	// database (L-26)
	pc, err := pgxPoolConfig(o.DatabaseURL, 2)
	if err != nil {
		return err
	}
	lockDB, err := newPool(ctx, pc)
	if err != nil {
		return err
	}
	defer lockDB.Close()
	unlock, err := restoreLocks(ctx, lockDB)
	if err != nil {
		return err
	}
	defer unlock()
	o.Locked = true
	if err := restoreArchive(ctx, open, ids, m, o); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	cfg.DatabaseURL, cfg.CADir = o.DatabaseURL, o.CADir
	rs, err := OpenKeys(ctx, cfg, log)
	if err != nil {
		return fmt.Errorf("restored, but the server keys do not open: %w", err)
	}
	defer rs.Close()
	// key files OpenKeys created for an older archive belong to the service
	if err := chownLike(o.CADir, filepath.Dir(o.CADir)); err != nil {
		return err
	}
	// the archive's own run took these keys: no "key rotation" backup
	// right after the resume
	keys, err := rs.backupKeysHash(ctx, rs.db)
	if err != nil {
		return err
	}
	if _, err := rs.db.Exec(ctx, `UPDATE backups SET keys_hash=$2 WHERE name=$1 AND keys_hash=''`, m.Name, keys); err != nil {
		return err
	}
	detail := fmt.Sprintf("%s from %s (server %s), restore window %s", m.Name, m.CreatedAt.Format(time.RFC3339), m.Server, o.Window)
	if err := rs.auditAction(ctx, actor, "backup.restore", m.Name, detail, func(pgx.Tx) error { return nil }); err != nil {
		return err
	}
	// each tenant's own audit log shows that its data went back in time
	rows, err := rs.db.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return err
	}
	tenants, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, t := range tenants {
		if err := rs.auditAction(withTenant(ctx, t), actor, "tenant.restored", m.Name, "data of this tenant restored to the state of "+m.CreatedAt.Format(time.RFC3339)+" (installation wide restore)", nil); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "restored:", detail)
	fmt.Fprintln(out, "outbound jobs ("+outboundScope+") stay paused until a global admin resumes them in the console or with limdm-server backup resume")
	if *replayFile != "" {
		apply, manual := replayPlan(entries, lines, m.AuditHead, *replayUnverified)
		applied, more, err := rs.replay(ctx, actor, m.AuditHead.ID, apply)
		if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		manual = append(more, manual...)
		fmt.Fprintf(out, "replay: %d revocations applied again; review these %d later entries by hand (unverified ones need -replay-unverified):\n", applied, len(manual))
		for _, e := range manual {
			fmt.Fprintf(out, "  #%d %s %s %s\n", e.ID, e.Action, e.Target, truncate(e.Detail, 120))
		}
	}
	if dir := filepath.Join(filepath.Dir(o.CADir), "artifacts.restore"); dirExists(dir) {
		fmt.Fprintf(out, "uploaded packages restored to %s: move them into LIMDM_ARTIFACT_DIR\n", dir)
	}
	fmt.Fprintln(out, "next: review WireGuard admin peers (limdm-server wg-admin -env FILE list), start one instance, check /readyz and the audit chain, then open the agent and hub ports (https://docs.limdm.com/operations/backup/restore/#steps)")
	return nil
}

// cliActor is the audit actor of a backup command: the login behind sudo
// and the account that runs it ($USER can be set to anything).
func init() { auditActions["backup.skip_upgrade"] = "Backup before an upgrade skipped while paused" }

func cliActor() string {
	name := "unknown"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if su := os.Getenv("SUDO_USER"); su != "" && su != name {
		name = su + " as " + name
	}
	return "cli:" + name
}

// fetchArchive downloads an archive from a target into a temporary file
// (it stays encrypted) and returns its path.
func fetchArchive(ctx context.Context, s *Server, from, name string) (string, error) {
	rc, err := openArchive(ctx, s, from, name)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	f, err := os.CreateTemp("", "limdm-archive-*.lbk")
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, rc); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

const backupUsage = `usage: limdm-server backup create [-reason TEXT] [-if-configured]
       limdm-server backup list [-from TARGET]
       limdm-server backup verify  -identity KEY -command-key HEX [-accept-name] FILE
       limdm-server backup verify  -identity KEY -from TARGET [-command-key HEX] NAME
       limdm-server backup restore -identity KEY -command-key HEX [-db URL] [-ca DIR] [-window 168h]
                                   [-replay FILE [-replay-unverified]] [-force] [-ignore-session-key] [-ignore-instances] [-accept-name] FILE
       limdm-server backup restore -identity KEY -from TARGET [-command-key HEX] [restore flags as above] NAME
       limdm-server backup restore-test -identity KEY [-from TARGET] [-command-key HEX] [-db SCRATCH_URL] [-ignore-session-key] FILE
       limdm-server backup pause [-reason TEXT]
       limdm-server backup resume`

func (s *Server) listBackups(ctx context.Context, from string, out io.Writer) error {
	if from != "" {
		cfg, err := s.backupConfig(ctx, s.db)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(cfg.Targets, func(t StoreTarget) bool { return t.Name == from })
		if i < 0 {
			return fmt.Errorf("no target %q", from)
		}
		st, err := s.openStore(cfg.Targets[i])
		if err != nil {
			return err
		}
		list, err := st.List(ctx, "")
		if err != nil {
			return err
		}
		storeSort(list)
		for _, o := range list {
			if _, ok := backupTime(o.Name); ok {
				fmt.Fprintf(out, "%s\t%d\t%s\n", o.Name, o.Size, o.Modified.UTC().Format(time.RFC3339))
			}
		}
		return nil
	}
	rows, err := s.db.Query(ctx, `SELECT started_at, name, status, size, array_to_string(targets, ','), reason FROM backups ORDER BY started_at DESC LIMIT 100`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var at time.Time
		var name, status, targets, reason string
		var size int64
		if err := rows.Scan(&at, &name, &status, &size, &targets, &reason); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s\t%s\t%s\t%d\t%s\t%s\n", at.UTC().Format(time.RFC3339), name, status, size, targets, reason)
	}
	return rows.Err()
}

// restoreTest restores an archive into a scratch database and a temporary
// CA directory, verifies the audit chain and that sealed values open, and
// records the result: the proof that backups can be restored (ISO 27001
// A.8.13). Without -db it creates and drops <database>_restore_test.
func (s *Server) restoreTest(ctx context.Context, actor string, open func() (io.ReadCloser, error), ids []age.Identity, m *backupManifest, scratch string, out io.Writer) error {
	created := ""
	if scratch == "" {
		pc, err := pgxpool.ParseConfig(s.cfg.DatabaseURL)
		if err != nil {
			return err
		}
		created = pc.ConnConfig.Database + "_restore_test"
		// left behind by a killed run
		if _, err := s.db.Exec(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{created}.Sanitize()+` WITH (FORCE)`); err != nil {
			return fmt.Errorf("drop the leftover %s: %w", created, err)
		}
		if _, err := s.db.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{created}.Sanitize()); err != nil {
			return fmt.Errorf("create %s (or pass -db with a scratch database): %w", created, err)
		}
		defer func() {
			if _, err := s.db.Exec(context.WithoutCancel(ctx), `DROP DATABASE IF EXISTS `+pgx.Identifier{created}.Sanitize()+` WITH (FORCE)`); err != nil {
				fmt.Fprintln(out, "drop scratch database:", err)
			}
		}()
		if scratch, err = withDatabase(s.cfg.DatabaseURL, created); err != nil {
			return err
		}
	}
	// the restored CA private keys lie here in plain text: in the state
	// directory, not in a shared /tmp of the host (M-11); sweepTemps
	// removes what a killed run left
	tmp := filepath.Join(filepath.Dir(s.cfg.CADir), "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o700); err != nil { //nolint:gosec // a directory: 0700 is owner only
		return err
	}
	dir, err := os.MkdirTemp(tmp, "limdm-restore-test-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ca := filepath.Join(dir, "ca")
	start := time.Now()
	if sameDatabase(scratch, s.cfg.DatabaseURL) {
		return errors.New("-db must name a scratch database, not the server database")
	}
	err = restoreArchive(ctx, open, ids, m, restoreOptions{DatabaseURL: scratch, CADir: ca, Window: time.Hour, SkipCA: true})
	var report string
	if err == nil {
		report, err = checkRestored(ctx, s.cfg, s.log, scratch, ca)
	}
	result := fmt.Sprintf("%s restored in %s: %s", m.Name, time.Since(start).Round(time.Second), report)
	action := "backup.restore_test"
	if err != nil {
		result, action = fmt.Sprintf("%s: %v", m.Name, err), "backup.restore_test_fail"
	}
	if aErr := s.auditAction(ctx, actor, action, m.Name, result, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE backups SET restore_tested_at=now(), restore_test_error=$2 WHERE name=$1`, m.Name, errText(err))
		return err
	}); aErr != nil {
		return errors.Join(err, aErr)
	}
	fmt.Fprintln(out, result)
	return err
}

// checkRestored opens a restored database with its restored keys and
// checks the audit chain, the hub key and that every sealed value opens
// with the configured session keys.
func checkRestored(ctx context.Context, cfg Config, log *slog.Logger, dbURL, caDir string) (string, error) {
	cfg.DatabaseURL, cfg.CADir = dbURL, caDir
	// OpenKeys sets the process wide audit and item keys to the archive's;
	// the live server records the result with its own keys afterwards
	prevKey, prevFrom, prevKeys, prevCur, prevItem, prevItemPrev := auditKey, auditKeyedFrom, auditKeys, auditKeyCur, itemKey, itemPrevKey
	defer func() {
		auditKey, auditKeyedFrom, auditKeys, auditKeyCur, itemKey, itemPrevKey = prevKey, prevFrom, prevKeys, prevCur, prevItem, prevItemPrev
	}()
	rs, err := OpenKeys(ctx, cfg, log)
	if err != nil {
		return "", fmt.Errorf("open restored keys: %w", err)
	}
	defer rs.Close()
	broken, err := rs.verifyAuditFrom(ctx, false)
	if err != nil {
		return "", err
	}
	if broken != 0 {
		return "", fmt.Errorf("audit chain broken at entry %d", broken)
	}
	// every store of sealed values, as reseal walks them; dry, a value no
	// session key opens is an error (L-1)
	for _, step := range []func(context.Context, bool) (int, error){
		rs.resealSettings, rs.resealStores, rs.resealChannels, rs.resealRecovery, rs.resealItems, rs.resealItemVersions, rs.resealTOTP,
	} {
		if _, err := step(ctx, true); err != nil {
			return "", fmt.Errorf("sealed values do not open with this LIMDM_SESSION_KEY: %w", err)
		}
	}
	// the hub key must be the one the WireGuard peers were enrolled with
	var hubPub string
	err = rs.db.QueryRow(ctx, `SELECT value #>> '{}' FROM settings WHERE key='wg_hub_key'`).Scan(&hubPub)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if hubPub != "" {
		key, err := loadWGKey(caDir, false)
		if err != nil {
			return "", fmt.Errorf("WireGuard hub key: %w", err)
		}
		if key.PublicKey().String() != hubPub {
			return "", errors.New("the archive's wg-hub.key is not the hub key the WireGuard peers use")
		}
	}
	var devices, entries int64
	if err := rs.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM devices), (SELECT count(*) FROM audit_log)`).Scan(&devices, &entries); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d devices, %d audit entries, chain intact, sealed values open", devices, entries), nil
}

// sameDatabase tells whether two URLs name the same database, whatever
// their spelling (parameter order, default port).
func sameDatabase(a, b string) bool {
	ca, err1 := pgx.ParseConfig(a)
	cb, err2 := pgx.ParseConfig(b)
	if err1 != nil || err2 != nil {
		return a == b
	}
	return ca.Host == cb.Host && ca.Port == cb.Port && ca.Database == cb.Database
}

// withDatabase returns the URL dsn with the database name replaced. A
// plain text replace also hits a user of the same name
// (postgres://limdm@host/limdm), so the URL is parsed.
func withDatabase(dsn, db string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", errors.New("cannot derive the scratch database URL; pass -db")
	}
	u.Path = "/" + db
	if q := u.Query(); q.Has("dbname") {
		q.Set("dbname", db)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

// missingSessionKeys names the session key ids the sealed values of the
// archive need that cfg does not hold: during a reseal some rows are still
// sealed with the old key, so every id recorded at backup time counts
func missingSessionKeys(cfg Config, m *backupManifest) []string {
	need := m.SessionKeyIDs
	if len(need) == 0 {
		need = []string{m.SessionKeyID}
	}
	var missing []string
	for _, id := range need {
		if sessionKeyID(cfg.SessionKey) != id && !slices.ContainsFunc(cfg.OldSessionKeys, func(k []byte) bool { return sessionKeyID(k) == id }) {
			missing = append(missing, id)
		}
	}
	return missing
}
