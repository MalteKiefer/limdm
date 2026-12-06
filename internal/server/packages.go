package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Package repository (https://docs.limdm.com/console/software/packages/). Admins upload packages, scripts
// and files; the server keeps them content addressed per tenant in a local
// directory (LIMDM_ARTIFACT_DIR) or an S3 bucket. A com.limdm.artifacts
// library item references an upload by SHA-256 inside the signed payload;
// devices download it over the mTLS agent API (only uploads their own
// resolved declarations name) and check the hash before installing.

// PackageConfig is the package store setup (settings key "packages").
type PackageConfig struct {
	MaxUploadMB int          `json:"max_upload_mb"` // per file
	QuotaMB     int          `json:"quota_mb"`      // per tenant
	QuotaCount  int          `json:"quota_count"`   // per tenant
	S3          *StoreTarget `json:"s3,omitempty"`  // nil keeps uploads in LIMDM_ARTIFACT_DIR
}

func (c PackageConfig) validate() error {
	if c.MaxUploadMB < 1 || c.MaxUploadMB > 16384 || c.QuotaMB < 1 || c.QuotaMB > 10<<20 || c.QuotaCount < 1 || c.QuotaCount > 100000 {
		return errors.New("upload limit 1 to 16384 MiB, quota 1 MiB to 10 TiB and 1 to 100000 files")
	}
	if c.S3 != nil {
		if c.S3.Kind != "s3" {
			return errors.New("the package store is local or S3")
		}
		return c.S3.validate()
	}
	return nil
}

func (s *Server) packageConfig(ctx context.Context) (PackageConfig, error) {
	c := PackageConfig{MaxUploadMB: 512, QuotaMB: 20480, QuotaCount: 500}
	var raw []byte
	err := s.db.QueryRow(ctx, `SELECT value FROM settings WHERE key='packages'`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(raw, &c)
}

func artifactDir() string { return envOr("LIMDM_ARTIFACT_DIR", "/var/lib/limdm-server/artifacts") }

// localArtifactDir is the package store directory when uploads are kept
// locally, so backups include them; "" with S3 (or when unreadable).
func (s *Server) localArtifactDir(ctx context.Context) string {
	c, err := s.packageConfig(ctx)
	if err != nil || c.S3 != nil || !dirExists(artifactDir()) {
		return ""
	}
	return artifactDir()
}

func (s *Server) packageStore(ctx context.Context) (blobStore, string, error) {
	c, err := s.packageConfig(ctx)
	if err != nil {
		return nil, "", err
	}
	if c.S3 != nil {
		st, err := s.openStore(*c.S3)
		return st, "s3", err
	}
	return localStore{dir: artifactDir()}, "local", nil
}

// packageStorePaused refuses writes to an S3 package store while outbound
// jobs are paused after a restore: the bucket is shared with production.
func (s *Server) packageStorePaused(ctx context.Context) error {
	c, err := s.packageConfig(ctx)
	if err != nil {
		return err
	}
	if c.S3 != nil && s.outboundPaused(ctx) {
		return errPausedRun
	}
	return nil
}

func artifactObject(tenant int64, sha string) string {
	return fmt.Sprintf("t%d/sha256/%s/%s", tenant, sha[:2], sha)
}

func init() {
	for _, p := range []string{"GET /software/packages", "POST /software/packages", "POST /software/packages/{id}/delete"} {
		tenantRoutes[p] = true
	}
	typeInfo[api.TypeArtifacts] = struct{ Desc, Doc string }{"Uploaded packages, scripts and files to install (Software, Packages).", "library/software/artifacts/"}
	typeLabels[api.TypeArtifacts] = "Uploaded packages"
	for k, v := range map[string]string{
		"artifact.upload": "Package uploaded", "artifact.delete": "Package deleted", "artifact.settings": "Package settings changed",
		"backup.create": "Backup created", "backup.fail": "Backup failed", "backup.prune": "Old backups deleted", "backup.settings": "Backup settings changed",
		"backup.verify": "Backup verified", "backup.verify_fail": "Backup verification failed", "backup.restore": "Backup restored",
		"backup.restore_test": "Restore test passed", "backup.restore_test_fail": "Restore test failed", "backup.replay": "Revocation applied again after restore",
		"device.cert_repin": "Device certificate pinned after restore",
	} {
		auditActions[k] = v
	}
}

// bodyLimit is the request size pageFor accepts: uploads get the package
// limit and more time, every other form 1 MiB.
func (s *Server) bodyLimit(w http.ResponseWriter, r *http.Request) int64 {
	if r.Pattern != "POST /software/packages" {
		return 1 << 20
	}
	c, err := s.packageConfig(r.Context())
	if err != nil {
		return 1 << 20
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(time.Hour))
	_ = rc.SetWriteDeadline(time.Now().Add(time.Hour))
	return int64(c.MaxUploadMB)<<20 + 1<<20
}

// artifactMagic checks the start of an upload against its kind.
func artifactMagic(kind string, head []byte) bool {
	switch kind {
	case "deb":
		return bytes.HasPrefix(head, []byte("!<arch>\ndebian"))
	case "rpm":
		return bytes.HasPrefix(head, []byte{0xed, 0xab, 0xee, 0xdb})
	case "apk":
		return bytes.HasPrefix(head, []byte{0x1f, 0x8b})
	case "pacman", "xbps": // zstd or xz
		return bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}) || bytes.HasPrefix(head, []byte{0xfd, '7', 'z', 'X', 'Z', 0})
	case "flatpak": // a GVariant single file bundle; checked by flatpak on the device
		return len(head) > 0
	case "script":
		return bytes.HasPrefix(head, []byte("#!"))
	case "file":
		return true
	}
	return false
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9._+:~-]{0,64}$`)

type artifactRow struct {
	ID                    int64
	Tenant                int64
	SHA256, Name, Version string
	Kind, Filename, Store string
	Size                  int64
	UploadedBy            string
	ApprovedBy            *string
	CreatedAt             time.Time
	Usage                 []string
}

// Snippet is the library payload that installs this upload.
func (a artifactRow) Snippet() string {
	b, _ := json.Marshal(api.Artifacts{Artifacts: []api.Artifact{{SHA256: a.SHA256, Name: a.Name, Kind: a.Kind, Size: a.Size}}})
	return string(b)
}

// storeUpload stores an upload for the tenant a request acts for: SHA-256
// while copying, kind and quota checks, then the store, the row and the
// audit entry. With four eyes on the upload waits for another admin
// (pending). The console and the admin API both upload through here.
func (s *Server) storeUpload(ctx context.Context, sess session, name, version, kind, filename string, f io.Reader, reason string) (bool, error) {
	bad := func(msg string) (bool, error) { return false, &userError{http.StatusUnprocessableEntity, msg} }
	cfg, err := s.packageConfig(ctx)
	if err != nil {
		return false, err
	}
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	switch {
	case !api.ArtifactNameRe.MatchString(name):
		return bad("Name: letters, digits and . _ + -, up to 100 characters.")
	case !versionRe.MatchString(version):
		return bad("Version: up to 64 characters without spaces.")
	case !slices.Contains(api.ArtifactKinds, kind):
		return bad("Choose the kind of the upload.")
	case utf8.RuneCountInString(reason) > 500: // before anything is stored (requestApproval)
		return false, &fieldError{"reason", "reason: up to 500 characters"}
	}
	dir, err := spoolDir()
	if err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, "upload-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	size, err := io.Copy(io.MultiWriter(tmp, h), io.MultiReader(bytes.NewReader(head), f))
	if err = errors.Join(err, tmp.Close()); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return bad(fmt.Sprintf("The file is empty or larger than the upload limit of %d MiB.", cfg.MaxUploadMB))
		}
		return false, err
	}
	if size == 0 || size > int64(cfg.MaxUploadMB)<<20 {
		return bad(fmt.Sprintf("The file is empty or larger than the upload limit of %d MiB.", cfg.MaxUploadMB))
	}
	if !artifactMagic(kind, head) {
		return bad("The file content does not match the chosen kind.")
	}
	up := storedFile{Name: name, Version: version, Kind: kind, Filename: filename, Path: tmp.Name(), Size: size,
		SHA256: hex.EncodeToString(h.Sum(nil)), Arch: "any"}
	if kind != "file" && kind != "flatpak" { // packages and scripts: checked as a chunked upload is (pkgmeta.go)
		meta, err := detectFile(tmp.Name(), filename)
		if err != nil {
			return false, err
		}
		if meta.Kind != kind {
			return bad("The file content does not match the chosen kind.")
		}
		up.Families, up.Meta = meta.Families, meta
		if meta.Arch != "" {
			up.Arch = meta.Arch
		}
	}
	pending, _, err := s.storeFile(ctx, sess, up, reason)
	return pending, err
}

// detectFile is detectUpload of a spooled file.
func detectFile(path, filename string) (pkgMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return pkgMeta{}, err
	}
	defer f.Close()
	return detectUpload(f, filename)
}

// storedFile is an upload in the spool, hashed and checked, ready for
// the package store.
type storedFile struct {
	Name, Version, Kind, Filename, Path string
	Size                                int64
	SHA256, Arch                        string
	Families                            []string
	Meta                                pkgMeta
	Shared                              bool
}

// storeFile puts a spooled upload into the package store for the tenant a
// request acts for, under quota, with its row and audit entry; with four
// eyes on it waits for another admin (pending). It returns the row's ID.
func (s *Server) storeFile(ctx context.Context, sess session, up storedFile, reason string) (bool, int64, error) {
	bad := func(msg string) (bool, int64, error) {
		return false, 0, &userError{http.StatusUnprocessableEntity, msg}
	}
	cfg, err := s.packageConfig(ctx)
	if err != nil {
		return false, 0, err
	}
	sha, size, kind := up.SHA256, up.Size, up.Kind
	tenant := ownerTenant(ctx)
	if err := softwareTenant(sess, tenant); err != nil {
		return false, 0, err
	}
	if up.Shared && (tenant != defaultTenant || sess.TenantOnly() || sess.Role != api.RoleAdmin || kind == "file") {
		return bad("Only global administrators share uploads, of the default tenant and not of kind file.")
	}
	st, store, err := s.packageStore(ctx)
	if err != nil {
		return false, 0, err
	}
	if err := s.packageStorePaused(ctx); err != nil {
		return false, 0, err
	}
	quota := fmt.Sprintf("The package quota of this tenant (%d MiB, %d files) would be exceeded.", cfg.QuotaMB, cfg.QuotaCount)
	var usedBytes, count int64
	if err := s.db.QueryRow(ctx, `SELECT coalesce(sum(size), 0), count(*) FROM artifacts WHERE tenant_id=$1`, tenant).Scan(&usedBytes, &count); err != nil {
		return false, 0, err
	}
	if usedBytes+size > int64(cfg.QuotaMB)<<20 || count+1 > int64(cfg.QuotaCount) {
		return bad(quota)
	}
	var exists string
	if err := s.db.QueryRow(ctx, `SELECT name FROM artifacts WHERE tenant_id=$1 AND sha256=$2`, tenant, sha).Scan(&exists); err == nil {
		return false, 0, &userError{http.StatusConflict, "This file was uploaded already as " + exists + "."}
	}
	if err := st.Put(ctx, artifactObject(tenant, sha), up.Path); err != nil {
		return false, 0, fmt.Errorf("package store: %w", err)
	}
	var approver *string
	if !s.settings().FourEyes {
		approver = &sess.Email
	}
	filename := filepath.Base(up.Filename)
	detail := fmt.Sprintf("%s %s kind=%s size=%d sha256=%s file=%q", up.Name, up.Version, kind, size, sha, truncate(filename, 200))
	if up.Meta.Checked {
		detail += fmt.Sprintf(" pkgname=%s arch=%s", up.Meta.PkgName, up.Arch)
	}
	meta, _ := json.Marshal(up.Meta)
	var id int64
	errQuota := errors.New("quota")
	err = s.auditAction(withAuditTenant(ctx, tenant), sess.Email, "artifact.upload", sha, detail, func(tx pgx.Tx) error {
		// the check above runs before the slow store write; parallel
		// uploads of a tenant are counted again here, one at a time
		// (two key lock space, apart from the cluster locks); open chunked
		// uploads of others reserve their size (uploads.go)
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7371, $1::int)`, tenant); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(size), 0), count(*) FROM artifacts WHERE tenant_id=$1`, tenant).Scan(&usedBytes, &count); err != nil {
			return err
		}
		if usedBytes+size > int64(cfg.QuotaMB)<<20 || count+1 > int64(cfg.QuotaCount) {
			return errQuota
		}
		return tx.QueryRow(ctx, `INSERT INTO artifacts(tenant_id, sha256, name, version, kind, filename, size, store, uploaded_by, approved_by, families, arch, meta, shared)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id`, tenant, sha, up.Name, up.Version, kind, truncate(filename, 200), size, store,
			sess.Email, approver, append([]string{}, up.Families...), cmpStr(up.Arch, "any"), meta, up.Shared).Scan(&id)
	})
	if errors.Is(err, errQuota) {
		return bad(quota)
	}
	if err != nil || approver != nil {
		return false, id, err
	}
	_, err = s.requestApproval(ctx, sess, "artifact.upload", sha, map[string]any{"tenant": tenant, "name": up.Name, "kind": kind}, reason)
	return err == nil, id, err
}

func cmpStr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// dropUnapprovedUpload deletes the upload of a rejected or expired
// artifact.upload request (approval id, sha256 target): the row in tx, its
// file by the returned func after the commit. Kept, it would use quota and
// refuse the corrected upload as a duplicate.
func (s *Server) dropUnapprovedUpload(ctx context.Context, tx pgx.Tx, id int64, sha string) (func(), error) {
	var tenant int64
	err := tx.QueryRow(ctx, `DELETE FROM artifacts WHERE sha256=$1 AND approved_by IS NULL
		AND tenant_id=(SELECT (payload->>'tenant')::bigint FROM approvals WHERE id=$2) RETURNING tenant_id`, sha, id).Scan(&tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	return func() {
		if err := s.packageStorePaused(context.WithoutCancel(ctx)); err != nil {
			s.log.Warn("package file kept: outbound jobs are paused", "sha256", sha)
			return
		}
		if st, _, err := s.packageStore(context.WithoutCancel(ctx)); err == nil {
			if err := st.Delete(context.WithoutCancel(ctx), artifactObject(tenant, sha)); err != nil {
				s.log.Error("delete package file", "sha256", sha, "err", err)
			}
		}
	}, nil
}

// deletePackage removes an upload of the session's tenant that no library
// item references, with its audit entry, then its file.
func (s *Server) deletePackage(ctx context.Context, sess session, id int64) error {
	if err := s.packageStorePaused(ctx); err != nil {
		return err
	}
	tcond, targs := tenantCond(sess, "tenant_id", 1)
	var tenant int64
	var sha, name string
	if err := s.db.QueryRow(ctx, `SELECT tenant_id, sha256, name FROM artifacts WHERE id=$1 AND `+tcond, append([]any{id}, targs...)...).Scan(&tenant, &sha, &name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return &userError{http.StatusNotFound, "package not found"}
		}
		return err
	}
	if err := softwareTenant(sess, tenant); err != nil {
		return err
	}
	if err := s.auditAction(withAuditTenant(ctx, tenant), sess.Email, "artifact.delete", sha, name, func(tx pgx.Tx) error {
		// locked first: an item save referencing it (checkArtifactRefs) waits,
		// or this sees the item it committed
		if _, err := tx.Exec(ctx, `SELECT 1 FROM artifacts WHERE id=$1 FOR UPDATE`, id); err != nil {
			return err
		}
		// items reference uploads of their own tenant only (checkArtifactRefs)
		var users []string
		if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(name), '{}') FROM library_items WHERE type=$1 AND tenant_id=$2
			AND payload->'artifacts' @> jsonb_build_array(jsonb_build_object('sha256', $3::text))`, api.TypeArtifacts, tenant, sha).Scan(&users); err != nil {
			return err
		}
		if len(users) > 0 {
			return &userError{http.StatusConflict, "Still used by: " + strings.Join(users, ", ") + ". Remove it from these library items first."}
		}
		// catalog apps of any tenant (shared uploads) that name it
		if err := tx.QueryRow(ctx, `SELECT coalesce(array_agg(a.name), '{}') FROM catalog_apps a WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(a.sources) src
			WHERE coalesce(src->'uploads', '[]'::jsonb) @> jsonb_build_array(jsonb_build_object('sha256', $1::text)))
			AND (a.tenant_id = $2 OR $2 = 1)`, sha, tenant).Scan(&users); err != nil {
			return err
		}
		if len(users) > 0 {
			return &userError{http.StatusConflict, "Still used by the apps: " + strings.Join(users, ", ") + ". Remove it from these apps first."}
		}
		_, err := tx.Exec(ctx, `DELETE FROM artifacts WHERE id=$1`, id)
		return err
	}); err != nil {
		return err
	}
	if st, _, err := s.packageStore(ctx); err == nil {
		if err := st.Delete(ctx, artifactObject(tenant, sha)); err != nil {
			s.log.Error("delete package file", "sha256", sha, "err", err)
		}
	}
	return nil
}

// savePackageConfig validates and stores the package limits and store
// (global administrators); the store moves only while it is empty.
func (s *Server) savePackageConfig(ctx context.Context, actor string, cur, c PackageConfig) error {
	if err := c.validate(); err != nil {
		return &userError{http.StatusUnprocessableEntity, err.Error()}
	}
	moved := (cur.S3 == nil) != (c.S3 == nil) || cur.S3 != nil && c.S3 != nil &&
		(cur.S3.Endpoint != c.S3.Endpoint || cur.S3.Region != c.S3.Region || cur.S3.Bucket != c.S3.Bucket || cur.S3.Prefix != c.S3.Prefix)
	if moved {
		var n int
		if err := s.db.QueryRow(ctx, `SELECT count(*) FROM artifacts`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return &userError{http.StatusConflict, "Delete the uploads or move them to the new store before switching it (https://docs.limdm.com/console/software/packages/)."}
		}
	}
	doc, _ := json.Marshal(c)
	return s.auditAction(ctx, actor, "artifact.settings", "packages", fmt.Sprintf("max_upload_mb=%d quota_mb=%d quota_count=%d s3=%v",
		c.MaxUploadMB, c.QuotaMB, c.QuotaCount, c.S3 != nil), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('packages', $1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, string(doc))
		return err
	})
}

// checkArtifactRefs: every upload a library item references exists in the
// item's tenant, is approved and matches kind and size; a refusal is a
// fieldError. writeItem runs it in the writing transaction, so approvals,
// rollbacks and restores are checked too, and FOR SHARE holds off a
// concurrent deletePackage until the commit.
func checkArtifactRefs(ctx context.Context, q querier, it *api.LibraryItem) error {
	if it.Type != api.TypeArtifacts {
		return nil
	}
	var v api.Artifacts
	if err := json.Unmarshal(it.Payload, &v); err != nil {
		return invalid("payload", err)
	}
	if len(v.Artifacts) > api.MaxItemArtifacts {
		return fmt.Errorf("at most %d artifacts per item", api.MaxItemArtifacts)
	}
	tenant := ownerTenant(ctx)
	if it.ID > 0 {
		if err := q.QueryRow(ctx, `SELECT tenant_id FROM library_items WHERE id=$1`, it.ID).Scan(&tenant); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	for _, a := range v.Artifacts {
		var kind string
		var size int64
		var approved bool
		err := q.QueryRow(ctx, `SELECT kind, size, approved_by IS NOT NULL FROM artifacts WHERE tenant_id=$1 AND sha256=$2 FOR SHARE`, tenant, a.SHA256).Scan(&kind, &size, &approved)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return invalid("payload", fmt.Errorf("artifact %q: no upload with this SHA-256 in this tenant (Software, Packages)", a.Name))
		case err != nil:
			return err
		case !approved:
			return invalid("payload", fmt.Errorf("artifact %q: the upload waits for its four eyes approval", a.Name))
		case kind != a.Kind || size != a.Size:
			return invalid("payload", fmt.Errorf("artifact %q: kind and size must be %s and %d as uploaded", a.Name, kind, size))
		}
	}
	return nil
}

// catalogNamesUpload reports whether a device level app of the device's
// catalog, with a verified signature, names the upload sha.
func (s *Server) catalogNamesUpload(ctx context.Context, tx pgx.Tx, device string, chain []blueprintRec, sha string) (bool, error) {
	res, err := s.resolveCatalogs(ctx, tx, device, chain, false)
	if err != nil || len(res.Device) == 0 {
		return false, err
	}
	slugs := make([]string, 0, len(res.Device))
	for a := range res.Device {
		slugs = append(slugs, a)
	}
	apps, err := s.catalogApps(ctx, tx, `WHERE slug = ANY($1) AND EXISTS (SELECT 1 FROM jsonb_array_elements(sources) src
		WHERE coalesce(src->'uploads', '[]'::jsonb) @> jsonb_build_array(jsonb_build_object('sha256', $2::text)))`, slugs, sha)
	if err != nil {
		return false, err
	}
	for _, a := range apps {
		if _, ok := entryApp(a, res.Device[a.ID]); ok {
			return true, nil
		}
	}
	return false, nil
}

// agentArtifact serves an upload to a device whose resolved declarations
// reference it (mTLS, deviceAuth). Local files support ranges.
func (s *Server) agentArtifact(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sha := r.PathValue("sha")
	device, _ := ctx.Value(deviceKey).(string)
	if len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" {
		http.NotFound(w, r)
		return
	}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		s.failAPI(w, err)
		return
	}
	defer tx.Rollback(ctx)
	res, err := resolveDevice(ctx, tx, device)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	declared := false
	for _, d := range res.Decls {
		var v api.Artifacts
		if d.Type == api.TypeArtifacts && json.Unmarshal(d.Payload, &v) == nil &&
			slices.ContainsFunc(v.Artifacts, func(a api.Artifact) bool { return a.SHA256 == sha }) {
			declared = true
		}
	}
	var tenant, size int64
	var store string
	if declared {
		err = tx.QueryRow(ctx, `SELECT tenant_id, size, store FROM artifacts WHERE sha256=$1 AND approved_by IS NOT NULL
			AND tenant_id IN (1, (SELECT tenant_id FROM devices WHERE id=$2)) ORDER BY tenant_id DESC LIMIT 1`, sha, device).Scan(&tenant, &size, &store)
	} else if declared, err = s.catalogNamesUpload(ctx, tx, device, res.Chain, sha); declared && err == nil {
		// an app's upload: the device's tenant, or a shared tenant 1 package
		// that is not a plain file (M7)
		err = tx.QueryRow(ctx, `SELECT tenant_id, size, store FROM artifacts WHERE sha256=$1 AND approved_by IS NOT NULL
			AND (tenant_id = (SELECT tenant_id FROM devices WHERE id=$2) OR tenant_id = 1 AND shared AND kind <> 'file')
			ORDER BY tenant_id DESC LIMIT 1`, sha, device).Scan(&tenant, &size, &store)
	}
	if !declared || err != nil {
		http.NotFound(w, r)
		return
	}
	tx.Rollback(ctx)
	release, ok := s.downloadSlot(w, r)
	if !ok {
		return
	}
	defer release()
	// large files outlast the server's write timeout: 5 minutes plus one
	// second per 128 KiB
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5*time.Minute + time.Duration(size>>17)*time.Second))
	w.Header().Set("Content-Type", "application/octet-stream")
	if store == "local" {
		http.ServeFile(w, r, filepath.Join(artifactDir(), filepath.FromSlash(artifactObject(tenant, sha))))
		return
	}
	st, _, err := s.packageStore(ctx)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	rc, err := st.Get(ctx, artifactObject(tenant, sha))
	if err != nil {
		s.failAPI(w, err)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	_, _ = io.Copy(w, rc)
}
