package server

import (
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
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Chunked uploads (S6): a session declares the size, reserves it against
// the tenant's quota (at most api.MaxOpenUploads open per tenant) and takes
// chunks of up to api.UploadChunk in order. The bytes go to a spool file
// (0600 in a 0700 directory); complete hashes the file, decides its kind
// from the content (pkgmeta.go) and stores it like a single request upload
// (storeFile). Sessions older than a day are dropped (expireUploads).

func init() {
	for k, v := range map[string]string{ //nolint:gosec // audit action labels, no credentials
		"artifact.upload_open": "Package upload started", "catalog.single_admin_apply": "Software applied without a second admin",
		"catalog.secret_fetch": "Secret params fetched by a device", "tenant.single_admin_risk": "Single admin risk changed",
		"catalog.hook_run": "Install script run on a device",
	} {
		auditActions[k] = v
	}
}

func (s *Server) appConfigUploadRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/v1/packages/uploads", s.need("software", unscopedAPI(s.apiUploadOpen)))
	m.HandleFunc("PUT /api/v1/packages/uploads/{id}", s.need("software", unscopedAPI(s.apiUploadChunk)))
	m.HandleFunc("POST /api/v1/packages/uploads/{id}/complete", s.need("software", unscopedAPI(s.apiUploadComplete)))
}

// spoolDir is the directory of upload spool files, created 0700:
// LIMDM_SPOOL_DIR, else "spool" next to the package directory.
func spoolDir() (string, error) {
	dir := envOr("LIMDM_SPOOL_DIR", filepath.Join(filepath.Dir(artifactDir()), "spool"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, 0o700) //nolint:gosec // a directory: 0700 is owner only
}

var uploadIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// spoolPath is the spool file of a session.
func spoolPath(id string) (string, error) {
	if !uploadIDRe.MatchString(id) {
		return "", errUploadUnknown
	}
	dir, err := spoolDir()
	return filepath.Join(dir, "chunked-"+id), err
}

var (
	errUploadUnknown = &userError{http.StatusNotFound, "upload session not found"}
	errUploadsOpen   = &userError{http.StatusConflict, fmt.Sprintf("%d uploads of this tenant are open; finish them or wait a day", api.MaxOpenUploads)}
	errSpoolFull     = &userError{http.StatusInsufficientStorage, "the server has no room for this upload now"}
)

// spoolFree is the free space of the spool's file system, -1 unknown.
func spoolFree(dir string) int64 {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return -1
	}
	return int64(float64(st.Bavail) * float64(st.Bsize)) // float: the field types differ per system
}

// openUpload opens a chunked upload for the tenant a request acts for.
func (s *Server) openUpload(ctx context.Context, sess session, in api.UploadOpen) (api.UploadSession, error) {
	var out api.UploadSession
	cfg, err := s.packageConfig(ctx)
	if err != nil {
		return out, err
	}
	in.Filename = filepath.Base(strings.TrimSpace(in.Filename))
	switch {
	case in.Size < 1 || in.Size > int64(cfg.MaxUploadMB)<<20:
		return out, invalid("size", fmt.Errorf("size: 1 byte up to the upload limit of %d MiB", cfg.MaxUploadMB))
	case in.Filename == "" || in.Filename == "." || len(in.Filename) > 200 || strings.ContainsFunc(in.Filename, unicode.IsControl):
		return out, invalid("filename", errors.New("filename: up to 200 characters"))
	case utf8.RuneCountInString(in.Reason) > 500:
		return out, invalid("reason", errors.New("reason: up to 500 characters"))
	case in.Shared && (ownerTenant(ctx) != defaultTenant || sess.TenantOnly() || sess.Role != api.RoleAdmin):
		return out, invalid("shared", errors.New("only global administrators share uploads, of the default tenant"))
	}
	if err := s.packageStorePaused(ctx); err != nil {
		return out, err
	}
	if err := softwareTenant(sess, ownerTenant(ctx)); err != nil {
		return out, err
	}
	dir, err := spoolDir()
	if err != nil {
		return out, err
	}
	if free := spoolFree(dir); free >= 0 && free < in.Size+256<<20 {
		return out, errSpoolFull
	}
	tenant := ownerTenant(ctx)
	out = api.UploadSession{ID: randToken(24), Chunk: api.UploadChunk, Size: in.Size}
	file, err := spoolPath(out.ID)
	if err != nil {
		return out, err
	}
	quota := &userError{http.StatusUnprocessableEntity, fmt.Sprintf("The package quota of this tenant (%d MiB, %d files) would be exceeded.", cfg.QuotaMB, cfg.QuotaCount)}
	err = s.auditAction(withAuditTenant(ctx, tenant), sess.Email, "artifact.upload_open", out.ID,
		fmt.Sprintf("file=%q size=%d shared=%t", in.Filename, in.Size, in.Shared), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7371, $1::int)`, tenant); err != nil {
				return err
			}
			var used, count, open, reserved int64
			if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT sum(size) FROM artifacts WHERE tenant_id=$1), 0), (SELECT count(*) FROM artifacts WHERE tenant_id=$1),
				(SELECT count(*) FROM upload_sessions WHERE tenant_id=$1), coalesce((SELECT sum(size) FROM upload_sessions WHERE tenant_id=$1), 0)`, tenant).
				Scan(&used, &count, &open, &reserved); err != nil {
				return err
			}
			switch {
			case open >= api.MaxOpenUploads:
				return errUploadsOpen
			case used+reserved+in.Size > int64(cfg.QuotaMB)<<20 || count+open+1 > int64(cfg.QuotaCount):
				return quota
			}
			if _, err := tx.Exec(ctx, `INSERT INTO upload_sessions(id, tenant_id, created_by, filename, size, reason, shared) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				out.ID, tenant, sess.Email, in.Filename, in.Size, in.Reason, in.Shared); err != nil {
				return err
			}
			f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			return f.Close()
		})
	return out, err
}

// uploadRow is a session as its owner sees it.
type uploadRow struct {
	Filename, Reason string
	Size, Received   int64
	Shared           bool
}

// lockUpload locks a session of sess's tenant that sess opened.
func lockUpload(ctx context.Context, tx pgx.Tx, sess session, id string) (uploadRow, error) {
	var u uploadRow
	err := tx.QueryRow(ctx, `SELECT filename, reason, size, received, shared FROM upload_sessions WHERE id=$1 AND tenant_id=$2 AND created_by=$3 FOR UPDATE`,
		id, ownerTenant(ctx), sess.Email).Scan(&u.Filename, &u.Reason, &u.Size, &u.Received, &u.Shared)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, errUploadUnknown
	}
	return u, err
}

var contentRangeRe = regexp.MustCompile(`^bytes (\d{1,15})-(\d{1,15})/(\d{1,15})$`)

// uploadConflict answers a chunk at the wrong offset: the session with
// what the server has, to resume from.
type uploadConflict struct{ api.UploadSession }

func (uploadConflict) Error() string { return "chunk does not start at the received offset" }

// putChunk writes one chunk at its offset, which must be what the session
// received so far; no byte beyond the declared size. The body is read
// outside any transaction (a slow client holds no lock); the offset moves
// only if no other chunk moved it meanwhile. ponytail: two parallel chunks
// of one session at the same offset both write the spool, the loser gets
// 409; only the session's owner writes, and complete hashes what is there.
func (s *Server) putChunk(ctx context.Context, sess session, id, contentRange string, body io.Reader) (api.UploadSession, error) {
	out := api.UploadSession{ID: id, Chunk: api.UploadChunk}
	m := contentRangeRe.FindStringSubmatch(contentRange)
	if m == nil {
		return out, &userError{http.StatusBadRequest, "Content-Range: bytes first-last/size required"}
	}
	first, _ := strconv.ParseInt(m[1], 10, 64)
	last, _ := strconv.ParseInt(m[2], 10, 64)
	total, _ := strconv.ParseInt(m[3], 10, 64)
	file, err := spoolPath(id)
	if err != nil {
		return out, err
	}
	var u uploadRow
	err = s.db.QueryRow(ctx, `SELECT size, received FROM upload_sessions WHERE id=$1 AND tenant_id=$2 AND created_by=$3`,
		id, ownerTenant(ctx), sess.Email).Scan(&u.Size, &u.Received)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, errUploadUnknown
	}
	if err != nil {
		return out, err
	}
	out.Size, out.Received = u.Size, u.Received
	switch {
	case total != u.Size || last < first || last >= u.Size || last-first+1 > api.UploadChunk:
		return out, &userError{http.StatusRequestedRangeNotSatisfiable, "the range lies outside the declared size or is larger than a chunk"}
	case first != u.Received:
		return out, uploadConflict{out}
	}
	n := last - first + 1
	f, err := os.OpenFile(file, os.O_WRONLY, 0o600)
	if err != nil {
		return out, err
	}
	got, err := io.CopyN(io.NewOffsetWriter(f, first), body, n)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err = errors.Join(err, f.Close()); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return out, &userError{http.StatusRequestEntityTooLarge, "a chunk is at most 16 MiB"}
		}
		return out, err
	}
	if extra, _ := io.ReadFull(body, make([]byte, 1)); got != n || extra > 0 { // EOF right after the range
		return out, &userError{http.StatusBadRequest, "the body does not match Content-Range"}
	}
	tag, err := s.db.Exec(ctx, `UPDATE upload_sessions SET received=$3 WHERE id=$1 AND received=$2`, id, first, last+1)
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() == 0 { // another chunk came first, or the session ended
		_ = s.db.QueryRow(ctx, `SELECT received FROM upload_sessions WHERE id=$1`, id).Scan(&out.Received)
		return out, uploadConflict{out}
	}
	out.Received = last + 1
	return out, nil
}

// completeUpload stores a fully received session as an upload.
func (s *Server) completeUpload(ctx context.Context, sess session, id string) (api.UploadResult, error) {
	var out api.UploadResult
	file, err := spoolPath(id)
	if err != nil {
		return out, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	u, err := lockUpload(ctx, tx, sess, id)
	if err != nil {
		return out, err
	}
	if u.Received != u.Size {
		return out, uploadConflict{api.UploadSession{ID: id, Chunk: api.UploadChunk, Size: u.Size, Received: u.Received}}
	}
	// the session ends here, stored or refused: a refused file is uploaded again
	if _, err := tx.Exec(ctx, `DELETE FROM upload_sessions WHERE id=$1`, id); err != nil {
		return out, err
	}
	if err := tx.Commit(ctx); err != nil {
		return out, err
	}
	defer os.Remove(file)
	if err := os.Truncate(file, u.Size); err != nil { // exactly the declared bytes
		return out, err
	}
	f, err := os.Open(file)
	if err != nil {
		return out, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyN(h, f, u.Size); err != nil {
		return out, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return out, err
	}
	meta, err := detectUpload(f, u.Filename)
	if err != nil { // an uploadRefusal answers 422 with its code (apiFail)
		return out, err
	}
	out = api.UploadResult{SHA256: hex.EncodeToString(h.Sum(nil)), Kind: meta.Kind, Size: u.Size, Families: meta.Families, Arch: cmpStr(meta.Arch, "any"),
		PkgName: meta.PkgName, Version: meta.Version, MetaChecked: meta.Checked, Status: "ok"}
	if out.Families == nil {
		out.Families = []string{}
	}
	version := meta.Version
	if !versionRe.MatchString(version) {
		version = ""
	}
	pending, rowID, err := s.storeFile(ctx, sess, storedFile{Name: uploadName(meta, u.Filename), Version: version, Kind: meta.Kind, Filename: u.Filename,
		Path: file, Size: u.Size, SHA256: out.SHA256, Arch: out.Arch, Families: meta.Families, Meta: meta, Shared: u.Shared}, u.Reason)
	var ue *userError
	if errors.As(err, &ue) && ue.Status == http.StatusConflict { // the same file again: the stored upload
		var approved bool
		if s.db.QueryRow(ctx, `SELECT id, approved_by IS NOT NULL FROM artifacts WHERE tenant_id=$1 AND sha256=$2`, ownerTenant(ctx), out.SHA256).Scan(&out.ID, &approved) == nil {
			if !approved {
				out.Status = "pending"
			}
			return out, nil
		}
	}
	if err != nil {
		return out, err
	}
	if out.ID = rowID; pending {
		out.Status = "pending"
	}
	return out, nil
}

// expireUploads drops sessions older than a day and their spool files.
func (s *Server) expireUploads(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `DELETE FROM upload_sessions WHERE created_at < now() - interval '24 hours' RETURNING id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, id := range ids {
		if p, err := spoolPath(id); err == nil {
			_ = os.Remove(p)
		}
	}
	return err
}

// conflictUpload answers an uploadConflict: a problem that also carries
// the session (id, chunk, received, size) to resume from.
func conflictUpload(w http.ResponseWriter, err error) bool {
	var c uploadConflict
	if !errors.As(err, &c) {
		return false
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:limdm:problem:conflict", "code": "conflict", "title": "Conflict", "status": http.StatusConflict,
		"detail": "resume the upload at received", "id": c.ID, "chunk": c.Chunk, "received": c.Received, "size": c.Size})
	return true
}

// ---- console API ----

func (s *Server) apiUploadOpen(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var in api.UploadOpen
	if !decodeJSON(w, r, &in) {
		return
	}
	out, err := s.openUpload(r.Context(), c.sess(), in)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, out)
}

func (s *Server) apiUploadChunk(w http.ResponseWriter, r *http.Request, c apiCaller) {
	out, err := s.putChunk(r.Context(), c.sess(), r.PathValue("id"), r.Header.Get("Content-Range"), r.Body)
	if conflictUpload(w, err) {
		return
	}
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) apiUploadComplete(w http.ResponseWriter, r *http.Request, c apiCaller) {
	out, err := s.completeUpload(r.Context(), c.sess(), r.PathValue("id"))
	if conflictUpload(w, err) {
		return
	}
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, out)
}
