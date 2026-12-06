package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // Content-MD5 is an S3 integrity header (required with Object Lock), not a security control
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Storage targets for backups and uploaded packages: a local directory
// (also a mounted NFS share), an S3 compatible bucket (AWS, MinIO, Ceph,
// Hetzner, Wasabi) and an SFTP server. Other services are reached through
// rclone (https://docs.limdm.com/operations/backup/). Objects are written from a local file, so S3
// gets its checksums and SFTP and local writes can be renamed into place.

// blobStore is one storage target.
type blobStore interface {
	Put(ctx context.Context, name, file string) error
	Get(ctx context.Context, name string) (io.ReadCloser, error)
	List(ctx context.Context, prefix string) ([]blobInfo, error)
	Delete(ctx context.Context, name string) error
}

type blobInfo struct {
	Name     string
	Size     int64
	Modified time.Time
}

// StoreTarget configures a storage target. Secrets are sealed with the
// session key (SecretEnc: S3 secret key, B2 application key, SFTP or WebDAV
// password or WebDAV token; KeyEnc: SFTP private key) and never rendered.
// B2 uses Region (us-west-004 ...), Bucket and AccessKey (the key id);
// WebDAV uses Endpoint (the folder URL) and User (empty: bearer token).
type StoreTarget struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // local | s3 | b2 | sftp | webdav
	Dir  string `json:"dir,omitempty"`
	// S3
	Endpoint  string `json:"endpoint,omitempty"` // https://s3.eu-central-1.amazonaws.com, https://fsn1.your-objectstorage.com ...
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	AccessKey string `json:"access_key,omitempty"`
	PathStyle bool   `json:"path_style,omitempty"`
	LockMode  string `json:"lock_mode,omitempty"` // "", GOVERNANCE or COMPLIANCE (S3 Object Lock)
	LockDays  int    `json:"lock_days,omitempty"`
	// SFTP
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port,omitempty"`
	User    string `json:"user,omitempty"`
	HostKey string `json:"host_key,omitempty"` // known_hosts style key or SHA256:... fingerprint

	SecretEnc string `json:"secret_enc,omitempty"`
	KeyEnc    string `json:"key_enc,omitempty"`
}

var (
	targetNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	s3PrefixRe   = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,200}$`)
)

func (t StoreTarget) validate() error {
	if !targetNameRe.MatchString(t.Name) {
		return errors.New("target name: lowercase letters, digits, - and _, up to 32 characters")
	}
	switch t.Kind {
	case "local":
		if !filepath.IsAbs(t.Dir) || filepath.Clean(t.Dir) != t.Dir {
			return errors.New("local target: an absolute, clean directory path")
		}
	case "s3":
		if u, err := url.Parse(t.Endpoint); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
			return errors.New("S3 target: the endpoint must be an https URL without path, e.g. https://s3.eu-central-1.amazonaws.com")
		}
		if t.Bucket == "" || t.AccessKey == "" || t.Region == "" {
			return errors.New("S3 target: bucket, region and access key are required")
		}
		if !s3BucketRe.MatchString(t.Bucket) || strings.Contains(t.Bucket, "..") {
			return errors.New("S3 target: a bucket name has 3 to 63 lowercase letters, digits, dots and hyphens")
		}
		// a dotted bucket as host name is not covered by the wildcard
		// certificate of the endpoint
		if strings.Contains(t.Bucket, ".") && !t.PathStyle {
			return errors.New("S3 target: a bucket name with dots needs path style addressing")
		}
		if !s3PrefixRe.MatchString(t.Prefix) || strings.Contains(t.Prefix, "..") {
			return errors.New("S3 target: invalid prefix")
		}
		if t.LockMode != "" && t.LockMode != "GOVERNANCE" && t.LockMode != "COMPLIANCE" || t.LockMode != "" && (t.LockDays < 1 || t.LockDays > 3650) {
			return errors.New("S3 Object Lock: mode GOVERNANCE or COMPLIANCE with 1 to 3650 days")
		}
	case "sftp":
		if !hostOrIPName(t.Host) || t.User == "" || t.Port < 0 || t.Port > 65535 {
			return errors.New("SFTP target: host and user are required")
		}
		if t.HostKey == "" {
			return errors.New("SFTP target: the server host key is required (ssh-keyscan HOST, or its SHA256 fingerprint)")
		}
		if _, _, err := hostKeyCallback(t.HostKey); err != nil {
			return err
		}
		if !path.IsAbs(t.Dir) {
			return errors.New("SFTP target: an absolute directory path")
		}
	case "b2":
		if !b2RegionRe.MatchString(t.Region) || !b2BucketRe.MatchString(t.Bucket) || t.AccessKey == "" {
			return errors.New("B2 target: region (like us-west-004, from the bucket's endpoint), bucket and application key id are required")
		}
		if !s3PrefixRe.MatchString(t.Prefix) || strings.Contains(t.Prefix, "..") {
			return errors.New("B2 target: invalid prefix")
		}
		if t.LockMode != "" && t.LockMode != "GOVERNANCE" && t.LockMode != "COMPLIANCE" || t.LockMode != "" && (t.LockDays < 1 || t.LockDays > 3650) {
			return errors.New("B2 file lock: mode GOVERNANCE or COMPLIANCE with 1 to 3650 days")
		}
	case "webdav":
		if u, err := url.Parse(t.Endpoint); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" {
			return errors.New("WebDAV target: an https folder URL without credentials, e.g. https://cloud.example.com/remote.php/dav/files/backup/limdm")
		}
	default:
		return errors.New("target kind: local, s3, b2, sftp or webdav")
	}
	return nil
}

var (
	b2RegionRe = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[0-9]{3}$`)
	b2BucketRe = regexp.MustCompile(`^[A-Za-z0-9-]{6,50}$`)
	s3BucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
)

var hostNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$`)

func hostOrIPName(s string) bool { return net.ParseIP(s) != nil || hostNameRe.MatchString(s) }

// storeClient talks to S3, B2 and WebDAV targets. It follows no
// redirect (Go would resend the credentials to the same host over plain
// http, and a redirect could reach an internal host) and gives up on a
// server that does not answer, which would hold the backup lock forever.
// Bodies have no overall timeout (archives are large); storeSend ends a
// transfer that stalls. The header wait is as long, as Nextcloud answers
// the final PUT and MOVE of a large file only after its post processing.
func storeClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = storeIdle
	// through a proxy the target is resolved and pinned here (dialPinned):
	// private networks are fine for a backup target, loopback and link
	// local (cloud metadata) are not
	tr.Proxy = nil
	d := *safeDialer // refuses loopback and link local without a proxy too
	d.Timeout = 30 * time.Second
	direct := d.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialPinned(withPrivate(ctx, true), network, addr, direct)
	}
	return &http.Client{Transport: pinnedTransport{tr}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// storeIdle ends a transfer through which no byte moved for this long: a
// target or proxy that keeps the connection open but stops reading or
// sending would otherwise hold the backup lock forever. A var for tests.
var storeIdle = 10 * time.Minute

// stallWatch cancels its context when no byte moved for storeIdle.
type stallWatch struct {
	idle    time.Duration
	t       *time.Timer
	cancel  context.CancelFunc
	reading atomic.Bool // the response body is read: request body reads no longer count
	stalled atomic.Bool
}

func newStallWatch(ctx context.Context) (context.Context, *stallWatch) {
	ctx, cancel := context.WithCancel(ctx)
	w := &stallWatch{idle: storeIdle, cancel: cancel}
	w.t = time.AfterFunc(w.idle, func() { w.stalled.Store(true); cancel() })
	return ctx, w
}

func (w *stallWatch) stop() { w.t.Stop(); w.cancel() }

// explain names a stall as the cause of err.
func (w *stallWatch) explain(err error) error {
	if err != nil && w.stalled.Load() {
		return fmt.Errorf("the target moved no data for %v: %w", w.idle, err)
	}
	return err
}

// sendBody is a body being sent: every read the peer takes rearms the watch.
type sendBody struct {
	io.Reader
	w *stallWatch
}

func (b sendBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if n > 0 && !b.w.reading.Load() {
		b.w.t.Reset(b.w.idle)
	}
	return n, err
}

// recvBody is a body being received: only a read that waits counts, so a
// slow consumer never ends the transfer. Close ends the watch.
type recvBody struct {
	io.ReadCloser
	w *stallWatch
}

func newRecvBody(rc io.ReadCloser, w *stallWatch) recvBody {
	w.reading.Store(true)
	w.t.Stop()
	return recvBody{rc, w}
}

func (b recvBody) Read(p []byte) (int, error) {
	b.w.t.Reset(b.w.idle)
	n, err := b.ReadCloser.Read(p)
	b.w.t.Stop()
	if err == io.EOF {
		return n, err
	}
	return n, b.w.explain(err)
}

// WriteTo keeps the WriteTo of the body (SFTP: reads in flight instead of
// one 32 KiB packet per round trip) for io.Copy. Time spent in dst does not
// count as a stall, as with Read.
func (b recvBody) WriteTo(dst io.Writer) (int64, error) {
	wt, ok := b.ReadCloser.(io.WriterTo)
	if !ok {
		return io.Copy(dst, struct{ io.Reader }{b})
	}
	b.w.t.Reset(b.w.idle)
	n, err := wt.WriteTo(recvSink{dst, b.w})
	b.w.t.Stop()
	return n, b.w.explain(err)
}

// recvSink stops the stall watch while dst takes a chunk.
type recvSink struct {
	dst io.Writer
	w   *stallWatch
}

func (s recvSink) Write(p []byte) (int, error) {
	s.w.t.Stop()
	n, err := s.dst.Write(p)
	s.w.t.Reset(s.w.idle)
	return n, err
}

func (b recvBody) Close() error {
	err := b.ReadCloser.Close()
	b.w.stop()
	return err
}

// storeAttempts and storeRetryWait: a transient failure (a network error,
// a stall, 423, 429 or 5xx; B2 answers 503 routinely) is retried with
// exponential backoff and jitter, or after the Retry-After the target asks
// for, at most storeRetryMax.
var (
	storeAttempts  = 4
	storeRetryWait = time.Second
	storeRetryMax  = time.Minute
)

// retryable reports whether a failed attempt is sent again. POST (S3
// initiate and complete) and MOVE are not idempotent: without a check of
// their effect (checked) they are repeated only after an answer that says
// the request was not carried out (423, 429, 503), never after a lost
// answer or another 5xx.
func retryable(method string, checked bool, resp *http.Response, err error) bool {
	idempotent := checked || method != http.MethodPost && method != "MOVE"
	if err != nil {
		return idempotent
	}
	switch resp.StatusCode {
	case http.StatusLocked, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusGatewayTimeout:
		return idempotent
	}
	return false
}

// storeSend sends the request mk builds, once per attempt with a fresh
// body, and returns the last response whatever its status; err is set only
// when no response came. The response body keeps the stall watch until it
// is closed. done, when set, reports whether the effect of the request is
// already in place (the destination object exists): it is asked before a
// retry and after a failure that may hide a success (a lost answer or a
// retried request), and a yes is an empty 200. A request that went through
// but whose answer was lost then neither runs twice (a second locked
// version) nor fails the run (an archive left outside prune).
func storeSend(ctx context.Context, client *http.Client, mk func(context.Context) (*http.Request, error), done func(context.Context) bool) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		if attempt > 1 && done != nil && done(ctx) {
			return storeDone(), nil
		}
		actx, w := newStallWatch(ctx)
		req, err := mk(actx)
		if err != nil {
			w.stop()
			return nil, err
		}
		if req.Body != nil && req.Body != http.NoBody {
			req.Body = struct {
				io.Reader
				io.Closer
			}{sendBody{req.Body, w}, req.Body}
		}
		resp, err := client.Do(req)
		err = w.explain(err)
		if attempt >= storeAttempts || ctx.Err() != nil || !retryable(req.Method, done != nil, resp, err) {
			if done != nil && (err != nil || attempt > 1 && resp.StatusCode/100 != 2) && done(ctx) {
				if err == nil {
					resp.Body.Close()
				}
				w.stop()
				return storeDone(), nil
			}
			if err != nil {
				w.stop()
				return nil, err
			}
			resp.Body = newRecvBody(resp.Body, w)
			return resp, nil
		}
		wait := storeRetryWait << (attempt - 1)
		wait += rand.N(wait) //nolint:gosec // jitter, not a secret
		if err == nil {
			if v, perr := strconv.Atoi(resp.Header.Get("Retry-After")); perr == nil && v >= 0 {
				wait = time.Duration(v) * time.Second
			} else if t, perr := http.ParseTime(resp.Header.Get("Retry-After")); perr == nil {
				wait = time.Until(t)
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
		}
		w.stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(min(max(wait, 0), storeRetryMax)):
		}
	}
}

// storeDone answers a request whose effect storeSend found in place.
func storeDone() *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{}, Body: http.NoBody}
}

// objectMissing marks a missing object, so callers can tell it with
// errors.Is(err, os.ErrNotExist).
func objectMissing(what string) error { return fmt.Errorf("%s: %w", what, os.ErrNotExist) }

// localTargetProblem refuses a local target inside a directory the backup
// reads or the server manages: archives would end up in the next archive.
// Paths are compared as written and with symbolic links resolved, so a link
// into the CA directory counts as the CA directory.
func (s *Server) localTargetProblem(dir string) error {
	dirs := []string{filepath.Clean(dir), realPath(dir)}
	under := func(d string) bool {
		for _, p := range []string{d, realPath(d)} {
			for _, x := range dirs {
				if x == p || strings.HasPrefix(x, p+string(filepath.Separator)) {
					return true
				}
			}
		}
		return false
	}
	for _, d := range []string{s.cfg.CADir, s.cfg.ReleaseDir, artifactDir()} {
		if d = filepath.Clean(d); d != "." && under(d) {
			return errors.New("local target: the directory must not lie inside the CA, release or package directory")
		}
	}
	// sweepTemp removes limdm-* entries of the temporary directory at start
	tmp := filepath.Clean(os.TempDir())
	for _, x := range dirs {
		for _, t := range []string{tmp, realPath(tmp)} {
			if x == t || strings.HasPrefix(x, filepath.Join(t, "limdm-")) {
				return errors.New("local target: the server empties limdm-* entries of the temporary directory at start; choose another directory")
			}
		}
	}
	return nil
}

// realPath resolves the symbolic links of the longest existing part of p;
// the rest, not created yet, is kept as written.
func realPath(p string) string {
	p, rest := filepath.Clean(p), ""
	for {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(p, rest)
		}
		rest, p = filepath.Join(filepath.Base(p), rest), parent
	}
}

// openStore builds the store of a target with its secrets opened.
func (s *Server) openStore(t StoreTarget) (blobStore, error) {
	secret, err := s.openField("store."+t.Name+".secret", t.SecretEnc)
	if err != nil {
		return nil, fmt.Errorf("target %s: secret: %w", t.Name, err)
	}
	switch t.Kind {
	case "local":
		if err := s.localTargetProblem(t.Dir); err != nil {
			return nil, err
		}
		return localStore{dir: t.Dir}, nil
	case "s3":
		return &s3Store{endpoint: strings.TrimRight(t.Endpoint, "/"), region: t.Region, bucket: t.Bucket, prefix: t.Prefix,
			key: t.AccessKey, secret: secret, pathStyle: t.PathStyle, lockMode: t.LockMode, lockDays: t.LockDays,
			client: storeClient(), now: time.Now}, nil
	case "b2":
		// Backblaze's S3 compatible API: the same signing, multipart upload
		// for large files and Object Lock headers (file lock) as S3
		return &s3Store{endpoint: "https://s3." + t.Region + ".backblazeb2.com", region: t.Region, bucket: t.Bucket, prefix: t.Prefix,
			key: t.AccessKey, secret: secret, pathStyle: true, lockMode: t.LockMode, lockDays: t.LockDays,
			client: storeClient(), now: time.Now}, nil
	case "webdav":
		return &davStore{base: strings.TrimRight(t.Endpoint, "/"), user: t.User, secret: secret, client: storeClient()}, nil
	case "sftp":
		key, err := s.openField("store."+t.Name+".key", t.KeyEnc)
		if err != nil {
			return nil, fmt.Errorf("target %s: private key: %w", t.Name, err)
		}
		cb, algos, err := hostKeyCallback(t.HostKey)
		if err != nil {
			return nil, err
		}
		var auth []ssh.AuthMethod
		if key != "" {
			signer, err := ssh.ParsePrivateKey([]byte(key))
			if err != nil {
				return nil, fmt.Errorf("target %s: private key: %w", t.Name, err)
			}
			auth = append(auth, ssh.PublicKeys(signer))
		}
		if secret != "" {
			auth = append(auth, ssh.Password(secret))
		}
		port := t.Port
		if port == 0 {
			port = 22
		}
		return &sftpStore{addr: net.JoinHostPort(t.Host, strconv.Itoa(port)), cfg: &ssh.ClientConfig{User: t.User, Auth: auth,
			HostKeyCallback: cb, Timeout: 20 * time.Second}, algos: algos, dir: t.Dir}, nil
	}
	return nil, fmt.Errorf("unknown target kind %q", t.Kind)
}

var errHostKeyMismatch = errors.New("SFTP host key mismatch")

// hostKeyCallback pins the SFTP server key: a known_hosts or
// authorized_keys style line, or the SHA256 fingerprint ssh-keygen -l prints.
// algos are the host key algorithm groups to offer, one handshake each in
// turn: the server presents the key of the first algorithm both support,
// so only the pinned key's algorithms are offered. A fingerprint does not
// name its algorithm; each group is tried until the key matches.
func hostKeyCallback(v string) (cb ssh.HostKeyCallback, algos [][]string, err error) {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "SHA256:") {
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != v {
				return fmt.Errorf("%w: %s does not match the configured %s", errHostKeyMismatch, ssh.FingerprintSHA256(key), v)
			}
			return nil
		}, [][]string{{ssh.KeyAlgoED25519}, {ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521},
			{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}}, nil
	}
	fields := strings.Fields(v)
	if len(fields) >= 3 && !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") {
		v = strings.Join(fields[1:], " ") // known_hosts: drop the host name column
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(v))
	if err != nil {
		return nil, nil, errors.New("SFTP host key: a key line (ssh-keyscan) or a SHA256:... fingerprint")
	}
	group := []string{key.Type()}
	if key.Type() == ssh.KeyAlgoRSA {
		group = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return ssh.FixedHostKey(key), [][]string{group}, nil
}

// ---- local directory ----

type localStore struct{ dir string }

func (l localStore) path(name string) (string, error) {
	p := filepath.Join(l.dir, filepath.FromSlash(name))
	if !strings.HasPrefix(p, filepath.Clean(l.dir)+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid object name %q", name)
	}
	return p, nil
}

func (l localStore) Put(_ context.Context, name, file string) error {
	dst, err := l.path(name)
	if err != nil {
		return err
	}
	// base is the deepest directory that exists: MkdirAll adds entries below
	// it, and a new directory is durable only once its parent is synced
	base := filepath.Dir(dst)
	for _, err := os.Stat(base); err != nil && filepath.Dir(base) != base; _, err = os.Stat(base) {
		base = filepath.Dir(base)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return l.hint(err)
	}
	src, err := os.Open(file)
	if err != nil {
		return err
	}
	defer src.Close()
	sweepStaged(filepath.Dir(dst))
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".put-*")
	if err != nil {
		return l.hint(err)
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return err
	}
	for d := filepath.Dir(dst); ; d = filepath.Dir(d) {
		if err := syncDir(d); err != nil || d == base || filepath.Dir(d) == d {
			return err
		}
	}
}

// hint explains a read only file system: the service unit lets the server
// write only below its state directory.
func (l localStore) hint(err error) error {
	if errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("%w: the service may not write to %s; allow it with ReadWritePaths in a systemd drop in (https://docs.limdm.com/operations/backup/)", err, l.dir)
	}
	return err
}

// sweepStaged removes staged files older than staleUpload, left behind by
// a run that was killed during an upload.
func sweepStaged(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && strings.HasPrefix(e.Name(), ".put-") && fi.Mode().IsRegular() && time.Since(fi.ModTime()) > staleUpload {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// syncDir makes a rename in dir durable: POSIX keeps the new directory
// entry only in memory until the directory itself is synced.
// A var for tests.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (l localStore) Get(_ context.Context, name string) (io.ReadCloser, error) {
	p, err := l.path(name)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

func (l localStore) List(_ context.Context, prefix string) ([]blobInfo, error) {
	var out []blobInfo
	err := filepath.WalkDir(l.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return filepath.SkipAll
			}
			return err
		}
		if d.IsDir() || strings.HasPrefix(d.Name(), ".put-") {
			return nil
		}
		rel, _ := filepath.Rel(l.dir, p)
		rel = filepath.ToSlash(rel)
		if !strings.HasPrefix(rel, prefix) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, blobInfo{Name: rel, Size: fi.Size(), Modified: fi.ModTime()})
		return nil
	})
	return out, err
}

func (l localStore) Delete(_ context.Context, name string) error {
	p, err := l.path(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// ---- S3 (Signature Version 4) ----

type s3Store struct {
	endpoint, region, bucket, prefix, key, secret string
	pathStyle                                     bool
	lockMode                                      string
	lockDays                                      int
	client                                        *http.Client
	now                                           func() time.Time
}

// objectKey is the key of an object below the target prefix.
func (c *s3Store) objectKey(name string) string {
	if p := strings.Trim(c.prefix, "/"); p != "" {
		return p + "/" + name
	}
	return name
}

func (c *s3Store) objectURL(name string, q url.Values) *url.URL {
	u := c.bucketURL(q)
	u.Path = strings.TrimSuffix(u.Path, "/") + "/" + c.objectKey(name)
	return u
}

func (c *s3Store) bucketURL(q url.Values) *url.URL {
	u, _ := url.Parse(c.endpoint)
	if c.pathStyle {
		u.Path = "/" + c.bucket
	} else {
		u.Host = c.bucket + "." + u.Host
		u.Path = "/"
	}
	u.RawQuery = q.Encode()
	return u
}

// s3Escape encodes like AWS: everything except unreserved characters, and
// "/" too unless it separates path segments.
func s3Escape(s string, slash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '.', c == '_', c == '~', c == '/' && !slash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// sign adds the SigV4 headers. payload is the hex SHA-256 of the body.
func (c *s3Store) sign(req *http.Request, payload string) {
	t := c.now().UTC()
	amzDate, day := t.Format("20060102T150405Z"), t.Format("20060102")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payload)
	headers := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") || lk == "content-md5" || lk == "range" || lk == "content-type" {
			// canonical value: trimmed, runs of spaces as one (SigV4 Trimall)
			headers[lk] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	q := req.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var query []string
	for _, k := range keys {
		for _, v := range q[k] {
			query = append(query, s3Escape(k, true)+"="+s3Escape(v, true))
		}
	}
	signed := strings.Join(names, ";")
	canon := strings.Join([]string{req.Method, s3Escape(req.URL.Path, false), strings.Join(query, "&"), canonHeaders.String(), signed, payload}, "\n")
	scope := day + "/" + c.region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canon))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA256([]byte("AWS4"+c.secret), day)
	k = hmacSHA256(k, c.region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.key+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(hmacSHA256(k, toSign)))
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// do sends a signed request; body opens the body anew for every attempt
// (nil: none). A missing object is an error wrapping os.ErrNotExist.
func (c *s3Store) do(ctx context.Context, method string, u *url.URL, body func() io.Reader, size int64, payload string, hdr http.Header) (*http.Response, error) {
	return c.send(ctx, method, u, body, size, payload, hdr, nil)
}

// send is do with the effect check of storeSend.
func (c *s3Store) send(ctx context.Context, method string, u *url.URL, body func() io.Reader, size int64, payload string, hdr http.Header, done func(context.Context) bool) (*http.Response, error) {
	resp, err := storeSend(ctx, c.client, func(ctx context.Context) (*http.Request, error) {
		var r io.Reader
		if body != nil && size > 0 {
			r = body()
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), r)
		if err != nil {
			return nil, err
		}
		req.ContentLength = size
		for k, v := range hdr {
			req.Header[k] = v
		}
		if r != nil && method == http.MethodPut {
			req.Header.Set("Expect", "100-continue") // not signed: a refusal comes before the body
		}
		c.sign(req, payload)
		return req, nil
	}, done)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		var e struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = xml.Unmarshal(b, &e)
		if resp.StatusCode == http.StatusNotFound && e.Code != "NoSuchBucket" { // NoSuchKey, NoSuchUpload, HEAD without a body
			return nil, objectMissing(fmt.Sprintf("S3 %s %s", method, u.Path))
		}
		if e.Code != "" {
			return nil, fmt.Errorf("S3 %s: %s: %s", method, e.Code, e.Message)
		}
		return nil, fmt.Errorf("S3 %s: %s", method, resp.Status)
	}
	return resp, nil
}

func (c *s3Store) Put(ctx context.Context, name, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	sh, mh := sha256.New(), md5.New() //nolint:gosec // Object Lock requires Content-MD5; SHA-256 signs the payload
	size, err := io.Copy(io.MultiWriter(sh, mh), f)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	hdr := http.Header{}
	hdr.Set("Content-Type", "application/octet-stream")
	if c.lockMode != "" {
		hdr.Set("x-amz-object-lock-mode", c.lockMode)
		hdr.Set("x-amz-object-lock-retain-until-date", c.now().UTC().AddDate(0, 0, c.lockDays).Format(time.RFC3339))
	}
	if size > s3PartSize {
		return c.putMultipart(ctx, name, f, size, hdr)
	}
	hdr.Set("Content-MD5", base64.StdEncoding.EncodeToString(mh.Sum(nil)))
	body := func() io.Reader { return io.NewSectionReader(f, 0, size) }
	// a PUT whose answer was lost is not sent again when the object is
	// there: on a versioned bucket the first one would stay as a noncurrent
	// version, under Object Lock undeletable until the lock ends
	resp, err := c.send(ctx, http.MethodPut, c.objectURL(name, nil), body, size, hex.EncodeToString(sh.Sum(nil)), hdr, c.stored(name, size, hex.EncodeToString(mh.Sum(nil))))
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// s3PartSize splits large archives into multipart uploads (a single PUT
// takes at most 5 GiB on S3 and B2); a var so tests can lower it.
var s3PartSize int64 = 256 << 20

// putMultipart uploads in parts of s3PartSize; the Object Lock headers go
// with the creation, every part carries its Content-MD5. A failed upload
// is aborted so no parts are left behind.
func (c *s3Store) putMultipart(ctx context.Context, name string, f *os.File, size int64, hdr http.Header) error {
	c.abortStale(ctx)
	resp, err := c.do(ctx, http.MethodPost, c.objectURL(name, url.Values{"uploads": {""}}), nil, 0, emptySHA256, hdr)
	if err != nil {
		return err
	}
	var start struct {
		UploadID string `xml:"UploadId"`
	}
	err = xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&start)
	resp.Body.Close()
	if err != nil || start.UploadID == "" {
		return fmt.Errorf("S3 multipart upload: no upload id: %w", err)
	}
	type part struct {
		Number int    `xml:"PartNumber"`
		ETag   string `xml:"ETag"`
	}
	var parts []part
	err = func() error {
		for off, n := int64(0), 1; off < size; off, n = off+s3PartSize, n+1 {
			sec := io.NewSectionReader(f, off, min(s3PartSize, size-off))
			sh, mh := sha256.New(), md5.New() //nolint:gosec // Content-MD5 per part, as above
			if _, err := io.Copy(io.MultiWriter(sh, mh), sec); err != nil {
				return err
			}
			h := http.Header{}
			h.Set("Content-MD5", base64.StdEncoding.EncodeToString(mh.Sum(nil)))
			q := url.Values{"partNumber": {strconv.Itoa(n)}, "uploadId": {start.UploadID}}
			body := func() io.Reader { return io.NewSectionReader(f, off, sec.Size()) }
			resp, err := c.do(ctx, http.MethodPut, c.objectURL(name, q), body, sec.Size(), hex.EncodeToString(sh.Sum(nil)), h)
			if err != nil {
				return fmt.Errorf("part %d: %w", n, err)
			}
			resp.Body.Close()
			parts = append(parts, part{n, resp.Header.Get("ETag")})
		}
		body, _ := xml.Marshal(struct {
			XMLName xml.Name `xml:"CompleteMultipartUpload"`
			Parts   []part   `xml:"Part"`
		}{Parts: parts})
		sum := sha256.Sum256(body)
		// a retried completion answers 404 (NoSuchUpload) when the first one went through
		resp, err := c.send(ctx, http.MethodPost, c.objectURL(name, url.Values{"uploadId": {start.UploadID}}), func() io.Reader { return bytes.NewReader(body) }, int64(len(body)), hex.EncodeToString(sum[:]), nil, c.stored(name, size, ""))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if bytes.Contains(b, []byte("<Error>")) { // S3 may report a failed completion with 200
			return fmt.Errorf("S3 complete multipart upload: %s", truncate(string(b), 300))
		}
		return nil
	}()
	if err != nil {
		if r, aerr := c.do(context.WithoutCancel(ctx), http.MethodDelete, c.objectURL(name, url.Values{"uploadId": {start.UploadID}}), nil, 0, emptySHA256, nil); aerr == nil {
			r.Body.Close()
		}
	}
	return err
}

// stored checks that name holds size bytes and, with md5 (hex), that its
// ETag is that MD5 (a single PUT without SSE-KMS).
func (c *s3Store) stored(name string, size int64, md5 string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		resp, err := c.do(ctx, http.MethodHead, c.objectURL(name, nil), nil, 0, emptySHA256, nil)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.ContentLength == size && (md5 == "" || strings.Trim(resp.Header.Get("ETag"), `"`) == md5)
	}
}

// staleUpload is the age after which an unfinished multipart upload below
// the prefix belongs to a run that was killed; its parts are billed until
// aborted.
const staleUpload = 24 * time.Hour

// abortStale aborts multipart uploads of backup archives (limdm-*) below
// the prefix older than staleUpload, best effort: a bucket lifecycle rule
// does the same. Uploads of other programs in a shared bucket stay.
func (c *s3Store) abortStale(ctx context.Context) {
	resp, err := c.do(ctx, http.MethodGet, c.bucketURL(url.Values{"uploads": {""}, "prefix": {c.objectKey("")}}), nil, 0, emptySHA256, nil)
	if err != nil {
		return
	}
	var res struct {
		Uploads []struct {
			Key       string    `xml:"Key"`
			UploadID  string    `xml:"UploadId"`
			Initiated time.Time `xml:"Initiated"`
		} `xml:"Upload"`
	}
	err = xml.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&res)
	resp.Body.Close()
	if err != nil {
		return
	}
	for _, u := range res.Uploads {
		name, ok := strings.CutPrefix(u.Key, c.objectKey(""))
		if !ok || !strings.HasPrefix(path.Base(name), "limdm-") || u.UploadID == "" || u.Initiated.IsZero() || c.now().Sub(u.Initiated) < staleUpload {
			continue
		}
		if r, err := c.do(ctx, http.MethodDelete, c.objectURL(name, url.Values{"uploadId": {u.UploadID}}), nil, 0, emptySHA256, nil); err == nil {
			r.Body.Close()
		}
	}
}

func (c *s3Store) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	resp, err := c.do(ctx, http.MethodGet, c.objectURL(name, nil), nil, 0, emptySHA256, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Delete removes the current version: on a versioned bucket (Object Lock
// needs one) a plain DELETE only adds a delete marker and the archive stays
// stored. Under a lock S3 refuses the versioned delete until it ends.
func (c *s3Store) Delete(ctx context.Context, name string) error {
	head, err := c.do(ctx, http.MethodHead, c.objectURL(name, nil), nil, 0, emptySHA256, nil)
	if err != nil {
		return err
	}
	head.Body.Close()
	var q url.Values
	if v := head.Header.Get("x-amz-version-id"); v != "" {
		q = url.Values{"versionId": {v}}
	}
	resp, err := c.do(ctx, http.MethodDelete, c.objectURL(name, q), nil, 0, emptySHA256, nil)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (c *s3Store) List(ctx context.Context, prefix string) ([]blobInfo, error) {
	full := c.objectKey(prefix)
	var out []blobInfo
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {full}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := c.do(ctx, http.MethodGet, c.bucketURL(q), nil, 0, emptySHA256, nil)
		if err != nil {
			return nil, err
		}
		var res struct {
			Contents []struct {
				Key          string    `xml:"Key"`
				Size         int64     `xml:"Size"`
				LastModified time.Time `xml:"LastModified"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		err = xml.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&res)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("S3 list: %w", err)
		}
		for _, o := range res.Contents {
			name := strings.TrimPrefix(o.Key, c.objectKey(""))
			out = append(out, blobInfo{Name: name, Size: o.Size, Modified: o.LastModified})
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			return out, nil
		}
		token = res.NextContinuationToken
	}
}

// objectLock reports whether the bucket has Object Lock enabled.
func (c *s3Store) objectLock(ctx context.Context) (bool, error) {
	resp, err := c.do(ctx, http.MethodGet, c.bucketURL(url.Values{"object-lock": {""}}), nil, 0, emptySHA256, nil)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "ObjectLockConfigurationNotFound") { // a 404 like a missing object
			return false, nil
		}
		return false, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return bytes.Contains(b, []byte("Enabled")), nil
}

// ---- SFTP ----

type sftpStore struct {
	addr, dir string
	cfg       *ssh.ClientConfig
	algos     [][]string // host key algorithm groups (hostKeyCallback); nil: the defaults
	// dialer opens the connection; nil: safeDialer, which refuses loopback
	// and link local addresses as for the other targets (tests replace it)
	dialer func(ctx context.Context, network, addr string) (net.Conn, error)
}

// sftpKeepalive is the interval of SSH keepalive requests; a server that
// does not answer one within two intervals is cut off. A var for tests.
var sftpKeepalive = 30 * time.Second

// keepalive closes the connection when the server stops answering, until
// done is closed.
func keepalive(client *ssh.Client, done <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		res := make(chan error, 1)
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil) // a refusal is an answer too
			res <- err
		}()
		select {
		case <-done:
			return
		case err := <-res:
			if err == nil {
				continue
			}
		case <-time.After(2 * every):
		}
		_ = client.Close()
		return
	}
}

// sftpConcurrency is the number of SFTP requests in flight per file.
const sftpConcurrency = 64

// sftpFile closes the SFTP session with the file it reads.
type sftpFile struct {
	*sftp.File
	close func()
}

func (f sftpFile) Close() error {
	err := f.File.Close()
	f.close()
	return err
}

func (c *sftpStore) open(ctx context.Context) (*sftp.Client, func(), error) {
	client, stop, err := c.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	done := make(chan struct{})
	go keepalive(client, done, sftpKeepalive)
	// writes in flight instead of one 32 KiB packet per round trip; a cut
	// off upload leaves only the staged file
	f, err := sftp.NewClient(client, sftp.UseConcurrentWrites(true), sftp.MaxConcurrentRequestsPerFile(sftpConcurrency))
	if err != nil {
		close(done)
		stop()
		_ = client.Close()
		return nil, nil, err
	}
	return f, func() { close(done); stop(); _ = f.Close(); _ = client.Close() }, nil
}

// dial connects and completes the SSH handshake, offering each host key
// algorithm group in turn while the key does not match. The handshake has a
// deadline, and ending ctx closes the connection: a server that accepts and
// then stalls would otherwise hold the backup lock forever.
func (c *sftpStore) dial(ctx context.Context) (*ssh.Client, func() bool, error) {
	groups := c.algos
	if len(groups) == 0 {
		groups = [][]string{nil}
	}
	var mismatch error // the first: it names the configured key
	for _, algos := range groups {
		cfg := *c.cfg
		cfg.HostKeyAlgorithms = algos
		dial := c.dialer
		if dial == nil {
			d := *safeDialer
			d.Timeout = cfg.Timeout
			dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.DialContext(withPrivate(ctx, true), network, addr)
			}
		}
		conn, err := dial(ctx, "tcp", c.addr)
		if err != nil {
			return nil, nil, err
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
		sc, chans, reqs, err := ssh.NewClientConn(conn, c.addr, &cfg)
		if err == nil {
			_ = conn.SetDeadline(time.Time{})
			return ssh.NewClient(sc, chans, reqs), stop, nil
		}
		stop()
		conn.Close()
		var neg *ssh.AlgorithmNegotiationError
		switch {
		case errors.Is(err, errHostKeyMismatch):
			if mismatch == nil {
				mismatch = err
			}
		case errors.As(err, &neg) && neg.What == "host key": // the server has no key of this group
		default:
			return nil, nil, fmt.Errorf("SFTP: %w", err)
		}
	}
	if mismatch == nil {
		mismatch = errors.New("the server has no host key of the configured type")
	}
	return nil, nil, fmt.Errorf("SFTP: %w", mismatch)
}

func (c *sftpStore) Put(ctx context.Context, name, file string) error {
	ctx, watch := newStallWatch(ctx) // ending ctx closes the connection (dial)
	defer watch.stop()
	err := c.put(ctx, name, file, watch)
	return watch.explain(err)
}

func (c *sftpStore) put(ctx context.Context, name, file string, watch *stallWatch) error {
	cl, done, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer done()
	dst := path.Join(c.dir, name)
	if err := cl.MkdirAll(path.Dir(dst)); err != nil {
		return err
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	src := sendBody{f, watch}
	if entries, err := cl.ReadDir(path.Dir(dst)); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".put-") && e.Mode().IsRegular() && time.Since(e.ModTime()) > staleUpload {
				_ = cl.Remove(path.Join(path.Dir(dst), e.Name()))
			}
		}
	}
	tmp := path.Join(path.Dir(dst), ".put-"+path.Base(dst))
	w, err := cl.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	err = func() error {
		// writes in flight: ReadFrom would send one packet per round trip,
		// as src does not tell its size
		if _, err := w.ReadFromWithConcurrency(src, sftpConcurrency); err != nil {
			_ = w.Close()
			return err
		}
		// on disk before it gets the archive name (fsync@openssh.com);
		// servers without the extension cannot be asked to
		if _, ok := cl.HasExtension("fsync@openssh.com"); ok {
			if err := w.Sync(); err != nil {
				_ = w.Close()
				return err
			}
		}
		if err := w.Close(); err != nil {
			return err
		}
		if err := cl.PosixRename(tmp, dst); err != nil {
			return cl.Rename(tmp, dst) // servers without the posix-rename extension
		}
		return nil
	}()
	if err != nil {
		_ = cl.Remove(tmp)
	}
	return err
}

func (c *sftpStore) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	ctx, w := newStallWatch(ctx)
	cl, done, err := c.open(ctx)
	if err != nil {
		w.stop()
		return nil, err
	}
	f, err := cl.Open(path.Join(c.dir, name))
	if err != nil {
		done()
		w.stop()
		return nil, err
	}
	return newRecvBody(sftpFile{f, done}, w), nil
}

func (c *sftpStore) List(ctx context.Context, prefix string) ([]blobInfo, error) {
	cl, done, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	var out []blobInfo
	w := cl.Walk(c.dir)
	for w.Step() {
		if w.Err() != nil {
			if os.IsNotExist(w.Err()) {
				return nil, nil
			}
			return nil, w.Err()
		}
		st := w.Stat()
		rel := strings.TrimPrefix(strings.TrimPrefix(w.Path(), c.dir), "/")
		if st.IsDir() || strings.HasPrefix(path.Base(rel), ".put-") || !strings.HasPrefix(rel, prefix) {
			continue
		}
		out = append(out, blobInfo{Name: rel, Size: st.Size(), Modified: st.ModTime()})
	}
	return out, nil
}

func (c *sftpStore) Delete(ctx context.Context, name string) error {
	cl, done, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer done()
	return cl.Remove(path.Join(c.dir, name))
}

// testStore writes, reads back and deletes a probe object; the result is
// shown next to the target. For S3 it also reports Object Lock.
func testStore(ctx context.Context, st blobStore) (string, error) {
	f, err := os.CreateTemp("", "limdm-probe-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	probe := []byte("limdm storage probe " + time.Now().UTC().Format(time.RFC3339))
	if _, err := f.Write(probe); err != nil {
		f.Close()
		return "", err
	}
	f.Close()
	name := ".limdm-probe"
	if err := st.Put(ctx, name, f.Name()); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	rc, err := st.Get(ctx, name)
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	got, err := io.ReadAll(io.LimitReader(rc, 1024))
	rc.Close()
	if err != nil || !bytes.Equal(got, probe) {
		return "", errors.New("read back a different content")
	}
	note := "write, read and delete work"
	if err := st.Delete(ctx, name); err != nil {
		note = "write and read work; deleting the probe failed (" + err.Error() + ")"
	}
	if c, ok := st.(*s3Store); ok {
		lock, err := c.objectLock(ctx)
		switch {
		case err != nil:
			note += "; Object Lock status unknown"
		case lock:
			note += "; Object Lock enabled"
		default:
			note += "; Object Lock not enabled on this bucket"
		}
	}
	return note, nil
}

// storeSort orders listings newest first.
func storeSort(l []blobInfo) {
	slices.SortFunc(l, func(a, b blobInfo) int { return b.Modified.Compare(a.Modified) })
}
