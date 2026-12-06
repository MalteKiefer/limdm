package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/webdav"
)

// roundTrip puts a file, reads it back, lists and deletes it.
func roundTrip(t *testing.T, st blobStore, name string, content []byte) {
	t.Helper()
	ctx := context.Background()
	f := filepath.Join(t.TempDir(), "in")
	os.WriteFile(f, content, 0o600)
	if err := st.Put(ctx, name, f); err != nil {
		t.Fatal(err)
	}
	rc, err := st.Get(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, content) {
		t.Fatalf("read back %d bytes, want %d", len(got), len(content))
	}
	list, err := st.List(ctx, "")
	if err != nil || len(list) != 1 || list[0].Name != name || list[0].Size != int64(len(content)) {
		t.Fatalf("list %+v %v", list, err)
	}
	if err := st.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.List(ctx, ""); len(list) != 0 {
		t.Fatalf("deleted object still listed: %+v", list)
	}
	if _, err := testStore(ctx, st); err != nil {
		t.Fatal(err)
	}
}

// davServer is golang.org/x/net/webdav, an RFC 4918 server, over TLS with
// a bearer token; fail answers the methods it names with 502 instead.
func davServer(t *testing.T, token string, fail map[string]bool) (*httptest.Server, webdav.FileSystem) {
	t.Helper()
	fs := webdav.NewMemFS()
	if err := fs.Mkdir(context.Background(), "/dav", 0o700); err != nil {
		t.Fatal(err)
	}
	h := &webdav.Handler{FileSystem: fs, LockSystem: webdav.NewMemLS()}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer "+token:
			w.WriteHeader(http.StatusUnauthorized)
		case fail[r.Method]:
			w.WriteHeader(http.StatusBadGateway)
		default:
			h.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, fs
}

func TestWebDAVStore(t *testing.T) {
	srv, _ := davServer(t, "tok", nil)
	st := &davStore{base: srv.URL + "/dav/limdm", secret: "tok", client: srv.Client()}
	roundTrip(t, st, "limdm-mdm.test-20261126T020000Z.lbk", bytes.Repeat([]byte("x"), 70000))
	if err := (StoreTarget{Name: "nc", Kind: "webdav", Endpoint: "http://cloud.test/dav"}).validate(); err == nil {
		t.Fatal("plain http WebDAV accepted")
	}
}

// An upload that does not complete leaves nothing under the archive name,
// and no staged file either.
func TestWebDAVPutAtomic(t *testing.T) {
	fastStore(t) // the 502 is retried
	srv, fs := davServer(t, "tok", map[string]bool{"MOVE": true})
	st := &davStore{base: srv.URL + "/dav", secret: "tok", client: srv.Client()}
	f := filepath.Join(t.TempDir(), "in")
	os.WriteFile(f, []byte("archive"), 0o600)
	name := "limdm-mdm.test-20261126T020000Z.lbk"
	if err := st.Put(context.Background(), name, f); err == nil {
		t.Fatal("put succeeded although MOVE failed")
	}
	for _, p := range []string{"/dav/" + name, "/dav/.put-" + name} {
		if _, err := fs.Stat(context.Background(), p); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", p, err)
		}
	}
}

// Only the properties of the 200 propstat count; a 404 propstat lists the
// missing ones as empty elements (here before the 200 one).
func TestWebDAVListPropstat(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMultiStatus)
		fmt.Fprint(w, `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">
<d:response><d:href>/dav/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
<d:response><d:href>https://cloud.test/dav/a%20b.lbk</d:href>
<d:propstat><d:prop><d:getcontentlength/><d:getlastmodified/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>
<d:propstat><d:prop><d:getcontentlength>42</d:getcontentlength><d:getlastmodified>Sunday, 06-Nov-94 08:49:37 GMT</d:getlastmodified><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
<d:response><d:href>/dav/.put-x.lbk</d:href><d:propstat><d:prop><d:getcontentlength>1</d:getcontentlength><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
</d:multistatus>`)
	}))
	defer srv.Close()
	st := &davStore{base: srv.URL + "/dav", client: srv.Client()}
	list, err := st.List(context.Background(), "")
	want := time.Date(1994, 11, 6, 8, 49, 37, 0, time.UTC)
	if err != nil || len(list) != 1 || list[0].Name != "a b.lbk" || list[0].Size != 42 || !list[0].Modified.Equal(want) {
		t.Fatalf("list %+v %v", list, err)
	}
}

// fakeS3 keeps objects in memory and supports multipart uploads; it checks
// that every request is signed and every body matches its Content-MD5.
func fakeS3() (*httptest.Server, *int) {
	h, multipart := fakeS3Handler()
	return httptest.NewTLSServer(h), multipart
}

func fakeS3Handler() (http.Handler, *int) {
	var mu sync.Mutex
	objects, uploads := map[string][]byte{}, map[string]map[int][]byte{}
	multipart := 0
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=keyid/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if m := r.Header.Get("Content-MD5"); m != "" {
			sum := md5.Sum(body)
			if m != base64.StdEncoding.EncodeToString(sum[:]) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		key, q := r.URL.Path, r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Get("list-type") == "2":
			fmt.Fprint(w, `<ListBucketResult>`)
			var keys []string
			for k := range objects {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if strings.HasPrefix(k, "/bucket/"+q.Get("prefix")) {
					fmt.Fprintf(w, `<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-11-26T02:00:00Z</LastModified></Contents>`, strings.TrimPrefix(k, "/bucket/"), len(objects[k]))
				}
			}
			fmt.Fprint(w, `<IsTruncated>false</IsTruncated></ListBucketResult>`)
		case r.Method == http.MethodGet && q.Has("object-lock"):
			fmt.Fprint(w, `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`)
		case r.Method == http.MethodPost && q.Has("uploads"):
			if r.Header.Get("x-amz-object-lock-mode") != "COMPLIANCE" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			uploads["u1"] = map[int][]byte{}
			fmt.Fprint(w, `<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>`)
		case r.Method == http.MethodPut && q.Get("uploadId") != "":
			var n int
			fmt.Sscan(q.Get("partNumber"), &n)
			uploads[q.Get("uploadId")][n] = body
			w.Header().Set("ETag", fmt.Sprintf(`"p%d"`, n))
		case r.Method == http.MethodPost && q.Get("uploadId") != "":
			parts := uploads[q.Get("uploadId")]
			var all []byte
			for i := 1; i <= len(parts); i++ {
				if !strings.Contains(strings.ReplaceAll(string(body), "&#34;", `"`), fmt.Sprintf(`<PartNumber>%d</PartNumber><ETag>"p%d"</ETag>`, i, i)) {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				all = append(all, parts[i]...)
			}
			objects[key] = all
			multipart++
			fmt.Fprint(w, `<CompleteMultipartUploadResult/>`)
		case r.Method == http.MethodPut:
			objects[key] = body
		case r.Method == http.MethodGet:
			b, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Write(b)
		case r.Method == http.MethodHead:
			b, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sum := md5.Sum(b)
			w.Header().Set("x-amz-version-id", "v1")
			w.Header().Set("ETag", fmt.Sprintf(`"%x"`, sum))
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		case r.Method == http.MethodDelete:
			// a versioned bucket: without the version only a delete marker
			if q.Get("versionId") == "v1" {
				delete(objects, key)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}), &multipart
}

// TestB2Store runs the B2 target (Backblaze's S3 API) against a fake: a
// large archive goes up in parts with the file lock set on creation.
func TestB2Store(t *testing.T) {
	srv, multipart := fakeS3()
	defer srv.Close()
	s := &Server{cfg: Config{SessionKey: bytes.Repeat([]byte{7}, 32)}}
	sealed, _ := s.sealField("store.b2.secret", "appkey")
	target := StoreTarget{Name: "b2", Kind: "b2", Region: "eu-central-003", Bucket: "bucket", AccessKey: "keyid", SecretEnc: sealed, LockMode: "COMPLIANCE", LockDays: 30}
	if err := target.validate(); err != nil {
		t.Fatal(err)
	}
	st, err := s.openStore(target)
	if err != nil {
		t.Fatal(err)
	}
	c := st.(*s3Store)
	if c.endpoint != "https://s3.eu-central-003.backblazeb2.com" || !c.pathStyle || c.secret != "appkey" {
		t.Fatalf("b2 endpoint %s", c.endpoint)
	}
	c.endpoint, c.client = srv.URL, srv.Client()
	defer func(n int64) { s3PartSize = n }(s3PartSize)
	s3PartSize = 1000
	roundTrip(t, c, "limdm-mdm.test-20261126T020000Z.lbk", bytes.Repeat([]byte("0123456789"), 350))
	if *multipart != 1 {
		t.Fatalf("multipart uploads: %d", *multipart)
	}
}

func TestStoreClientNoRedirect(t *testing.T) {
	followed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			followed = true
			return
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer srv.Close()
	if resp, err := storeClient().Get(srv.URL + "/x"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatalf("store client reached loopback: %v", err)
	}
	cl := storeClient()
	cl.Transport.(pinnedTransport).DialContext = (&net.Dialer{}).DialContext
	resp, err := cl.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if followed || resp.StatusCode != http.StatusFound {
		t.Fatal("store client followed a redirect")
	}
}

// TestSFTPHostKeyAlgorithms: a server with ECDSA and Ed25519 host keys
// presents ECDSA by default; a pinned Ed25519 key line or fingerprint must
// still match, and a server that never answers fails at the deadline.
func TestSFTPHostKeyAlgorithms(t *testing.T) {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edSigner, _ := ssh.NewSignerFromKey(edPriv)
	ecSigner, _ := ssh.NewSignerFromKey(ecPriv)
	srvCfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	srvCfg.AddHostKey(ecSigner)
	srvCfg.AddHostKey(edSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if _, chans, reqs, err := ssh.NewServerConn(c, srvCfg); err == nil {
					go ssh.DiscardRequests(reqs)
					for range chans {
					}
				}
			}()
		}
	}()
	line := "host " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edSigner.PublicKey())))
	for _, pin := range []string{line, ssh.FingerprintSHA256(edSigner.PublicKey())} {
		cb, algos, err := hostKeyCallback(pin)
		if err != nil {
			t.Fatal(err)
		}
		st := &sftpStore{addr: ln.Addr().String(), algos: algos, cfg: &ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{ssh.Password("p")}, HostKeyCallback: cb, Timeout: 5 * time.Second}, dialer: (&net.Dialer{}).DialContext}
		cl, stop, err := st.dial(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", pin, err)
		}
		stop()
		cl.Close()
	}
	// a peer that accepts and stays silent
	silent, _ := net.Listen("tcp", "127.0.0.1:0")
	defer silent.Close()
	cb, _, _ := hostKeyCallback(line)
	st := &sftpStore{addr: silent.Addr().String(), cfg: &ssh.ClientConfig{User: "u", HostKeyCallback: cb, Timeout: 200 * time.Millisecond}, dialer: (&net.Dialer{}).DialContext}
	if _, _, err := st.dial(context.Background()); err == nil {
		t.Fatal("handshake with a silent server succeeded")
	}
}

// fastStore shortens the stall and retry timings for a test.
func fastStore(t *testing.T) {
	idle, wait, ka := storeIdle, storeRetryWait, sftpKeepalive
	storeIdle, storeRetryWait, sftpKeepalive = 300*time.Millisecond, time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { storeIdle, storeRetryWait, sftpKeepalive = idle, wait, ka })
}

// A transient 503 is retried with a fresh body; a target that stops
// reading an upload or sending a download ends the request instead of
// holding the backup lock forever.
func TestStoreRetryAndStall(t *testing.T) {
	fastStore(t)
	var mu sync.Mutex
	calls, got := 0, ""
	block := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dav/flaky":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			calls++
			n := calls
			got = string(b)
			mu.Unlock()
			if n < 3 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case "/dav/stall":
			<-block
		case "/dav/slow":
			w.Write([]byte("partial"))
			w.(http.Flusher).Flush()
			<-block
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(block) })
	st := &davStore{base: srv.URL + "/dav", client: srv.Client()}
	ctx := context.Background()
	body := func() io.Reader { return strings.NewReader("archive") }
	resp, err := st.do(ctx, http.MethodPut, srv.URL+"/dav/flaky", body, 7, nil)
	mu.Lock()
	if err != nil || calls != 3 || got != "archive" {
		t.Fatalf("retry: %v, %d calls, body %q", err, calls, got)
	}
	mu.Unlock()
	resp.Body.Close()
	start := time.Now()
	if r, err := st.do(ctx, http.MethodPut, srv.URL+"/dav/stall", body, 7, nil); err == nil || !strings.Contains(err.Error(), "moved no data") {
		if r != nil {
			r.Body.Close()
		}
		t.Fatalf("stalled upload: %v", err)
	}
	resp, err = st.do(ctx, http.MethodGet, srv.URL+"/dav/slow", nil, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err == nil || !strings.Contains(err.Error(), "moved no data") {
		t.Fatalf("stalled download: %v", err)
	}
	resp.Body.Close()
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("stalls took %v", d)
	}
}

// A missing S3 object is os.ErrNotExist, so a prune cut off half way
// finishes on the next pass.
func TestS3Missing(t *testing.T) {
	srv, _ := fakeS3()
	defer srv.Close()
	c := &s3Store{endpoint: srv.URL, region: "eu", bucket: "bucket", key: "keyid", secret: "s", pathStyle: true, client: srv.Client(), now: time.Now}
	if err := c.Delete(context.Background(), "gone.lbk"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("delete: %v", err)
	}
	if _, err := c.Get(context.Background(), "gone.lbk"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("get: %v", err)
	}
	// a bucket without Object Lock answers 404 too
	lock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>`)
	}))
	defer lock.Close()
	c.endpoint, c.client = lock.URL, lock.Client()
	if on, err := c.objectLock(context.Background()); on || err != nil {
		t.Fatalf("object lock: %v %v", on, err)
	}
}

// Multipart uploads of killed runs below the prefix are aborted after a
// day; current ones and those outside the prefix stay.
func TestS3AbortStale(t *testing.T) {
	var mu sync.Mutex
	var aborted []string
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && q.Has("uploads"):
			if q.Get("prefix") != "pre/" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, `<ListMultipartUploadsResult>
<Upload><Key>pre/limdm-old.lbk</Key><UploadId>u-old</UploadId><Initiated>2026-12-03T12:00:00.000Z</Initiated></Upload>
<Upload><Key>pre/limdm-new.lbk</Key><UploadId>u-new</UploadId><Initiated>2026-12-05T11:00:00.000Z</Initiated></Upload>
<Upload><Key>other/limdm-x.lbk</Key><UploadId>u-other</UploadId><Initiated>2026-11-01T00:00:00.000Z</Initiated></Upload>
<Upload><Key>pre/app.bin</Key><UploadId>u-app</UploadId><Initiated>2026-11-01T00:00:00.000Z</Initiated></Upload>
</ListMultipartUploadsResult>`)
		case r.Method == http.MethodDelete:
			mu.Lock()
			aborted = append(aborted, r.URL.Path+"?"+q.Get("uploadId"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	c := &s3Store{endpoint: srv.URL, region: "eu", bucket: "bucket", prefix: "pre", key: "keyid", secret: "s", pathStyle: true, client: srv.Client(), now: func() time.Time { return now }}
	c.abortStale(context.Background())
	if len(aborted) != 1 || aborted[0] != "/bucket/pre/limdm-old.lbk?u-old" {
		t.Fatalf("aborted %v", aborted)
	}
}

func TestStoreTargetRules(t *testing.T) {
	s3 := StoreTarget{Name: "s3", Kind: "s3", Endpoint: "https://s3.test", Region: "eu", AccessKey: "k"}
	for bucket, ok := range map[string]bool{"backups": true, "Backups": false, "a_b": false, "ab": false, "my.backups": false} {
		s3.Bucket = bucket
		if err := s3.validate(); (err == nil) != ok {
			t.Errorf("bucket %q: %v", bucket, err)
		}
	}
	s3.Bucket, s3.PathStyle = "my.backups", true
	if err := s3.validate(); err != nil {
		t.Errorf("dotted bucket with path style: %v", err)
	}
	if err := (StoreTarget{Name: "b2", Kind: "b2", Region: "eu-central-003", Bucket: "b/x", AccessKey: "k"}).validate(); err == nil {
		t.Error("invalid B2 bucket accepted")
	}
	// a local target inside the CA directory would end up in the next archive
	ca := t.TempDir()
	s := &Server{cfg: Config{SessionKey: bytes.Repeat([]byte{7}, 32), CADir: ca}}
	if _, err := s.openStore(StoreTarget{Name: "l", Kind: "local", Dir: filepath.Join(ca, "backups")}); err == nil {
		t.Error("local target inside the CA directory accepted")
	}
	if _, err := s.openStore(StoreTarget{Name: "l", Kind: "local", Dir: t.TempDir()}); err != nil {
		t.Error(err)
	}
}

// Staged files of killed runs go after a day; a current one stays.
func TestLocalSweepStaged(t *testing.T) {
	dir := t.TempDir()
	stale, fresh := filepath.Join(dir, ".put-1"), filepath.Join(dir, ".put-2")
	os.WriteFile(stale, nil, 0o600)
	os.WriteFile(fresh, nil, 0o600)
	old := time.Now().Add(-48 * time.Hour)
	os.Chtimes(stale, old, old)
	roundTrip(t, localStore{dir: dir}, "a.lbk", []byte("archive"))
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale staged file kept")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("current staged file removed")
	}
}

// sftpServer serves the SFTP subsystem of pkg/sftp over an in process SSH
// server; with stall it completes the handshake and then answers nothing.
func sftpServer(t *testing.T, stall bool, handlers ...sftp.Handlers) (string, ssh.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				if stall {
					<-done
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for req := range creqs {
							ok := req.Type == "subsystem" && len(req.Payload) > 4 && string(req.Payload[4:]) == "sftp"
							req.Reply(ok, nil)
							if ok {
								go func() {
									if len(handlers) > 0 {
										srv := sftp.NewRequestServer(ch, handlers[0])
										srv.Serve()
										srv.Close()
									} else if srv, err := sftp.NewServer(ch); err == nil {
										srv.Serve()
										srv.Close()
									}
								}()
							}
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String(), signer.PublicKey()
}

// SFTP stores and reads back with concurrent writes; the default dialer
// refuses loopback like the other targets; a server that stops answering
// is cut off by the keepalive.
func TestSFTPStore(t *testing.T) {
	fastStore(t)
	addr, key := sftpServer(t, false)
	cfg := &ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{ssh.Password("p")}, HostKeyCallback: ssh.FixedHostKey(key), Timeout: 5 * time.Second}
	direct := (&net.Dialer{}).DialContext
	st := &sftpStore{addr: addr, dir: t.TempDir(), cfg: cfg, dialer: direct}
	roundTrip(t, st, "limdm-mdm.test-20261126T020000Z.lbk", bytes.Repeat([]byte("0123456789"), 70000))
	if _, _, err := (&sftpStore{addr: addr, cfg: cfg}).dial(context.Background()); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("loopback SFTP target reached: %v", err)
	}
	silent, _ := sftpServer(t, true)
	start := time.Now()
	if _, _, err := (&sftpStore{addr: silent, dir: "/x", cfg: cfg, dialer: direct}).open(context.Background()); err == nil {
		t.Fatal("open on a stalled server succeeded")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stalled server cut off after %v", d)
	}
}

// A local target may not lie where the backup reads from or where the
// start sweep of the temporary directory removes it.
func TestLocalTargetProblem(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	s := &Server{cfg: Config{CADir: "/var/lib/limdm-server/ca", ReleaseDir: "/var/lib/limdm-server/releases"}}
	for dir, bad := range map[string]bool{
		"/var/lib/limdm-server/ca":           true,
		"/var/lib/limdm-server/ca/x":         true,
		"/var/lib/limdm-server/artifacts/a":  true,
		tmp:                                  true,
		filepath.Join(tmp, "limdm-backups"):  true,
		filepath.Join(tmp, "limdm-b", "sub"): true,
		filepath.Join(tmp, "backups"):        false,
		"/var/lib/limdm-server/cabinet":      false,
		"/srv/backup":                        false,
	} {
		if got := s.localTargetProblem(dir) != nil; got != bad {
			t.Errorf("%s: refused %v, want %v", dir, got, bad)
		}
	}
}

// peak records the most calls in flight at once.
type peak struct{ cur, max atomic.Int32 }

func (p *peak) enter() func() {
	n := p.cur.Add(1)
	for m := p.max.Load(); n > m && !p.max.CompareAndSwap(m, n); m = p.max.Load() {
	}
	time.Sleep(time.Millisecond)
	return func() { p.cur.Add(-1) }
}

type peakWriterAt struct {
	io.WriterAt
	p *peak
}

func (w peakWriterAt) WriteAt(b []byte, off int64) (int, error) {
	defer w.p.enter()()
	return w.WriterAt.WriteAt(b, off)
}

type peakReaderAt struct {
	io.ReaderAt
	p *peak
}

func (r peakReaderAt) ReadAt(b []byte, off int64) (int, error) {
	defer r.p.enter()()
	return r.ReaderAt.ReadAt(b, off)
}

// peakFS is the in memory SFTP file system with writes and reads counted.
type peakFS struct {
	sftp.Handlers
	writes, reads peak
}

func (f *peakFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	w, err := f.FilePut.Filewrite(r)
	return peakWriterAt{w, &f.writes}, err
}

func (f *peakFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	rd, err := f.FileGet.Fileread(r)
	return peakReaderAt{rd, &f.reads}, err
}

// M-12, M-13: an SFTP upload and download keep several requests in flight
// instead of one 32 KiB packet per round trip.
func TestSFTPConcurrentTransfer(t *testing.T) {
	fs := &peakFS{Handlers: sftp.InMemHandler()}
	h := fs.Handlers
	h.FilePut, h.FileGet = fs, fs
	addr, key := sftpServer(t, false, h)
	cfg := &ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{ssh.Password("p")}, HostKeyCallback: ssh.FixedHostKey(key), Timeout: 5 * time.Second}
	st := &sftpStore{addr: addr, dir: "/b", cfg: cfg, dialer: (&net.Dialer{}).DialContext}
	content := bytes.Repeat([]byte("0123456789"), 100000)
	f := filepath.Join(t.TempDir(), "in")
	os.WriteFile(f, content, 0o600)
	ctx := context.Background()
	if err := st.Put(ctx, "a.lbk", f); err != nil {
		t.Fatal(err)
	}
	rc, err := st.Get(ctx, "a.lbk")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	_, err = io.Copy(struct{ io.Writer }{&got}, rc) // a hash, as verify reads archives: no ReadFrom
	rc.Close()
	if err != nil || !bytes.Equal(got.Bytes(), content) {
		t.Fatalf("read back %d bytes: %v", got.Len(), err)
	}
	if w, r := fs.writes.max.Load(), fs.reads.max.Load(); w < 2 || r < 2 {
		t.Fatalf("requests in flight: %d writes, %d reads", w, r)
	}
}

// dropFirst serves the first request matching match but cuts the
// connection before the answer, as a network failure after the target did
// the work.
func dropFirst(h http.Handler, match func(*http.Request) bool) (http.Handler, *atomic.Int32) {
	var n atomic.Int32
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !match(r) {
			h.ServeHTTP(w, r)
			return
		}
		if n.Add(1) > 1 {
			h.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}), &n
}

// M-14, L-31: a PUT, a multipart completion or a WebDAV MOVE whose answer
// is lost succeeds once the object is in place, without sending the PUT or
// the completion again; an initiate (POST) is not repeated after a 502.
func TestStoreLostAnswer(t *testing.T) {
	fastStore(t)
	inner, _ := fakeS3Handler()
	for _, c := range []struct {
		name  string
		size  int
		match func(*http.Request) bool
	}{
		{"put", 300, func(r *http.Request) bool { return r.Method == http.MethodPut }},
		{"complete", 3500, func(r *http.Request) bool { return r.Method == http.MethodPost && r.URL.Query().Has("uploadId") }},
	} {
		h, n := dropFirst(inner, c.match)
		srv := httptest.NewTLSServer(h)
		defer srv.Close()
		defer func(n int64) { s3PartSize = n }(s3PartSize)
		s3PartSize = 1000
		st := &s3Store{endpoint: srv.URL, region: "eu", bucket: "bucket", key: "keyid", secret: "s", pathStyle: true,
			lockMode: "COMPLIANCE", lockDays: 1, client: srv.Client(), now: time.Now}
		roundTrip(t, st, "limdm-"+c.name+".lbk", bytes.Repeat([]byte("x"), c.size))
		// roundTrip's probe PUTs once more (put); the completion ran once
		if want := map[string]int32{"put": 2, "complete": 1}[c.name]; n.Load() != want {
			t.Fatalf("%s: %d requests, want %d", c.name, n.Load(), want)
		}
	}

	var posts atomic.Int32
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer bad.Close()
	st := &s3Store{endpoint: bad.URL, region: "eu", bucket: "bucket", key: "keyid", secret: "s", pathStyle: true, client: bad.Client(), now: time.Now}
	if r, err := st.do(context.Background(), http.MethodPost, st.objectURL("a", url.Values{"uploads": {""}}), nil, 0, emptySHA256, nil); err == nil {
		r.Body.Close()
		t.Fatal("initiate succeeded")
	}
	if posts.Load() != 1 {
		t.Fatalf("initiate sent %d times after a 502", posts.Load())
	}

	srv, fs := davServer(t, "tok", nil)
	h, moves := dropFirst(srv.Config.Handler, func(r *http.Request) bool { return r.Method == "MOVE" })
	srv.Config.Handler = h
	dav := &davStore{base: srv.URL + "/dav", secret: "tok", client: srv.Client()}
	f := filepath.Join(t.TempDir(), "in")
	os.WriteFile(f, []byte("archive"), 0o600)
	if err := dav.Put(context.Background(), "limdm-a.lbk", f); err != nil {
		t.Fatalf("MOVE with a lost answer: %v", err)
	}
	if fi, err := fs.Stat(context.Background(), "/dav/limdm-a.lbk"); err != nil || fi.Size() != 7 || moves.Load() != 1 {
		t.Fatalf("archive %v %v, %d MOVEs", fi, err, moves.Load())
	}
}

// L-10: a local target reached through a symbolic link into the CA
// directory is refused like the CA directory itself.
func TestLocalTargetSymlink(t *testing.T) {
	ca, other := t.TempDir(), t.TempDir()
	link := filepath.Join(other, "link")
	if err := os.Symlink(ca, link); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: Config{CADir: ca}}
	for dir, bad := range map[string]bool{link: true, filepath.Join(link, "new", "sub"): true, filepath.Join(other, "backups"): false} {
		if got := s.localTargetProblem(dir) != nil; got != bad {
			t.Errorf("%s: refused %v, want %v", dir, got, bad)
		}
	}
}

// L-32: a local Put syncs the directories it created up to the deepest one
// that existed, so their entries survive a crash.
func TestLocalPutSyncsNewDirs(t *testing.T) {
	var synced []string
	old := syncDir
	t.Cleanup(func() { syncDir = old })
	syncDir = func(dir string) error { synced = append(synced, dir); return old(dir) }
	root := t.TempDir()
	dir := filepath.Join(root, "target")
	f := filepath.Join(t.TempDir(), "in")
	os.WriteFile(f, []byte("archive"), 0o600)
	if err := (localStore{dir: dir}).Put(context.Background(), "x/a.lbk", f); err != nil {
		t.Fatal(err)
	}
	if want := []string{filepath.Join(dir, "x"), dir, root}; !slices.Equal(synced, want) {
		t.Fatalf("synced %v, want %v", synced, want)
	}
}
