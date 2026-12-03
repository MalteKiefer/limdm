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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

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
	var mu sync.Mutex
	objects, uploads := map[string][]byte{}, map[string]map[int][]byte{}
	multipart := 0
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if _, ok := objects[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("x-amz-version-id", "v1")
		case r.Method == http.MethodDelete:
			// a versioned bucket: without the version only a delete marker
			if q.Get("versionId") == "v1" {
				delete(objects, key)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	})), &multipart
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
		st := &sftpStore{addr: ln.Addr().String(), algos: algos, cfg: &ssh.ClientConfig{User: "u", Auth: []ssh.AuthMethod{ssh.Password("p")}, HostKeyCallback: cb, Timeout: 5 * time.Second}}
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
	st := &sftpStore{addr: silent.Addr().String(), cfg: &ssh.ClientConfig{User: "u", HostKeyCallback: cb, Timeout: 200 * time.Millisecond}}
	if _, _, err := st.dial(context.Background()); err == nil {
		t.Fatal("handshake with a silent server succeeded")
	}
}
