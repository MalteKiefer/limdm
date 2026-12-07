package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestEnrollCheck: the install script's token check accepts exactly what
// enroll accepts, never uses a token up and shares enroll's rate limit.
func TestEnrollCheck(t *testing.T) {
	dsn := os.Getenv("LIMDM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LIMDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db, cmdKey: testCmdKey, ca: ca, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{PublicURL: "https://mdm.test"}}
	s.rt.Store(&runtimeState{set: Settings{}})
	if _, err := db.Exec(ctx, `INSERT INTO tenants(id, name, disabled) VALUES (2, 'off', true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO enroll_tokens(token_hash, uses_left, expires_at, created_by, tenant_id) VALUES
		($1, 1, now() + interval '1 day', 'test', 1), ($2, 1, now() - interval '1 minute', 'test', 1),
		($3, 0, now() + interval '1 day', 'test', 1), ($4, 1, now() + interval '1 day', 'test', 2)`,
		sha("lmt_good"), sha("lmt_expired"), sha("lmt_used"), sha("lmt_tenantoff")); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{"lmt_good", "lmt_expired", "lmt_used", "lmt_tenantoff"} {
		if _, err := db.Exec(ctx, `UPDATE enroll_tokens SET mac=$2 WHERE token_hash=$1`, sha(tok), s.enrollTokenMAC(sha(tok))); err != nil {
			t.Fatal(err)
		}
	}
	post := func(h http.HandlerFunc, remote string, body any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/", strings.NewReader(string(b)))
		r.RemoteAddr = remote + ":5000"
		w := httptest.NewRecorder()
		h(w, r)
		return w.Code, w.Body.String()
	}
	check := func(remote, token string) (int, string) {
		return post(s.enrollCheck, remote, map[string]string{"token": token})
	}
	uses := func() (n int) {
		db.QueryRow(ctx, `SELECT uses_left FROM enroll_tokens WHERE token_hash=$1`, sha("lmt_good")).Scan(&n)
		return n
	}
	for range 3 {
		if code, body := check("192.0.2.1", "lmt_good"); code != http.StatusNoContent {
			t.Fatalf("valid token: %d %s", code, body)
		}
	}
	if n := uses(); n != 1 {
		t.Fatalf("the check used the token up: %d uses left", n)
	}
	_, enrollBody := post(s.enroll, "192.0.2.1", api.EnrollRequest{Token: "lmt_unknown"})
	for _, tok := range []string{"lmt_unknown", "lmt_expired", "lmt_used", "lmt_tenantoff", ""} {
		if code, body := check("192.0.2.1", tok); code != http.StatusForbidden || body != enrollBody {
			t.Fatalf("%q: %d %s, enroll answers %s", tok, code, body, enrollBody)
		}
	}
	// the token enroll accepts after a check, and the check refuses afterwards
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	if code, body := post(s.enroll, "192.0.2.1", api.EnrollRequest{Token: "lmt_good", CSR: csr, Hostname: "h"}); code != 200 {
		t.Fatalf("enroll after check: %d %s", code, body)
	}
	if code, _ := check("192.0.2.1", "lmt_good"); code != http.StatusForbidden {
		t.Fatalf("used up token: %d", code)
	}
	// failures of check and enroll count together: 20 per address and token
	for i := range 20 {
		if code, _ := check("198.51.100.7", "lmt_guess"); code != http.StatusForbidden {
			t.Fatalf("try %d: %d", i, code)
		}
	}
	if code, _ := check("198.51.100.7", "lmt_guess"); code != http.StatusTooManyRequests {
		t.Fatalf("21st failed check: %d", code)
	}
	if code, _ := post(s.enroll, "198.51.100.7", api.EnrollRequest{Token: "lmt_guess"}); code != http.StatusTooManyRequests {
		t.Fatalf("enroll after 20 failed checks: %d", code)
	}
	if code, _ := check("198.51.100.8", "lmt_guess"); code != http.StatusForbidden {
		t.Fatalf("another address is not limited: %d", code)
	}
}

// TestInstallScriptChecksToken: /install.sh asks the server about the token
// before it writes enroll.conf or calls a package manager, and its check
// runs with curl and OpenSSL against a TLS server pinned by fingerprint.
func TestInstallScriptChecksToken(t *testing.T) {
	ca, err := loadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ca: ca, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{ReleaseRepo: "o/r", PublicURL: "https://mdm.test",
		AgentURL: "https://127.0.0.1:8444", ReleaseKey: strings.Repeat("ab", 32)}}
	w := httptest.NewRecorder()
	s.installScript(w, httptest.NewRequest("GET", "/install.sh", nil))
	script := w.Body.String()
	first := func(subs ...string) int {
		n := len(script)
		for _, sub := range subs {
			if i := strings.Index(script, sub); i >= 0 && i < n {
				n = i
			}
		}
		return n
	}
	checks := strings.Index(script, `check_token "$SERVER"`)
	confCheck := strings.Index(script, "\n    check_conf\n")
	writes := first("cat > /etc/limdm/enroll.conf", "install -d -m 0700 /etc/limdm")
	installs := first("pacman -U", "apk add", "apt-get update", "apt-get install", "rpm --import", "zypper --non-interactive", "dnf install", `fetch "$base/`)
	if checks < 0 || confCheck < 0 || checks > writes || confCheck > installs || writes > installs {
		t.Fatalf("token check %d / %d must come before enroll.conf %d and installing %d", checks, confCheck, writes, installs)
	}
	// an enrolled device never gets the token written to disk
	if e := strings.Index(script, "if [ -f /etc/limdm/device.pem ]; then"); e < 0 || e > writes {
		t.Fatal("enroll.conf written on an enrolled device")
	}
	// (Z11: device.pem.new counts as enrolled, the service starts before the failure exits)
	enrolled := strings.Index(script, `[ ! -f /etc/limdm/device.pem ] && [ ! -f /etc/limdm/device.pem.new ]`)
	if fail := strings.Index(script, "if [ -n \"$failed\" ]; then\n    echo \"$failed\" >&2\n    exit 1"); enrolled < installs || fail < enrolled || fail > strings.Index(script, `echo "limdm-agent $ver installed"`) {
		t.Fatal("the script must fail before the installed line when the device is not enrolled")
	}

	sh, err1 := exec.LookPath("sh")
	_, err3 := exec.LookPath("openssl")
	_, err4 := exec.LookPath("sha256sum")
	if err1 != nil || err3 != nil || err4 != nil {
		t.Skip("sh, openssl or sha256sum missing")
	}
	tc, err := s.AgentTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tc.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	tc.Certificates = []tls.Certificate{*cert}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/ca", func(w http.ResponseWriter, r *http.Request) { w.Write(s.tlsCA().pem) })
	// the pinned CA followed by another: curl would trust both
	mux.HandleFunc("GET /bundle/api/v1/ca", func(w http.ResponseWriter, r *http.Request) {
		w.Write(append(append([]byte{}, s.tlsCA().pem...), s.tlsCA().pem...))
	})
	mux.HandleFunc("POST /api/v1/enroll/check", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Token string }
		json.NewDecoder(r.Body).Decode(&req)
		if req.Token != "lmt_good" {
			problem(w, http.StatusForbidden, "invalid or expired token")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = tc
	srv.StartTLS()
	defer srv.Close()

	start := strings.Index(script, "check_token() {")
	end := start + strings.Index(script[start:], "\n}\n") + 3
	// every HTTP client the script supports that is installed here: curl,
	// and GNU wget where curl is missing (Ubuntu Desktop)
	clients := 0
	for _, client := range []string{"curl", "wget"} {
		if _, err := exec.LookPath(client); err != nil {
			continue
		}
		clients++
		run := func(server, fp, token string) (string, error) {
			out, err := exec.Command(sh, "-c", "set -eu\nhttp="+client+"\n"+script[start:end]+`check_token "$0" "$1" "$2"`, server, fp, token).CombinedOutput()
			return string(out), err
		}
		fp := s.tlsCA().Fingerprint()
		if out, err := run(srv.URL, fp, "lmt_good"); err != nil {
			t.Fatalf("%s: valid token: %v %s", client, err, out)
		}
		if out, err := run(srv.URL, strings.ToUpper(fp[:2])+":"+fp[2:], "lmt_good"); err != nil {
			t.Fatalf("%s: fingerprint with colons and upper case: %v %s", client, err, out)
		}
		for name, c := range map[string]struct{ server, fp, token, want string }{
			"refused":     {srv.URL, fp, "lmt_bad", "refused by " + srv.URL + " (invalid or expired token)"},
			"pin":         {srv.URL, strings.Repeat("0", 64), "lmt_good", "does not match the pinned fingerprint"},
			"bundle":      {srv.URL + "/bundle", fp, "lmt_good", "does not match the pinned fingerprint"},
			"unreachable": {"https://127.0.0.1:1", fp, "lmt_good", "unreachable"},
		} {
			if out, err := run(c.server, c.fp, c.token); err == nil || !strings.Contains(out, c.want) || !strings.Contains(out, "nothing installed") {
				t.Errorf("%s %s: %v %q", client, name, err, out)
			}
		}
	}
	if clients == 0 {
		t.Skip("neither curl nor wget installed")
	}
}
