package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// TestSecretsDBWriterRetarget: whoever can only write to the database
// cannot enroll a device of their own with a token row they insert, so
// cannot retarget a catalog to it and fetch its secret params
// (deviceSecrets). Only a row the console wrote (enrollTokenMAC) enrolls.
func TestSecretsDBWriterRetarget(t *testing.T) {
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
	s := &Server{db: db, cmdKey: testCmdKey, ca: ca, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		cfg: Config{PublicURL: "https://mdm.test", SessionKey: bytes.Repeat([]byte{7}, 32)}}
	s.rt.Store(&runtimeState{set: Settings{}})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	enroll := func(token string) int {
		b, _ := json.Marshal(api.EnrollRequest{Token: token, CSR: csr, Hostname: "dev-x"})
		r := httptest.NewRequest("POST", "/", strings.NewReader(string(b)))
		r.RemoteAddr = "192.0.2.9:5000"
		w := httptest.NewRecorder()
		s.enroll(w, r)
		return w.Code
	}
	devices := func() (n int) {
		db.QueryRow(ctx, `SELECT count(*) FROM devices`).Scan(&n)
		return n
	}
	// the database writer's own token: no MAC, then one copied from another row
	if _, err := db.Exec(ctx, `INSERT INTO enroll_tokens(token_hash, uses_left, expires_at, created_by, tenant_id) VALUES ($1, 5, now() + interval '1 hour', 'x', 1)`, sha("t")); err != nil {
		t.Fatal(err)
	}
	if code := enroll("t"); code != http.StatusForbidden || devices() != 0 {
		t.Fatalf("token without MAC: %d, %d devices", code, devices())
	}
	if _, err := db.Exec(ctx, `UPDATE enroll_tokens SET mac=$1`, s.enrollTokenMAC(sha("other"))); err != nil {
		t.Fatal(err)
	}
	if code := enroll("t"); code != http.StatusForbidden || devices() != 0 {
		t.Fatalf("token with another row's MAC: %d, %d devices", code, devices())
	}
	var uses int
	if db.QueryRow(ctx, `SELECT uses_left FROM enroll_tokens`).Scan(&uses); uses != 5 {
		t.Fatalf("a refused enrollment used the token: %d uses left", uses)
	}
	// the same row as the console writes it enrolls
	if _, err := db.Exec(ctx, `UPDATE enroll_tokens SET mac=$1`, s.enrollTokenMAC(sha("t"))); err != nil {
		t.Fatal(err)
	}
	if code := enroll("t"); code != http.StatusOK || devices() != 1 {
		t.Fatalf("token with MAC: %d, %d devices", code, devices())
	}
}
