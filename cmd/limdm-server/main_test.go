package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writePair(t *testing.T, dir string, serial int64, mod time.Time) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "mdm.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}),
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCertReloaderPicksUpRenewal(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	writePair(t, dir, 1, now.Add(-time.Hour))
	r := &certReloader{cert: filepath.Join(dir, "tls.crt"), key: filepath.Join(dir, "tls.key")}
	serial := func() int64 {
		c, err := r.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		x, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return x.SerialNumber.Int64()
	}
	if s := serial(); s != 1 {
		t.Fatalf("serial %d, want 1", s)
	}
	writePair(t, dir, 2, now)
	if s := serial(); s != 2 {
		t.Fatalf("after renewal serial %d, want 2", s)
	}
	// a half written pair keeps the last good certificate
	if err := os.WriteFile(r.key, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(r.key, now.Add(time.Minute), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s := serial(); s != 2 {
		t.Fatalf("broken pair: serial %d, want 2", s)
	}
}

func TestKeygenKeepsExistingKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "release.key")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := keygen([]string{"-out", p}); err == nil {
		t.Fatal("keygen replaced an existing key")
	}
	if b, _ := os.ReadFile(p); string(b) != "old" {
		t.Fatalf("key file changed: %q", b)
	}
}

// The unit's stop timeout covers the longest drain, the shell wait and the
// shutdown deadline, or an upgrade restart kills the server mid drain.
func TestUnitStopTimeoutCoversShutdown(t *testing.T) {
	b, err := os.ReadFile("../../packaging/limdm-server.service")
	if err != nil {
		t.Fatal(err)
	}
	var sec int
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "TimeoutStopSec="); ok {
			sec, _ = strconv.Atoi(v)
		}
	}
	if need := 300*time.Second + 10*time.Second + shutdownTimeout; time.Duration(sec)*time.Second <= need {
		t.Fatalf("TimeoutStopSec=%d, need more than %s", sec, need)
	}
}
