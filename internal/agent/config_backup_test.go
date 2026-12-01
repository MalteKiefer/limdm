package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A damaged agent.json falls back to the copy of the last good one.
func TestLoadConfigBackup(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	dir := t.TempDir()
	cfgPath, caPath := filepath.Join(dir, "agent.json"), filepath.Join(dir, "ca.crt")
	os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(cfgPath, []byte(`{"server":"https://mdm.example:8443","device_id":"d1"}`), 0o600)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, _, err := loadConfigBackup(log, cfgPath, caPath)
	if err != nil || cfg == nil || cfg.Server != "https://mdm.example:8443" || !exists(cfgPath+".bak") || !exists(caPath+".bak") {
		t.Fatalf("good config: %v %+v", err, cfg)
	}
	os.WriteFile(cfgPath, []byte(`{"server":`), 0o600)
	cfg, tc, err := loadConfigBackup(log, cfgPath, caPath)
	if err == nil || cfg == nil || tc == nil || cfg.Server != "https://mdm.example:8443" {
		t.Fatalf("backup not used: %v %+v", err, cfg)
	}
	os.Remove(cfgPath + ".bak")
	if cfg, _, err := loadConfigBackup(log, cfgPath, caPath); cfg != nil || err == nil {
		t.Fatalf("no backup: %v %+v", err, cfg)
	}
}
