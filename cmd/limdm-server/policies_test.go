package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPoliciesCLI: lint, bundle, sign and verify a policy repository as
// its CI and release workflow do.
func TestPoliciesCLI(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(dir, "policies"), 0o755)
	os.MkdirAll(filepath.Join(dir, "packs"), 0o755)
	write := func(rel, s string) { os.WriteFile(filepath.Join(dir, rel), []byte(s), 0o644) }
	write("policies/agent.checkin.json", `{"id":"agent.checkin","version":1,"type":"com.limdm.agent","name":{"en":"Check in","de":"Check in"},"refs":{},"payload":{"checkin_seconds":300}}`)
	write("packs/base.json", `{"id":"base","version":1,"name":{"en":"Base"},"refs":{},"policies":["agent.checkin"],"tree":[{"kind":"assign","items":["agent.checkin"]}]}`)
	var buf bytes.Buffer
	if err := policiesCmd([]string{"lint", dir}, &buf); err != nil || !strings.Contains(buf.String(), "ok: 1 policies, 1 packs") {
		t.Fatalf("lint: %v %s", err, buf.String())
	}
	if err := policiesCmd([]string{"bundle", dir, "7", out}, &buf); err != nil {
		t.Fatalf("bundle: %v", err)
	}
	bundle, sums := filepath.Join(out, "limdm-policies_7.json"), filepath.Join(out, "limdm-policies_7_SHA256SUMS")
	pub, priv, _ := ed25519.GenerateKey(nil)
	keyFile := filepath.Join(out, "key")
	os.WriteFile(keyFile, []byte(hex.EncodeToString(priv)), 0o600)
	buf.Reset()
	if err := policiesCmd([]string{"sign", "-key", keyFile, sums}, &buf); err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := filepath.Join(out, "limdm-policies_7_SHA256SUMS.sig")
	os.WriteFile(sig, buf.Bytes(), 0o644)
	buf.Reset()
	if err := policiesCmd([]string{"verify", bundle, sums, sig, "-key", hex.EncodeToString(pub)}, &buf); err != nil || !strings.Contains(buf.String(), "ok: policy bundle 7") {
		t.Fatalf("verify: %v %s", err, buf.String())
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if err := policiesCmd([]string{"verify", "-key", hex.EncodeToString(other), bundle, sums, sig}, &buf); err == nil {
		t.Fatal("verify with another key")
	}

	// a changed entry needs a higher version than in the previous bundle
	write("policies/agent.checkin.json", `{"id":"agent.checkin","version":1,"type":"com.limdm.agent","name":{"en":"Check in"},"refs":{},"payload":{"checkin_seconds":600}}`)
	buf.Reset()
	if err := policiesCmd([]string{"lint", "-previous", bundle, dir}, &buf); err == nil || !strings.Contains(buf.String(), "changed without a higher version") {
		t.Fatalf("version check: %v %s", err, buf.String())
	}
	// a broken payload fails the lint with the policy named
	write("policies/agent.checkin.json", `{"id":"agent.checkin","version":2,"type":"com.limdm.agent","name":{"en":"Check in"},"refs":{},"payload":{"checkin_seconds":"x"}}`)
	buf.Reset()
	if err := policiesCmd([]string{"lint", dir}, &buf); err == nil || !strings.Contains(buf.String(), "policy agent.checkin") {
		t.Fatalf("lint error: %v %s", err, buf.String())
	}
}
