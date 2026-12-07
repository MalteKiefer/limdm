package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPolicyBundle() PolicyBundle {
	return PolicyBundle{Version: 3, Policies: []BundlePolicy{
		{ID: "ssh.hardening", Version: 1, Type: TypeBanner, Name: map[string]string{"en": "Login banner", "de": "Anmeldebanner"},
			Refs: Refs{CIS: []string{"1.7.1"}}, Payload: json.RawMessage(`{"motd":"hello"}`)},
		{ID: "agent.checkin", Version: 2, Type: TypeAgent, Name: map[string]string{"en": "Check in"}, Payload: json.RawMessage(`{"checkin_seconds":300}`)},
	}, Packs: []BundlePack{
		{ID: "base", Version: 1, Name: map[string]string{"en": "Base"}, Policies: []string{"ssh.hardening", "agent.checkin"},
			Tree: []PackNode{{Kind: "assign", Items: []string{"agent.checkin"}}, {Kind: "if",
				Branches: []PackBranch{{Match: "all", Rules: []Rule{{Field: "os.id", Op: "eq", Value: "ubuntu"}}, Nodes: []PackNode{{Kind: "assign", Items: []string{"ssh.hardening"}}}}}}}},
	}}
}

// signedBundle releases b: the bundle bytes, its sums and their signature.
func signedBundle(t *testing.T, key ed25519.PrivateKey, b PolicyBundle) ([]byte, string, string) {
	t.Helper()
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	sums := hex.EncodeToString(sum[:]) + "  " + PolicyBundleName(b.Version) + "\n"
	return body, sums, SignPolicySums(key, sums)
}

func TestLintPolicies(t *testing.T) {
	b := testPolicyBundle()
	if errs := b.Lint(""); len(errs) > 0 {
		t.Fatalf("valid bundle: %v", errs)
	}
	ids := map[string]int64{"ssh.hardening": 10, "agent.checkin": 20}
	tree, err := PackTree(b.Packs[0].Tree, ids)
	if err != nil || tree[0].Items[0] != 20 || tree[1].Branches[0].Nodes[0].Items[0] != 10 {
		t.Fatalf("pack tree mapping: %+v %v", tree, err)
	}
	for name, change := range map[string]func(*PolicyBundle){
		"duplicate id":    func(b *PolicyBundle) { b.Policies[1].ID = "ssh.hardening"; b.Packs = nil },
		"bad id":          func(b *PolicyBundle) { b.Policies[0].ID = "SSH Hardening" },
		"no english name": func(b *PolicyBundle) { b.Policies[0].Name = map[string]string{"de": "x"} },
		"bad language":    func(b *PolicyBundle) { b.Policies[0].Name["deu"] = "x" },
		"unknown type":    func(b *PolicyBundle) { b.Policies[0].Type = "com.limdm.nope" },
		"invalid payload": func(b *PolicyBundle) { b.Policies[1].Payload = json.RawMessage(`{"checkin_seconds":"x"}`) },
		"oversize payload": func(b *PolicyBundle) {
			b.Policies[0].Payload = json.RawMessage(`"` + strings.Repeat("x", MaxPolicyPayload) + `"`)
		},
		"version 0":         func(b *PolicyBundle) { b.Policies[0].Version = 0 },
		"bad min_server":    func(b *PolicyBundle) { b.Policies[0].MinServer = "soon" },
		"unknown in pack":   func(b *PolicyBundle) { b.Packs[0].Policies = append(b.Packs[0].Policies, "ghost") },
		"tree outside pack": func(b *PolicyBundle) { b.Packs[0].Policies = b.Packs[0].Policies[:1] },
		"bad tree":          func(b *PolicyBundle) { b.Packs[0].Tree[1].Branches[0].Match = "some" },
		"bundle version":    func(b *PolicyBundle) { b.Version = 0 },
	} {
		b := testPolicyBundle()
		change(&b)
		if errs := b.Lint(""); len(errs) == 0 {
			t.Errorf("%s: no lint error", name)
		}
	}
	// a type this server does not know is fine when the policy asks for a newer server
	b = testPolicyBundle()
	b.Policies[0].Type, b.Policies[0].MinServer = "com.limdm.future", "99.0.0"
	if errs := b.Lint("0.50.0"); len(errs) > 0 {
		t.Fatalf("min_server skips the payload check: %v", errs)
	}
	if errs := b.Lint(""); len(errs) == 0 {
		t.Fatal("the repository lint checks every payload")
	}
	if !TooNew("0.51.0", "0.50.0") || TooNew("0.50.0", "0.50.0") || TooNew("", "0.1.0") || !TooNew("0.1.0", "dev") {
		t.Fatal("TooNew")
	}
}

func TestVerifyPolicyBundle(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	body, sums, sig := signedBundle(t, key, testPolicyBundle())
	b, sha, err := VerifyPolicyBundle(pub, body, sums, sig, "0.50.0")
	if err != nil || b.Version != 3 || len(b.Policies) != 2 || !strings.HasPrefix(sums, sha) {
		t.Fatalf("good bundle: %v", err)
	}
	if _, _, err := VerifyPolicyBundle(nil, body, sums, sig, ""); err == nil {
		t.Fatal("no key must refuse every bundle")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, _, err := VerifyPolicyBundle(other, body, sums, sig, ""); err == nil {
		t.Fatal("bundle signed with another key")
	}
	// the release key's message is not the policy key's
	if _, _, err := VerifyPolicyBundle(pub, body, sums, SignSums(key, sums), ""); err == nil {
		t.Fatal("a release signature must not verify a policy bundle")
	}
	if _, _, err := VerifyPolicyBundle(pub, body[:len(body)-5], sums, sig, ""); err == nil {
		t.Fatal("truncated bundle")
	}
	tampered := bytes.Replace(body, []byte("hello"), []byte("HELLO"), 1)
	if _, _, err := VerifyPolicyBundle(pub, tampered, sums, sig, ""); err == nil {
		t.Fatal("changed bundle")
	}
	if _, _, err := VerifyPolicyBundle(pub, body, sums+"x", sig, ""); err == nil {
		t.Fatal("changed sums")
	}
	big := append(append([]byte{}, body...), bytes.Repeat([]byte(" "), MaxPolicyBundle)...)
	if _, _, err := VerifyPolicyBundle(pub, big, sums, sig, ""); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("oversize bundle: %v", err)
	}
	// the version inside must be the one of the signed file name
	b2 := testPolicyBundle()
	b2.Version = 4
	body4, _, _ := signedBundle(t, key, b2)
	sum4 := sha256.Sum256(body4)
	sums4 := hex.EncodeToString(sum4[:]) + "  " + PolicyBundleName(3) + "\n"
	if _, _, err := VerifyPolicyBundle(pub, body4, sums4, SignPolicySums(key, sums4), ""); err == nil {
		t.Fatal("version not matching the file name")
	}
	// a signed bundle with an unknown type for this server is refused
	b3 := testPolicyBundle()
	b3.Policies[0].Type = "com.limdm.future"
	body3, sums3, sig3 := signedBundle(t, key, b3)
	if _, _, err := VerifyPolicyBundle(pub, body3, sums3, sig3, "0.50.0"); err == nil {
		t.Fatal("unknown type")
	}
	b3.Policies[0].MinServer = "99.0.0"
	body3, sums3, sig3 = signedBundle(t, key, b3)
	if _, _, err := VerifyPolicyBundle(pub, body3, sums3, sig3, "0.50.0"); err != nil {
		t.Fatalf("unknown type behind min_server: %v", err)
	}
}

func TestReadPolicyDir(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "policies"), 0o755)
	os.MkdirAll(filepath.Join(dir, "packs"), 0o755)
	b := testPolicyBundle()
	for _, p := range b.Policies {
		j, _ := json.Marshal(p)
		os.WriteFile(filepath.Join(dir, "policies", p.ID+".json"), j, 0o644)
	}
	j, _ := json.Marshal(b.Packs[0])
	os.WriteFile(filepath.Join(dir, "packs", "base.json"), j, 0o644)
	policies, packs, errs := ReadPolicyDir(dir)
	if len(errs) > 0 || len(policies) != 2 || len(packs) != 1 {
		t.Fatalf("read: %v %d %d", errs, len(policies), len(packs))
	}
	os.WriteFile(filepath.Join(dir, "policies", "renamed.json"), []byte(`{"id":"other","version":1}`), 0o644)
	os.WriteFile(filepath.Join(dir, "packs", "x.json"), []byte(`{"id":"x","unknown":1}`), 0o644)
	if _, _, errs := ReadPolicyDir(dir); len(errs) != 2 {
		t.Fatalf("file name and unknown field: %v", errs)
	}
}
