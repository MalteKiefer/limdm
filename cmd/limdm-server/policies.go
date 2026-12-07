package main

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
	"github.com/maltekiefer/limdm/internal/server"
)

// policiesCmd checks, bundles, signs and verifies the policy library
// (repository MalteKiefer/limdm-policies, internal/api/policies.go). The
// repository's CI runs lint with the server binary of the current release.
func policiesCmd(args []string, stdout io.Writer) error {
	usage := errors.New(`usage: limdm-server policies lint [-previous BUNDLE] DIR
                     | policies bundle DIR VERSION OUTDIR
                     | policies sign -key FILE|-key-env VAR|-pkcs11 LABEL SHA256SUMS
                     | policies verify [-key HEX] BUNDLE SHA256SUMS SIG`)
	if len(args) == 0 {
		return usage
	}
	switch args[0] {
	case "lint":
		fs := flag.NewFlagSet("policies lint", flag.ContinueOnError)
		prev := fs.String("previous", "", "the last released bundle: versions must not go down, changed entries need a higher version")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 1 {
			return usage
		}
		_, err := lintPolicyDir(fs.Arg(0), *prev, stdout)
		return err
	case "bundle":
		if len(args) != 4 {
			return usage
		}
		n, err := strconv.Atoi(args[2])
		if err != nil || n < 1 {
			return errors.New("VERSION must be a whole number of 1 or higher")
		}
		return bundlePolicies(args[1], n, args[3], stdout)
	case "sign":
		return signPolicies(args[1:], stdout)
	case "verify":
		return verifyPolicies(args[1:], stdout)
	}
	return usage
}

// lintPolicyDir reads and checks a policy repository and prints every error.
func lintPolicyDir(dir, previous string, stdout io.Writer) (api.PolicyBundle, error) {
	policies, packs, errs := api.ReadPolicyDir(dir)
	errs = append(errs, api.LintPolicies(policies, packs, "")...)
	if previous != "" {
		errs = append(errs, versionErrors(previous, policies, packs)...)
	}
	for _, e := range errs {
		fmt.Fprintln(stdout, e)
	}
	if len(errs) > 0 {
		return api.PolicyBundle{}, fmt.Errorf("%d problems", len(errs))
	}
	fmt.Fprintf(stdout, "ok: %d policies, %d packs\n", len(policies), len(packs))
	return api.PolicyBundle{Policies: policies, Packs: packs}, nil
}

// versionErrors compares entries with the previous bundle: a version
// never goes down, and an entry that changed has a higher version.
func versionErrors(path string, policies []api.BundlePolicy, packs []api.BundlePack) []error {
	b, err := os.ReadFile(path)
	var prev api.PolicyBundle
	if err == nil {
		err = json.Unmarshal(b, &prev)
	}
	if err != nil {
		return []error{fmt.Errorf("previous bundle %s: %w", path, err)}
	}
	var errs []error
	check := func(what string, version, old int, same bool) {
		switch {
		case version < old:
			errs = append(errs, fmt.Errorf("%s: version %d is lower than %d in the previous bundle", what, version, old))
		case version == old && !same:
			errs = append(errs, fmt.Errorf("%s: changed without a higher version than %d", what, old))
		}
	}
	for _, p := range policies {
		for _, o := range prev.Policies {
			if o.ID == p.ID {
				same := reflect.DeepEqual(canonical(p), canonical(o))
				check("policy "+p.ID, p.Version, o.Version, same)
			}
		}
	}
	for _, k := range packs {
		for _, o := range prev.Packs {
			if o.ID == k.ID {
				check("pack "+k.ID, k.Version, o.Version, reflect.DeepEqual(canonical(k), canonical(o)))
			}
		}
	}
	return errs
}

// canonical decodes v's JSON into plain values, so formatting and key order do not count.
func canonical(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

// bundlePolicies writes limdm-policies_<N>.json and its SHA256SUMS to outdir
// after a lint; signing is a separate step (policies sign).
func bundlePolicies(dir string, version int, outdir string, stdout io.Writer) error {
	b, err := lintPolicyDir(dir, "", stdout)
	if err != nil {
		return err
	}
	b.Version, b.Generated = version, time.Now().UTC().Format(time.RFC3339)
	if b.Packs == nil {
		b.Packs = []api.BundlePack{}
	}
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if len(body) > api.MaxPolicyBundle {
		return fmt.Errorf("bundle is %d bytes, more than %d", len(body), api.MaxPolicyBundle)
	}
	if errs := b.Lint(""); len(errs) > 0 {
		return errors.Join(errs...)
	}
	name := api.PolicyBundleName(version)
	sum := sha256.Sum256(body)
	sumsName := strings.TrimSuffix(name, ".json") + "_SHA256SUMS"
	if err := os.WriteFile(filepath.Join(outdir, name), body, 0o644); err != nil { //nolint:gosec // a public release asset
		return err
	}
	if err := os.WriteFile(filepath.Join(outdir, sumsName), []byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o644); err != nil { //nolint:gosec // a public release asset
		return err
	}
	fmt.Fprintf(stdout, "%s\n%s\n", filepath.Join(outdir, name), filepath.Join(outdir, sumsName))
	return nil
}

// signPolicies prints the hex Ed25519 signature of a policy bundle's
// SHA256SUMS with the policy key, like sign does with the release key.
func signPolicies(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("policies sign", flag.ContinueOnError)
	keyFile := fs.String("key", "", "private key file (limdm-server keygen)")
	keyEnv := fs.String("key-env", "", "environment variable holding the hex private key")
	label := fs.String("pkcs11", "", "label of an Ed25519 key in the PKCS#11 token (LIMDM_PKCS11_MODULE, LIMDM_PKCS11_TOKEN, LIMDM_PKCS11_PIN)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return errors.New("usage: limdm-server policies sign -key FILE|-key-env VAR|-pkcs11 LABEL SHA256SUMS")
	}
	sums, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	if *label != "" {
		sig, err := server.SignWithHSM(server.KeyProviderFromEnv(), *label, api.PolicySumsSigned(string(sums)))
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, hex.EncodeToString(sig))
		return nil
	}
	key, err := signingKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, api.SignPolicySums(key, string(sums)))
	return nil
}

// verifyPolicies checks a released bundle as the server does before it
// stores one; -key defaults to the compiled in policy key.
func verifyPolicies(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("policies verify", flag.ContinueOnError)
	key := fs.String("key", cmp.Or(os.Getenv("LIMDM_POLICY_PUBLIC_KEY"), server.PolicyPubKey), "hex Ed25519 policy public key")
	usage := errors.New("usage: limdm-server policies verify [-key HEX] BUNDLE SHA256SUMS SIG")
	if err := fs.Parse(args); err != nil {
		return usage
	}
	files := fs.Args()
	if len(files) > 3 { // -key after the files
		if err := fs.Parse(files[3:]); err != nil || fs.NArg() > 0 {
			return usage
		}
		files = files[:3]
	}
	if len(files) != 3 {
		return usage
	}
	var data [3][]byte
	for i, f := range files {
		b, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			return err
		}
		data[i] = b
	}
	pub, err := hex.DecodeString(strings.TrimSpace(*key))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid policy public key")
	}
	b, sha, err := api.VerifyPolicyBundle(pub, data[0], string(data[1]), string(data[2]), server.Version)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ok: policy bundle %d, %d policies, %d packs, sha256 %s\n", b.Version, len(b.Policies), len(b.Packs), sha)
	return nil
}
