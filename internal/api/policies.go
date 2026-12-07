package api

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The policy library: reviewed library items (policies) and blueprint
// templates (packs) from a separate repository, released as one bundle.
// A release carries limdm-policies_<N>.json, limdm-policies_<N>_SHA256SUMS
// and its .sig, an Ed25519 signature over PolicySumsSigned(sums) with the
// policy key (not the release key). The server keeps bundles as data;
// nothing is applied until an admin imports an entry through the normal
// save path.

// Bundle size limits: the whole file and one payload.
const (
	MaxPolicyBundle  = 8 << 20
	MaxPolicyPayload = 256 << 10
)

// PolicyIDRe is what a policy or pack ID looks like; pack IDs are also
// blueprint names.
var PolicyIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

var (
	policyLangRe   = regexp.MustCompile(`^[a-z]{2}$`)
	policyServerRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	policyFileRe   = regexp.MustCompile(`^limdm-policies_([1-9][0-9]{0,8})\.json$`)
)

// PolicyBundle is one release of the policy library.
type PolicyBundle struct {
	Version   int            `json:"version"`
	Generated string         `json:"generated,omitempty"` // RFC 3339 build time
	Policies  []BundlePolicy `json:"policies"`
	Packs     []BundlePack   `json:"packs"`
}

// BundlePolicy is a library item template. Name and Description are per
// language; "en" is required and becomes the item's name and description.
type BundlePolicy struct {
	ID          string            `json:"id"`
	Version     int               `json:"version"`
	Type        string            `json:"type"`
	Name        map[string]string `json:"name"`
	Description map[string]string `json:"description,omitempty"`
	Refs        Refs              `json:"refs"`
	Tags        []string          `json:"tags,omitempty"`
	MinServer   string            `json:"min_server,omitempty"` // lowest server version that knows the payload
	Payload     json.RawMessage   `json:"payload"`
}

// BundlePack is a blueprint template over policies of the bundle.
type BundlePack struct {
	ID          string            `json:"id"`
	Version     int               `json:"version"`
	Name        map[string]string `json:"name"`
	Description map[string]string `json:"description,omitempty"`
	Refs        Refs              `json:"refs"`
	Tags        []string          `json:"tags,omitempty"`
	MinServer   string            `json:"min_server,omitempty"`
	Policies    []string          `json:"policies"`
	Tree        []PackNode        `json:"tree"`
}

// PackNode is a blueprint Node whose items are policy IDs.
type PackNode struct {
	Kind     string       `json:"kind"`
	Items    []string     `json:"items,omitempty"`
	Branches []PackBranch `json:"branches,omitempty"`
	Else     []PackNode   `json:"else,omitempty"`
}

type PackBranch struct {
	Match string     `json:"match"`
	Rules []Rule     `json:"rules"`
	Nodes []PackNode `json:"nodes"`
}

// Item is the library item a policy becomes (ID 0).
func (p BundlePolicy) Item() LibraryItem {
	return LibraryItem{Name: p.Name["en"], Type: p.Type, Description: p.Description["en"], Payload: p.Payload}
}

// PackTree maps the policy IDs of a pack tree to library item IDs.
func PackTree(nodes []PackNode, ids map[string]int64) ([]Node, error) {
	out := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		m := Node{Kind: n.Kind}
		for _, p := range n.Items {
			id, ok := ids[p]
			if !ok {
				return nil, fmt.Errorf("policy %q is not part of the pack", p)
			}
			m.Items = append(m.Items, id)
		}
		for _, b := range n.Branches {
			sub, err := PackTree(b.Nodes, ids)
			if err != nil {
				return nil, err
			}
			m.Branches = append(m.Branches, Branch{Match: b.Match, Rules: b.Rules, Nodes: sub})
		}
		if len(n.Else) > 0 {
			sub, err := PackTree(n.Else, ids)
			if err != nil {
				return nil, err
			}
			m.Else = sub
		}
		out = append(out, m)
	}
	return out, nil
}

// TooNew reports whether min names a newer server than server. A
// development build ("dev") counts as 0.0.0.
func TooNew(min, server string) bool {
	return min != "" && NewerVersion(min, server)
}

func lintTexts(what string, m map[string]string, required bool) []error {
	var errs []error
	if required && strings.TrimSpace(m["en"]) == "" {
		errs = append(errs, fmt.Errorf("%s: the English text (en) is required", what))
	}
	for l, v := range m {
		if !policyLangRe.MatchString(l) {
			errs = append(errs, fmt.Errorf("%s: language %q is not a two letter code", what, l))
		}
		if len(v) > 4000 {
			errs = append(errs, fmt.Errorf("%s (%s): longer than 4000 bytes", what, l))
		}
	}
	return errs
}

func lintCommon(what, id string, version int, min string) []error {
	var errs []error
	if !PolicyIDRe.MatchString(id) {
		errs = append(errs, fmt.Errorf("%s: id must match %s", what, PolicyIDRe))
	}
	if version < 1 {
		errs = append(errs, fmt.Errorf("%s: version must be 1 or higher", what))
	}
	if min != "" && !policyServerRe.MatchString(min) {
		errs = append(errs, fmt.Errorf("%s: min_server must be a version like 0.50.0", what))
	}
	return errs
}

// LintPolicies checks policies and packs: IDs, texts, every payload with
// the rules of a library item save, unique IDs, packs that name known
// policies only and valid trees. Policies and packs whose min_server is
// newer than server are checked for everything but their payload; server
// "" checks all payloads (the policy repository's CI).
func LintPolicies(policies []BundlePolicy, packs []BundlePack, server string) []error {
	var errs []error
	known := map[string]bool{}
	for _, p := range policies {
		what := "policy " + p.ID
		errs = append(errs, lintCommon(what, p.ID, p.Version, p.MinServer)...)
		errs = append(errs, lintTexts(what+" name", p.Name, true)...)
		errs = append(errs, lintTexts(what+" description", p.Description, false)...)
		if known[p.ID] {
			errs = append(errs, fmt.Errorf("%s: id used twice", what))
		}
		known[p.ID] = true
		if len(p.Payload) > MaxPolicyPayload {
			errs = append(errs, fmt.Errorf("%s: payload larger than %d bytes", what, MaxPolicyPayload))
			continue
		}
		if server != "" && TooNew(p.MinServer, server) {
			continue // a type or field this server does not know yet
		}
		if err := p.Item().Validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}
	packIDs := map[string]bool{}
	for _, k := range packs {
		what := "pack " + k.ID
		errs = append(errs, lintCommon(what, k.ID, k.Version, k.MinServer)...)
		errs = append(errs, lintTexts(what+" name", k.Name, true)...)
		errs = append(errs, lintTexts(what+" description", k.Description, false)...)
		if packIDs[k.ID] {
			errs = append(errs, fmt.Errorf("%s: id used twice", what))
		}
		packIDs[k.ID] = true
		ids := map[string]int64{}
		for i, p := range k.Policies {
			if !known[p] {
				errs = append(errs, fmt.Errorf("%s: unknown policy %q", what, p))
			}
			if _, dup := ids[p]; dup {
				errs = append(errs, fmt.Errorf("%s: policy %q listed twice", what, p))
			}
			ids[p] = int64(i + 1)
		}
		tree, err := PackTree(k.Tree, ids)
		if err == nil {
			err = ValidateTree(tree, func(int64) bool { return true })
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: tree: %w", what, err))
		}
	}
	return errs
}

// Lint checks a bundle (LintPolicies) and its version.
func (b PolicyBundle) Lint(server string) []error {
	var errs []error
	if b.Version < 1 {
		errs = append(errs, errors.New("bundle version must be 1 or higher"))
	}
	return append(errs, LintPolicies(b.Policies, b.Packs, server)...)
}

// ReadPolicyDir reads policies/*.json and packs/*.json of a policy
// repository, one entry per file named after its ID, unknown fields refused.
func ReadPolicyDir(dir string) ([]BundlePolicy, []BundlePack, []error) {
	var errs []error
	policies := readPolicyFiles[BundlePolicy](dir, "policies", func(p BundlePolicy) string { return p.ID }, &errs)
	packs := readPolicyFiles[BundlePack](dir, "packs", func(p BundlePack) string { return p.ID }, &errs)
	if len(policies) == 0 && len(errs) == 0 {
		errs = append(errs, fmt.Errorf("%s: no policies/*.json", dir))
	}
	return policies, packs, errs
}

func readPolicyFiles[T any](dir, sub string, id func(T) string, errs *[]error) []T {
	files, _ := filepath.Glob(filepath.Join(dir, sub, "*.json"))
	slices.Sort(files)
	var out []T
	for _, f := range files {
		var v T
		b, err := os.ReadFile(f)
		if err == nil && len(b) > MaxPolicyBundle {
			err = errors.New("file too large")
		}
		if err == nil {
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			err = dec.Decode(&v)
		}
		if err == nil && id(v)+".json" != filepath.Base(f) {
			err = errors.New("the id must match the file name")
		}
		if err != nil {
			*errs = append(*errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		out = append(out, v)
	}
	return out
}

// PolicyBundleName is the file name of bundle version n.
func PolicyBundleName(n int) string { return "limdm-policies_" + strconv.Itoa(n) + ".json" }

// PolicySumsSigned is the message the policy key signs.
func PolicySumsSigned(sums string) []byte { return []byte("limdm policies v1\n" + sums) }

// SignPolicySums signs the SHA256SUMS of a policy bundle.
func SignPolicySums(key ed25519.PrivateKey, sums string) string {
	return hex.EncodeToString(ed25519.Sign(key, PolicySumsSigned(sums)))
}

// VerifyPolicySums checks the signature of a policy bundle's SHA256SUMS.
func VerifyPolicySums(pub ed25519.PublicKey, sums, sigHex string) error {
	if !VerifySigned(pub, PolicySumsSigned(sums), strings.TrimSpace(sigHex)) {
		return errors.New("policy bundle signature invalid")
	}
	return nil
}

// VerifyPolicyBundle checks a bundle as it was released: the signature
// over the sums, the bundle's SHA-256 listed there under its file name, the
// size, and LintPolicies for server. Nothing of the bundle is parsed before
// its hash is known to be signed. It returns the bundle and its SHA-256.
func VerifyPolicyBundle(pub ed25519.PublicKey, body []byte, sums, sigHex, server string) (PolicyBundle, string, error) {
	var b PolicyBundle
	if len(pub) != ed25519.PublicKeySize {
		return b, "", errors.New("no policy key configured (LIMDM_POLICY_PUBLIC_KEY): policy bundles are refused")
	}
	if len(body) > MaxPolicyBundle || len(sums) > 64<<10 {
		return b, "", fmt.Errorf("policy bundle larger than %d bytes", MaxPolicyBundle)
	}
	if err := VerifyPolicySums(pub, sums, sigHex); err != nil {
		return b, "", err
	}
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	n := 0
	sc := bufio.NewScanner(strings.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 || !strings.EqualFold(f[0], sha) {
			continue
		}
		if m := policyFileRe.FindStringSubmatch(strings.TrimPrefix(f[1], "*")); m != nil {
			n, _ = strconv.Atoi(m[1])
		}
	}
	if n == 0 {
		return b, "", errors.New("the bundle is not listed in the signed checksums (truncated or changed)")
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return b, "", fmt.Errorf("policy bundle: %w", err)
	}
	if b.Version != n {
		return b, "", fmt.Errorf("bundle version %d does not match its signed file name %s", b.Version, PolicyBundleName(n))
	}
	if errs := b.Lint(server); len(errs) > 0 {
		return b, "", fmt.Errorf("policy bundle %d: %w", b.Version, errors.Join(errs...))
	}
	return b, sha, nil
}
