package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Policy library: signed bundles of reviewed library items (policies) and
// blueprint templates (packs) from LIMDM_POLICY_REPO (api/policies.go).
// The server fetches the latest release every hour or takes an uploaded
// one, verifies it with the policy key and keeps it as data; a bundle
// changes nothing by itself. An admin imports entries into a tenant: every
// item goes through the normal save path (validation, signature, versions,
// audit, four eyes), linked to its entry by upstream_id, upstream_version
// and the hash of the payload as imported. Updates are offered, never
// applied on their own; a row whose payload changed locally is forked and
// is overwritten only on explicit confirmation.

func init() {
	auditActions["policy.bundle"] = "Policy library bundle stored"
	auditActions["policy.import"] = "Imported from the policy library"
	auditActions["policy.update"] = "Updated from the policy library"
}

func (s *Server) policyRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/policy-library", s.need("read", unscopedAPI(s.apiPolicyCatalog)))
	m.HandleFunc("POST /api/v1/policy-library/bundle", s.need("admin", unscopedAPI(s.apiPolicyUpload)))
	m.HandleFunc("POST /api/v1/policy-library/import", s.need("admin", unscopedAPI(s.apiPolicyImport)))
	m.HandleFunc("GET /api/v1/policy-library/items/{id}/diff", s.need("read", unscopedAPI(s.apiPolicyDiff)))
	m.HandleFunc("POST /api/v1/policy-library/items/{id}/update", s.need("admin", unscopedAPI(s.apiPolicyUpdate)))
	m.HandleFunc("GET /api/v1/policy-library/blueprints/{id}/diff", s.need("read", unscopedAPI(s.apiPolicyDiff)))
	m.HandleFunc("POST /api/v1/policy-library/blueprints/{id}/update", s.need("admin", unscopedAPI(s.apiPolicyUpdate)))
}

// upstreamRef links a library item or blueprint to its library entry.
type upstreamRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

// contentHash is the SHA-256 of a payload or tree in canonical form, as
// upstream_hash records it.
func contentHash(b []byte) string {
	h := sha256.Sum256(canonicalJSON(b))
	return hex.EncodeToString(h[:])
}

// setUpstream records the library entry of row id with the hash of data
// (its payload or tree); nil changes nothing.
func setUpstream(ctx context.Context, tx pgx.Tx, table string, id int64, up *upstreamRef, data []byte) error {
	if up == nil {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE `+table+` SET upstream_id=$2, upstream_version=$3, upstream_hash=$4 WHERE id=$1`,
		id, up.ID, up.Version, contentHash(data))
	return err
}

var errNoPolicyKey = &userError{http.StatusServiceUnavailable, "no policy key configured (LIMDM_POLICY_PUBLIC_KEY): policy bundles are refused"}

// policyKey is the configured policy public key, nil without one.
func (s *Server) policyKey() ed25519.PublicKey {
	b, err := hex.DecodeString(s.cfg.PolicyKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return b
}

// ---- bundles ----

type policyBundleMeta struct {
	Version   int       `json:"version"`
	Generated string    `json:"generated"`
	SHA256    string    `json:"sha256"`
	Source    string    `json:"source"` // github | upload
	FetchedAt time.Time `json:"fetched_at"`
}

// storePolicyBundle verifies a bundle and stores it when its version is
// higher than every stored one (no downgrade, no replay), with an audit entry.
func (s *Server) storePolicyBundle(ctx context.Context, actor, source string, body, sums, sig []byte) (policyBundleMeta, error) {
	var m policyBundleMeta
	pub := s.policyKey()
	if pub == nil {
		return m, errNoPolicyKey
	}
	b, sha, err := api.VerifyPolicyBundle(pub, body, string(sums), string(sig), Version)
	if err != nil {
		return m, &userError{http.StatusUnprocessableEntity, err.Error()}
	}
	m = policyBundleMeta{Version: b.Version, Generated: b.Generated, SHA256: sha, Source: source}
	err = s.auditAction(ctx, actor, "policy.bundle", "bundle "+strconv.Itoa(b.Version), fmt.Sprintf("version=%d sha256=%s source=%s", b.Version, sha, source), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE policy_bundles IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		var max int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM policy_bundles`).Scan(&max); err != nil {
			return err
		}
		if b.Version <= max {
			return &userError{http.StatusConflict, fmt.Sprintf("policy bundle %d is not newer than the stored bundle %d (downgrade refused)", b.Version, max)}
		}
		return tx.QueryRow(ctx, `INSERT INTO policy_bundles(version, sha256, sums, sig, body, source) VALUES ($1,$2,$3,$4,$5,$6) RETURNING fetched_at`,
			b.Version, sha, string(sums), strings.TrimSpace(string(sig)), string(body), source).Scan(&m.FetchedAt)
	})
	return m, err
}

// latestPolicyBundle reads the newest stored bundle and verifies it again,
// so a row written to the database alone offers nothing; nil meta: none.
func (s *Server) latestPolicyBundle(ctx context.Context) (api.PolicyBundle, *policyBundleMeta, error) {
	var b api.PolicyBundle
	var m policyBundleMeta
	var sums, sig, body string
	err := s.db.QueryRow(ctx, `SELECT version, sha256, sums, sig, body, source, fetched_at FROM policy_bundles ORDER BY version DESC LIMIT 1`).
		Scan(&m.Version, &m.SHA256, &sums, &sig, &body, &m.Source, &m.FetchedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return b, nil, nil
	}
	if err != nil {
		return b, nil, err
	}
	pub := s.policyKey()
	if pub == nil {
		return b, nil, errNoPolicyKey
	}
	b, sha, err := api.VerifyPolicyBundle(pub, []byte(body), sums, sig, Version)
	if err != nil || sha != m.SHA256 || b.Version != m.Version {
		return b, nil, &userError{http.StatusConflict, fmt.Sprintf("the stored policy bundle %d does not verify with the policy key: %v", m.Version, err)}
	}
	m.Generated = b.Generated
	return b, &m, nil
}

var policyAssetRe = regexp.MustCompile(`^limdm-policies_([1-9][0-9]{0,8})\.json$`)

// policyLoop fetches the latest policy bundle at start and every hour
// (leader only: bundles live in the database).
func (s *Server) policyLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if m, err := s.fetchPolicies(ctx); err != nil {
			s.log.Error("policy library", "err", err)
		} else if m != nil {
			s.log.Info("policy library bundle fetched", "version", m.Version)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// fetchPolicies downloads the latest release of LIMDM_POLICY_REPO when its
// bundle is newer than the stored one: one API request per run.
func (s *Server) fetchPolicies(ctx context.Context) (*policyBundleMeta, error) {
	if !s.settings().PolicyFetch {
		return nil, nil
	}
	if s.policyKey() == nil {
		return nil, errNoPolicyKey
	}
	if !repoNameRe.MatchString(s.cfg.PolicyRepo) {
		return nil, errors.New("LIMDM_POLICY_REPO must be owner/name")
	}
	var rel ghRelease
	if err := getJSON(ctx, "https://api.github.com/repos/"+s.cfg.PolicyRepo+"/releases/latest", &rel); err != nil {
		return nil, err
	}
	assets := map[string]string{}
	n := 0
	for _, a := range rel.Assets {
		assets[a.Name] = a.URL
		if m := policyAssetRe.FindStringSubmatch(a.Name); m != nil {
			n, _ = strconv.Atoi(m[1])
		}
	}
	if n == 0 {
		return nil, errors.New("the latest policy release has no limdm-policies_<N>.json")
	}
	var max int
	if err := s.db.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM policy_bundles`).Scan(&max); err != nil {
		return nil, err
	}
	if n <= max {
		return nil, nil
	}
	name := api.PolicyBundleName(n)
	sumsName := strings.TrimSuffix(name, ".json") + "_SHA256SUMS"
	body, err := getBytes(ctx, assets[name], api.MaxPolicyBundle+1)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	sums, err := getBytes(ctx, assets[sumsName], 64<<10)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sumsName, err)
	}
	sig, err := getBytes(ctx, assets[sumsName+".sig"], 4<<10)
	if err != nil {
		return nil, fmt.Errorf("%s.sig: %w", sumsName, err)
	}
	m, err := s.storePolicyBundle(ctx, "system", "github", body, sums, sig)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// apiPolicyUpload takes a bundle as released (multipart: bundle, sums,
// sig), for servers without access to GitHub. Global administrators only.
func (s *Server) apiPolicyUpload(w http.ResponseWriter, r *http.Request, c apiCaller) {
	if c.Tenant != 0 || c.sess().TenantOnly() {
		s.deny(w, r, c, "only global administrators upload policy bundles, in the all tenants view")
		return
	}
	part := func(name string, limit int64) ([]byte, bool) {
		f, _, err := r.FormFile(name)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				problem(w, http.StatusRequestEntityTooLarge, "the bundle is larger than the limit")
				return nil, false
			}
			if v := r.FormValue(name); v != "" { // a plain form field
				return []byte(v), true
			}
			s.apiFail(w, invalid(name, errors.New(name+": missing")))
			return nil, false
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(b)) > limit {
			s.apiFail(w, invalid(name, errors.New(name+": too large or unreadable")))
			return nil, false
		}
		return b, true
	}
	body, ok := part("bundle", api.MaxPolicyBundle)
	if !ok {
		return
	}
	sums, ok := part("sums", 64<<10)
	if !ok {
		return
	}
	sig, ok := part("sig", 4<<10)
	if !ok {
		return
	}
	m, err := s.storePolicyBundle(r.Context(), c.actor(), "upload", body, sums, sig)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, m)
}

// ---- catalog ----

// policyState is the status of a library entry in the caller's tenant:
// available, pending (a four eyes request waits), imported, update (a newer
// version exists), forked (changed locally) or needs_newer_server.
type policyState struct {
	Status          string `json:"status"`
	LocalID         int64  `json:"local_id,omitempty"` // library item or blueprint
	ImportedVersion int    `json:"imported_version,omitempty"`
	Forked          bool   `json:"forked"`
	UpdateAvailable bool   `json:"update_available"`
	Shared          bool   `json:"shared"` // a shared row of the default tenant, read only for tenants
}

type catalogPolicy struct {
	api.BundlePolicy
	policyState
}

type catalogPack struct {
	api.BundlePack
	policyState
}

type policyCatalog struct {
	Bundle       *policyBundleMeta `json:"bundle"` // null before the first bundle
	FetchEnabled bool              `json:"fetch_enabled"`
	KeyMissing   bool              `json:"key_missing"`
	Repo         string            `json:"repo"`
	Policies     []catalogPolicy   `json:"policies"`
	Packs        []catalogPack     `json:"packs"`
}

// upstreamRow is a row linked to a library entry, visible to the caller.
type upstreamRow struct {
	id, version int64
	hash        string
	forked      bool
	shared      bool // a shared row of the default tenant seen by another tenant
}

// upstreamRows lists the linked rows of table in the caller's tenant (the
// default tenant for global requests) and the shared ones of the default
// tenant; the own row wins.
func upstreamRows(ctx context.Context, q querier, table string) (map[string]upstreamRow, error) {
	col := "payload"
	if table == "blueprints" {
		col = "tree"
	}
	owner := ownerTenant(ctx)
	rows, err := q.Query(ctx, `SELECT upstream_id, id, coalesce(upstream_version, 0), coalesce(upstream_hash, ''), `+col+`::text, tenant_id <> $1
		FROM `+table+` WHERE upstream_id IS NOT NULL AND (tenant_id = $1 OR tenant_id = 1 AND shared) ORDER BY tenant_id = $1`, owner)
	if err != nil {
		return nil, err
	}
	out := map[string]upstreamRow{}
	for rows.Next() {
		var key, data string
		var r upstreamRow
		if err := rows.Scan(&key, &r.id, &r.version, &r.hash, &data, &r.shared); err != nil {
			rows.Close()
			return nil, err
		}
		r.forked = contentHash([]byte(data)) != r.hash
		out[key] = r
	}
	return out, rows.Err()
}

// pendingUpstream lists the policy IDs with a waiting four eyes request
// of the caller's tenant.
func pendingUpstream(ctx context.Context, q querier) (map[string]bool, error) {
	rows, err := q.Query(ctx, `SELECT payload->'upstream'->>'id' FROM approvals WHERE status='pending' AND action='library.save'
		AND payload->'upstream'->>'id' IS NOT NULL AND coalesce((payload->>'tenant')::bigint, 0) = $1`, ctxTenant(ctx))
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := map[string]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out, err
}

func entryState(id string, version int, minServer string, rows map[string]upstreamRow, pending map[string]bool) policyState {
	r, ok := rows[id]
	st := policyState{Status: "available"}
	if ok {
		st = policyState{Status: "imported", LocalID: r.id, ImportedVersion: int(r.version), Forked: r.forked,
			UpdateAvailable: int64(version) > r.version, Shared: r.shared}
	}
	switch {
	case api.TooNew(minServer, Version):
		st.Status = "needs_newer_server"
	case !ok && pending[id]:
		st.Status = "pending"
	case ok && r.forked:
		st.Status = "forked"
	case ok && st.UpdateAvailable:
		st.Status = "update"
	}
	return st
}

func (s *Server) apiPolicyCatalog(w http.ResponseWriter, r *http.Request, c apiCaller) {
	ctx := r.Context()
	out := policyCatalog{FetchEnabled: s.settings().PolicyFetch, KeyMissing: s.policyKey() == nil, Repo: s.cfg.PolicyRepo,
		Policies: []catalogPolicy{}, Packs: []catalogPack{}}
	b, meta, err := s.latestPolicyBundle(ctx)
	if err != nil && !errors.Is(err, errNoPolicyKey) {
		s.apiFail(w, err)
		return
	}
	out.Bundle = meta
	if meta == nil {
		writeJSON(w, out)
		return
	}
	items, err := upstreamRows(ctx, s.db, "library_items")
	if err != nil {
		s.apiFail(w, err)
		return
	}
	bps, err := upstreamRows(ctx, s.db, "blueprints")
	if err != nil {
		s.apiFail(w, err)
		return
	}
	pending, err := pendingUpstream(ctx, s.db)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	for _, p := range b.Policies {
		out.Policies = append(out.Policies, catalogPolicy{p, entryState(p.ID, p.Version, p.MinServer, items, pending)})
	}
	for _, k := range b.Packs {
		out.Packs = append(out.Packs, catalogPack{k, entryState(k.ID, k.Version, k.MinServer, bps, nil)})
	}
	writeJSON(w, out)
}

// ---- import ----

type policyImportReq struct {
	Policies []string `json:"policies"`
	Packs    []string `json:"packs"`
	Shared   bool     `json:"shared"` // global view only: shared rows of the default tenant
}

// policyImportResult is the outcome per entry: created, exists (imported
// before, reused), approval (a four eyes request, approval_id) or, for a
// pack, waiting (items wait for approval; import the pack again after it).
type policyImportResult struct {
	Kind       string `json:"kind"` // policy | pack
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	LocalID    int64  `json:"local_id,omitempty"`
	ApprovalID int64  `json:"approval_id,omitempty"`
}

func policyNote(id string, version int) string {
	return fmt.Sprintf("policy library %s v%d", id, version)
}

// importPolicies imports policies and packs of the latest bundle into the
// caller's tenant in one transaction: a name taken by another row is a
// conflict and nothing is written. Items that need four eyes are filed as
// requests after the commit; a pack's blueprint is stored only once all
// its items exist.
func (s *Server) importPolicies(ctx context.Context, actor string, req policyImportReq) (int, []policyImportResult, error) {
	b, meta, err := s.latestPolicyBundle(ctx)
	if err != nil {
		return 0, nil, err
	}
	if meta == nil {
		return 0, nil, &userError{http.StatusNotFound, "no policy bundle yet"}
	}
	if req.Shared && ctxTenant(ctx) != 0 {
		return 0, nil, &userError{http.StatusForbidden, "only the all tenants view imports shared entries"}
	}
	if len(req.Policies)+len(req.Packs) == 0 || len(req.Policies)+len(req.Packs) > 500 {
		return 0, nil, invalid("policies", errors.New("choose 1 to 500 policies or packs"))
	}
	policies := map[string]api.BundlePolicy{}
	for _, p := range b.Policies {
		policies[p.ID] = p
	}
	var packs []api.BundlePack
	for _, id := range req.Packs {
		i := slices.IndexFunc(b.Packs, func(k api.BundlePack) bool { return k.ID == id })
		if i < 0 {
			return 0, nil, invalid("packs", fmt.Errorf("pack %q is not in bundle %d", id, b.Version))
		}
		if api.TooNew(b.Packs[i].MinServer, Version) {
			return 0, nil, invalid("packs", fmt.Errorf("pack %q needs a newer server (%s)", id, b.Packs[i].MinServer))
		}
		packs = append(packs, b.Packs[i])
	}
	var wanted []string
	for _, id := range req.Policies {
		if !slices.Contains(wanted, id) {
			wanted = append(wanted, id)
		}
	}
	for _, k := range packs {
		for _, id := range k.Policies {
			if !slices.Contains(wanted, id) {
				wanted = append(wanted, id)
			}
		}
	}
	type prepared struct {
		p    api.BundlePolicy
		it   api.LibraryItem
		four bool
	}
	var items []prepared
	for _, id := range wanted {
		p, ok := policies[id]
		if !ok {
			return 0, nil, invalid("policies", fmt.Errorf("policy %q is not in bundle %d", id, b.Version))
		}
		if api.TooNew(p.MinServer, Version) {
			return 0, nil, invalid("policies", fmt.Errorf("policy %q needs a newer server (%s)", id, p.MinServer))
		}
		it := p.Item()
		if err := s.prepareItem(ctx, &it); err != nil {
			return 0, nil, fmt.Errorf("policy %s: %w", id, err)
		}
		items = append(items, prepared{p, it, s.itemNeedsApproval(it)})
	}

	owner := ownerTenant(ctx)
	actx := withAuditTenant(ctx, owner)
	var results []policyImportResult
	var requests []prepared
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		results, requests = nil, nil
		existing, err := upstreamRows(ctx, tx, "library_items")
		if err != nil {
			return err
		}
		ids := map[string]int64{}
		for _, x := range items {
			res := policyImportResult{Kind: "policy", ID: x.p.ID, Name: x.it.Name}
			if r, ok := existing[x.p.ID]; ok {
				ids[x.p.ID] = r.id
				res.Status, res.LocalID = "exists", r.id
				results = append(results, res)
				continue
			}
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM library_items WHERE tenant_id=$1 AND name=$2)`, owner, x.it.Name).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return &userError{http.StatusConflict, fmt.Sprintf("a library item named %q already exists (policy %s); rename it to import", x.it.Name, x.p.ID)}
			}
			if x.four {
				res.Status = "approval"
				requests = append(requests, x)
				results = append(results, res)
				continue
			}
			it, note := x.it, policyNote(x.p.ID, x.p.Version)
			if err := writeItem(ctx, tx, actor, note, &it, false); err != nil {
				return err
			}
			if err := setUpstream(ctx, tx, "library_items", it.ID, &upstreamRef{x.p.ID, x.p.Version}, it.Payload); err != nil {
				return err
			}
			if req.Shared { // versions record the flag (setShared)
				if _, err := tx.Exec(ctx, `UPDATE library_items SET shared=true WHERE id=$1`, it.ID); err != nil {
					return err
				}
				if err := recordItemVersion(ctx, tx, it.ID, actor, "shared", false); err != nil {
					return err
				}
			}
			if err := audit(actx, tx, actor, "library.save", it.Name, itemDetail(it, note)); err != nil {
				return err
			}
			ids[x.p.ID] = it.ID
			res.Status, res.LocalID = "created", it.ID
			results = append(results, res)
		}
		bps, err := upstreamRows(ctx, tx, "blueprints")
		if err != nil {
			return err
		}
		for _, k := range packs {
			res := policyImportResult{Kind: "pack", ID: k.ID, Name: k.Name["en"]}
			if r, ok := bps[k.ID]; ok {
				res.Status, res.LocalID = "exists", r.id
				results = append(results, res)
				continue
			}
			packIDs := map[string]int64{}
			for _, id := range k.Policies {
				if n, ok := ids[id]; ok {
					packIDs[id] = n
				}
			}
			if len(packIDs) < len(k.Policies) {
				res.Status = "waiting"
				results = append(results, res)
				continue
			}
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM blueprints WHERE tenant_id=$1 AND name=$2)`, owner, k.ID).Scan(&taken); err != nil {
				return err
			}
			if taken || k.ID == "default" {
				return &userError{http.StatusConflict, fmt.Sprintf("a blueprint named %q already exists (pack %s); rename it to import", k.ID, k.ID)}
			}
			bp, err := packBlueprint(k, packIDs)
			if err != nil {
				return err
			}
			note := policyNote(k.ID, k.Version)
			if err := writeBlueprint(ctx, tx, actor, note, &bp, false); err != nil {
				return err
			}
			tree, _ := json.Marshal(bp.Tree)
			if err := setUpstream(ctx, tx, "blueprints", bp.ID, &upstreamRef{k.ID, k.Version}, tree); err != nil {
				return err
			}
			if req.Shared {
				if _, err := tx.Exec(ctx, `UPDATE blueprints SET shared=true WHERE id=$1`, bp.ID); err != nil {
					return err
				}
				if err := recordBlueprintVersion(ctx, tx, bp.ID, actor, "shared", false); err != nil {
					return err
				}
			}
			if err := audit(actx, tx, actor, "blueprint.save", bp.Name, note+": "+string(tree)); err != nil {
				return err
			}
			res.Status, res.LocalID = "created", bp.ID
			results = append(results, res)
		}
		var done []string
		for _, r := range results {
			done = append(done, r.Kind+" "+r.ID+"="+r.Status)
		}
		return audit(actx, tx, actor, "policy.import", "bundle "+strconv.Itoa(b.Version),
			fmt.Sprintf("bundle=%d shared=%v %s", b.Version, req.Shared, strings.Join(done, " ")))
	})
	if err != nil {
		return 0, nil, err
	}
	for _, x := range requests { // four eyes: requests, signed and written when approved
		err := s.requestItemApproval(ctx, actor, "library.save", policyNote(x.p.ID, x.p.Version), x.it, false, &upstreamRef{x.p.ID, x.p.Version})
		id, ok := pendingApproval(err)
		if !ok {
			return b.Version, results, err
		}
		for i := range results {
			if results[i].Kind == "policy" && results[i].ID == x.p.ID {
				results[i].ApprovalID = id
			}
		}
	}
	return b.Version, results, nil
}

// packBlueprint is the blueprint of a pack over the library item IDs of
// its policies, validated like a save.
func packBlueprint(k api.BundlePack, ids map[string]int64) (blueprintRec, error) {
	tree, err := api.PackTree(k.Tree, ids)
	if err == nil {
		err = api.ValidateTree(tree, func(id int64) bool {
			return slices.ContainsFunc(k.Policies, func(p string) bool { return ids[p] == id })
		})
	}
	if err != nil {
		return blueprintRec{}, invalid("tree", fmt.Errorf("pack %s: %w", k.ID, err))
	}
	desc := k.Name["en"]
	if d := k.Description["en"]; d != "" {
		desc += ": " + d
	}
	return blueprintRec{Name: k.ID, Desc: truncate(desc, 1000), Tree: tree}, nil
}

func (s *Server) apiPolicyImport(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var req policyImportReq
	if !decodeJSON(w, r, &req) {
		return
	}
	version, results, err := s.importPolicies(r.Context(), c.actor(), req)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"bundle": version, "results": results})
}

// ---- updates ----

// policyChange is a linked row with what the latest bundle has for it.
type policyChange struct {
	kind            string // items | blueprints
	upstreamID      string
	importedVersion int
	forked          bool
	newVersion      int
	oldDoc, newDoc  string
	item            api.LibraryItem // items: the new item, local name kept
	bp              blueprintRec    // blueprints: the new blueprint, local name and parent kept
}

// policyChangeFor compares row id of the caller's tenant (kind items or
// blueprints) with its entry in the latest bundle.
func (s *Server) policyChangeFor(ctx context.Context, kind string, id int64) (policyChange, error) {
	ch := policyChange{kind: kind}
	table := "library_items"
	if kind == "blueprints" {
		table = "blueprints"
	}
	if err := tenantGuard(ctx, s.db, table, id); err != nil {
		return ch, err
	}
	b, meta, err := s.latestPolicyBundle(ctx)
	if err != nil {
		return ch, err
	}
	notLinked := &userError{http.StatusNotFound, "not imported from the policy library"}
	var hash string
	if kind == "items" {
		var cur api.LibraryItem
		var raw []byte
		err = s.db.QueryRow(ctx, `SELECT name, type, description, payload, coalesce(upstream_id, ''), coalesce(upstream_version, 0), coalesce(upstream_hash, '')
			FROM library_items WHERE id=$1`, id).Scan(&cur.Name, &cur.Type, &cur.Description, &raw, &ch.upstreamID, &ch.importedVersion, &hash)
		cur.ID, cur.Payload = id, raw
		if err != nil {
			return ch, notFoundOr(err)
		}
		if ch.upstreamID == "" {
			return ch, notLinked
		}
		ch.forked = contentHash(raw) != hash
		i := -1
		if meta != nil {
			i = slices.IndexFunc(b.Policies, func(p api.BundlePolicy) bool { return p.ID == ch.upstreamID })
		}
		if i < 0 {
			return ch, &userError{http.StatusNotFound, "the policy is no longer in the library"}
		}
		p := b.Policies[i]
		if api.TooNew(p.MinServer, Version) {
			return ch, &userError{http.StatusConflict, "this version needs a newer server (" + p.MinServer + ")"}
		}
		ch.newVersion = p.Version
		ch.item = api.LibraryItem{ID: id, Name: cur.Name, Type: p.Type, Description: p.Description["en"], Payload: p.Payload}
		ch.oldDoc, ch.newDoc = itemDoc(cur), itemDoc(ch.item)
		return ch, nil
	}
	cur, err := scanBlueprint(s.db.QueryRow(ctx, `SELECT `+blueprintCols+` FROM blueprints WHERE id=$1`, id))
	if err != nil {
		return ch, notFoundOr(err)
	}
	var raw []byte
	if err := s.db.QueryRow(ctx, `SELECT tree, coalesce(upstream_id, ''), coalesce(upstream_version, 0), coalesce(upstream_hash, '') FROM blueprints WHERE id=$1`, id).
		Scan(&raw, &ch.upstreamID, &ch.importedVersion, &hash); err != nil {
		return ch, err
	}
	if ch.upstreamID == "" {
		return ch, notLinked
	}
	ch.forked = contentHash(raw) != hash
	i := -1
	if meta != nil {
		i = slices.IndexFunc(b.Packs, func(k api.BundlePack) bool { return k.ID == ch.upstreamID })
	}
	if i < 0 {
		return ch, &userError{http.StatusNotFound, "the pack is no longer in the library"}
	}
	k := b.Packs[i]
	if api.TooNew(k.MinServer, Version) {
		return ch, &userError{http.StatusConflict, "this version needs a newer server (" + k.MinServer + ")"}
	}
	// the pack's policies as imported into this blueprint's tenant (or shared)
	tctx := ctx
	if ctxTenant(ctx) == 0 {
		var t int64
		if err := s.db.QueryRow(ctx, `SELECT tenant_id FROM blueprints WHERE id=$1`, id).Scan(&t); err != nil {
			return ch, err
		}
		tctx = withTenant(ctx, t)
	}
	rows, err := upstreamRows(tctx, s.db, "library_items")
	if err != nil {
		return ch, err
	}
	ids := map[string]int64{}
	var missing []string
	for _, p := range k.Policies {
		if r, ok := rows[p]; ok {
			ids[p] = r.id
		} else {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return ch, &userError{http.StatusConflict, "import these policies of the pack first: " + strings.Join(missing, ", ")}
	}
	nb, err := packBlueprint(k, ids)
	if err != nil {
		return ch, err
	}
	nb.ID, nb.Name, nb.Parent = id, cur.Name, cur.Parent
	ch.newVersion, ch.bp = k.Version, nb
	names := map[int64]string{}
	if cur.Parent != nil {
		var n string
		if s.db.QueryRow(ctx, `SELECT name FROM blueprints WHERE id=$1`, *cur.Parent).Scan(&n) == nil {
			names[*cur.Parent] = n
		}
	}
	ch.oldDoc, ch.newDoc = blueprintDoc(cur, names), blueprintDoc(nb, names)
	return ch, nil
}

func notFoundOr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return &userError{http.StatusNotFound, "not found"}
	}
	return err
}

func policyKind(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/api/v1/policy-library/blueprints/") {
		return "blueprints"
	}
	return "items"
}

func (s *Server) apiPolicyDiff(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	ch, err := s.policyChangeFor(r.Context(), policyKind(r), id)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	diff := []apiDiffLine{}
	for _, d := range lineDiff(ch.oldDoc, ch.newDoc) {
		diff = append(diff, apiDiffLine(d))
	}
	writeJSON(w, map[string]any{"local_id": id, "upstream_id": ch.upstreamID, "imported_version": ch.importedVersion,
		"upstream_version": ch.newVersion, "forked": ch.forked, "update_available": ch.newVersion > ch.importedVersion, "diff": diff})
}

// apiPolicyUpdate replaces a linked row with the latest library version
// through the normal save path; a forked row only with confirm_forked.
func (s *Server) apiPolicyUpdate(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req struct {
		ConfirmForked bool `json:"confirm_forked"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx, actor := r.Context(), c.actor()
	ch, err := s.policyChangeFor(ctx, policyKind(r), id)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	switch {
	case ch.forked && !req.ConfirmForked:
		problem(w, http.StatusConflict, "changed locally since the import (forked): confirm_forked overwrites the local changes")
		return
	case !ch.forked && ch.newVersion <= ch.importedVersion:
		problem(w, http.StatusConflict, fmt.Sprintf("already at library version %d", ch.importedVersion))
		return
	}
	up := &upstreamRef{ch.upstreamID, ch.newVersion}
	note := policyNote(ch.upstreamID, ch.newVersion)
	detail := fmt.Sprintf("%s %s v%d -> v%d forked=%v", ch.kind, ch.upstreamID, ch.importedVersion, ch.newVersion, ch.forked)
	var approval int64
	if ch.kind == "items" {
		err = s.storeItem(ctx, actor, "library.save", note, &ch.item, false, up)
		if a, ok := pendingApproval(err); ok {
			approval, err = a, nil
			detail += fmt.Sprintf(" approval=#%d", a)
		}
	} else if err = s.validateBlueprint(ctx, ch.bp); err == nil {
		tree, _ := json.Marshal(ch.bp.Tree)
		err = s.auditRow(ctx, actor, "blueprint.save", ch.bp.Name, note+": "+string(tree), func(tx pgx.Tx) (int64, error) {
			if err := writeBlueprint(ctx, tx, actor, note, &ch.bp, false); err != nil {
				return 0, err
			}
			if err := setUpstream(ctx, tx, "blueprints", ch.bp.ID, up, tree); err != nil {
				return 0, err
			}
			return rowTenant(ctx, tx, "blueprints", ch.bp.ID)
		})
	}
	if err != nil {
		s.apiFail(w, err)
		return
	}
	if err := s.auditRow(ctx, actor, "policy.update", strconv.FormatInt(id, 10), detail, func(tx pgx.Tx) (int64, error) {
		return rowTenant(ctx, tx, map[string]string{"items": "library_items", "blueprints": "blueprints"}[ch.kind], id)
	}); err != nil {
		s.apiFail(w, err)
		return
	}
	status := "updated"
	if approval != 0 {
		status = "approval"
	}
	writeJSON(w, map[string]any{"status": status, "local_id": id, "version": ch.newVersion, "approval_id": approval})
}
