package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/maltekiefer/limdm/internal/api"
)

// Agent updates. The server fetches releases from LIMDM_RELEASE_REPO on
// GitHub, verifies every agent package against the release's SHA256SUMS and
// keeps them in LIMDM_RELEASE_DIR. Every fetched release that is not blocked
// is available at once: each device gets the newest one at its own fixed
// offset within rolloutWindow after the release was fetched (rolloutOffset),
// or at once when an admin requests the update. The agent installs the
// package itself and rolls back to the previous binary when the new one does
// not check in (see internal/agent/update.go); after rollbackLimit rollbacks
// a version is blocked automatically and the next release supersedes it.
// The old settings row "agent_updates" (auto, delay, pilot tag, spread) is
// no longer read.

const rollbackLimit = 3

// updateVoterAge is how long before a release a device must have enrolled
// for its failure report to count toward blocking the release.
const updateVoterAge = "7 days"

// rolloutWindow spreads a new release over the fleet, so it does not reach
// every device in the same minute (downloads, check ins with results, audit
// entries).
// ponytail: fixed window, make it configurable only if a fleet needs it.
const rolloutWindow = 6 * time.Hour

// rolloutOffset is the fixed point of a device within the rollout window of
// a version: the same device gets the same offset at every check in, and the
// devices are spread evenly over the window.
func rolloutOffset(deviceID, version string, spread time.Duration) time.Duration {
	if spread <= 0 {
		return 0
	}
	h := fnv.New64a()
	h.Write([]byte(deviceID + "\x00" + version))
	return time.Duration(h.Sum64() % uint64(spread)) //nolint:gosec // spread is positive
}

type agentRelease struct {
	Version       string
	PublishedAt   time.Time
	FetchedAt     time.Time
	Sums, SumsSig string
	Blocked       bool
	BlockedReason string
}

const agentReleaseCols = `version, published_at, fetched_at, sums, sums_sig, blocked, blocked_reason`

type querier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// dueUpdate decides which agent version a device running "running" should
// install now, without changing anything: the version an admin picked for
// it, otherwise the newest available version once the device's offset in
// the rollout window has passed (at once when an admin requested the
// update). A version that already failed on this device is not offered
// again unless an admin requests it. clearTarget reports a request that
// is done: the picked version is running, or nothing newer exists.
func (s *Server) dueUpdate(ctx context.Context, q querier, deviceID, running string) (rel *agentRelease, clearTarget bool, err error) {
	rels, err := s.rollout(ctx, q)
	if err != nil {
		return nil, false, err
	}
	var requested bool
	var target, state, lastVersion string
	if err := q.QueryRow(ctx, `SELECT update_requested, update_target, update_state, update_version FROM devices WHERE id=$1`, deviceID).
		Scan(&requested, &target, &state, &lastVersion); err != nil {
		return nil, false, err
	}
	if requested && target != "" {
		// agents never downgrade, so an older pick is dropped instead of
		// being offered (and making the device poll) forever
		if target == running || !api.NewerVersion(target, running) {
			return nil, true, nil
		}
		var r agentRelease
		err := q.QueryRow(ctx, `SELECT `+agentReleaseCols+` FROM agent_releases WHERE version=$1 AND NOT blocked AND sums_sig <> ''`, target).
			Scan(&r.Version, &r.PublishedAt, &r.FetchedAt, &r.Sums, &r.SumsSig, &r.Blocked, &r.BlockedReason)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			// blocked or gone meanwhile: the pick is dropped and the newest
			// release is offered, or the device would never update again
			requested, clearTarget = false, true
		case err != nil:
			return nil, false, err
		default:
			return &r, false, nil
		}
	}
	for _, r := range rels {
		due := requested || time.Since(r.FetchedAt) >= rolloutOffset(deviceID, r.Version, rolloutWindow)
		failedHere := !requested && r.Version == lastVersion && (state == "failed" || state == "rolled_back")
		if !due || failedHere || !api.NewerVersion(r.Version, running) {
			continue
		}
		return &r, clearTarget, nil
	}
	// requested, but nothing newer: the request ends here instead of
	// waiting for the next release, which would skip its rollout window
	return nil, clearTarget || requested, nil
}

// rolloutCache is the unblocked releases, newest first, as the poll of
// every device needs them (rollout).
type rolloutCache struct {
	at   time.Time
	rels []agentRelease
}

// rollout loads the unblocked releases with a signature, newest first:
// agents and install.sh refuse a release without one.
// Reads through the pool (the minute poll of every device) share a copy for
// up to 30 seconds; changes on this instance drop it at once (forgetRollout),
// those of other instances arrive within that time. Reads inside a
// transaction (the check in) always read fresh.
func (s *Server) rollout(ctx context.Context, q querier) ([]agentRelease, error) {
	_, pooled := q.(*pgxpool.Pool)
	if c := s.rolloutC.Load(); pooled && c != nil && time.Since(c.at) < 30*time.Second {
		return c.rels, nil
	}
	rows, err := q.Query(ctx, `SELECT `+agentReleaseCols+` FROM agent_releases WHERE NOT blocked AND sums_sig <> ''`)
	if err != nil {
		return nil, err
	}
	rels, err := pgx.CollectRows(rows, pgx.RowToStructByPos[agentRelease])
	if err != nil {
		return nil, err
	}
	slices.SortFunc(rels, func(a, b agentRelease) int { return api.CompareVersions(b.Version, a.Version) })
	if pooled {
		s.rolloutC.Store(&rolloutCache{time.Now(), rels})
	}
	return rels, nil
}

// forgetRollout drops the cached rollout after a change of releases.
func (s *Server) forgetRollout() { s.rolloutC.Store(nil) }

// offerUpdate hands the due version to the device in this check in.
func (s *Server) offerUpdate(ctx context.Context, tx pgx.Tx, deviceID, running string) (*api.AgentUpdate, error) {
	r, clearTarget, err := s.dueUpdate(ctx, tx, deviceID, running)
	if err != nil {
		return nil, err
	}
	if clearTarget {
		if _, err := tx.Exec(ctx, `UPDATE devices SET update_requested=false, update_target='' WHERE id=$1`, deviceID); err != nil {
			return nil, err
		}
	}
	if r == nil {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET update_state='offered', update_version=$2, update_at=now() WHERE id=$1
		AND (update_state <> 'offered' OR update_version <> $2)`, deviceID, r.Version); err != nil {
		return nil, err
	}
	return &api.AgentUpdate{Version: r.Version, Sums: r.Sums, SumsSig: r.SumsSig}, nil
}

// recordUpdateResult stores what the agent reports and blocks a version that
// keeps rolling back.
func (s *Server) recordUpdateResult(ctx context.Context, tx pgx.Tx, deviceID string, res *api.UpdateResult) error {
	if res == nil || !api.PackageRe.MatchString(api.PackageName(res.To, "amd64", "deb")) {
		return nil
	}
	// agents before 0.17 report a download refused for load (503) as a failed
	// update; it says nothing about the version and must not block it
	if !res.OK && !res.RolledBack && strings.Contains(res.Detail, "503 Service Unavailable") {
		return nil
	}
	state := "failed"
	switch {
	case res.OK:
		state = "ok"
	case res.RolledBack:
		state = "rolled_back"
	case downloadFailure(res.Detail):
		state = "download failed" // slow link, missing package: says nothing about the version
	case installIncomplete(res.Detail):
		state = "install incomplete" // package manager lock, a dependency missing here: retried, never counted
	}
	// only the version offered to this device counts; a report of another
	// one changes nothing but the audit log
	// requested: an admin sent this device the update (update now, a picked
	// version, or one picked before that failed here)
	var offered, requested bool
	if err := tx.QueryRow(ctx, `SELECT (update_state='offered' AND update_version=$2) OR update_target=$2, update_requested OR update_target=$2
		FROM devices WHERE id=$1 AND NOT retired`, deviceID, res.To).Scan(&offered, &requested); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !offered {
		state += " (not offered)"
	}
	if err := audit(ctx, tx, "device:"+deviceID, "agent.update", deviceID, fmt.Sprintf("%s -> %s: %s %s", truncate(res.From, 32), truncate(res.To, 32), state, truncate(res.Detail, 500))); err != nil {
		return err
	}
	if !offered || state == "download failed" || state == "install incomplete" {
		return nil
	}
	// a failure of a requested update keeps the version in update_target:
	// it marks the device as one that does not vote on the release below
	// (update_requested is cleared, so the version is not offered again)
	if _, err := tx.Exec(ctx, `UPDATE devices SET update_state=$2, update_version=$3, update_at=now(), update_requested=false,
		update_target=CASE WHEN $4 AND $2 <> 'ok' THEN $3 ELSE '' END WHERE id=$1`,
		deviceID, state, truncate(res.To, 32), requested); err != nil {
		return err
	}
	if state == "ok" {
		return nil
	}
	// failures of devices still in use; the threshold grows with the
	// devices that got it. Only devices enrolled well before the release
	// count: the reports are the devices' word, and a few enrollments made
	// for it (a leaked enrollment token) must not block a release fleet wide.
	// Devices an admin sent the version to do not count either: a request
	// is no rollout. With tenants, failures of one tenant's devices (whose
	// admins have root on them) must not block the release for everybody:
	// at least two tenants must report failures.
	// The others still roll back on their own and notify the admins.
	// ponytail: attackers with old enrollments in two tenants can still block; corroborate with watchdog events if that is seen.
	var n, tried, tenants int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE update_state IN ('rolled_back','failed')), count(*),
		count(DISTINCT tenant_id) FILTER (WHERE update_state IN ('rolled_back','failed'))
		FROM devices WHERE update_version=$1 AND update_state <> '' AND NOT retired AND update_target <> $1
		AND enrolled_at < (SELECT fetched_at FROM agent_releases WHERE version=$1) - $2::interval`,
		res.To, updateVoterAge).Scan(&n, &tried, &tenants); err != nil {
		return err
	}
	if n < max(rollbackLimit, tried/20) || s.cfg.MultiTenant && tenants < 2 {
		return nil
	}
	s.forgetRollout()
	tag, err := tx.Exec(ctx, `UPDATE agent_releases SET blocked=true, blocked_reason=$2 WHERE version=$1 AND NOT blocked`,
		res.To, fmt.Sprintf("%d devices failed or rolled back", n))
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return audit(ctx, tx, "system", "agent_release.block", res.To, fmt.Sprintf("blocked automatically after %d failed updates", n))
}

// downloadFailure reports an update that failed before the install: the
// agent names the download ("download <file>: ..."), agents before 0.27
// left transport errors of the HTTP client unprefixed ("Get \"...\": ...").
func downloadFailure(detail string) bool {
	return strings.HasPrefix(detail, "download ") || strings.HasPrefix(detail, `Get "`)
}

// installIncomplete reports a package install that never replaced the
// binary (packaging/limdm-watchdog.sh, internal/agent/update.go): a local
// fault of the device, not of the release. Agents outside systemd append
// the last lines of the install's output after a colon.
func installIncomplete(detail string) bool {
	for _, d := range []string{"package installation did not complete", "the package install did not complete"} {
		if rest, ok := strings.CutPrefix(detail, d); ok && (rest == "" || strings.HasPrefix(rest, ": ")) {
			return true
		}
	}
	return false
}

// agentPackage serves a package of an unblocked release to devices (mTLS).
// downloadWait is how long a package download waits for a free slot.
var downloadWait = 20 * time.Second

func (s *Server) agentPackage(w http.ResponseWriter, r *http.Request) {
	version, file := r.PathValue("version"), r.PathValue("file")
	m := api.PackageRe.FindStringSubmatch(file)
	if m == nil || m[1] != version {
		http.NotFound(w, r)
		return
	}
	var sums string
	err := s.db.QueryRow(r.Context(), `SELECT sums FROM agent_releases WHERE version=$1 AND NOT blocked`, version).Scan(&sums)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := api.SumsEntry(sums, file); err != nil {
		http.NotFound(w, r)
		return
	}
	release, ok := s.downloadSlot(w, r)
	if !ok {
		return
	}
	defer release()
	// a slow link outlasts the server's write timeout: as long as the agent waits
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, filepath.Join(s.cfg.ReleaseDir, version, file))
}

// downloadSlot bounds the agent and artifact downloads at once: the rest
// waits a little, then is asked to come back (the agent honors Retry-After
// and retries later). Without ok the answer is written.
func (s *Server) downloadSlot(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	sem := s.downloads.get()
	if sem == nil {
		return func() {}, true
	}
	t := time.NewTimer(downloadWait)
	defer t.Stop()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	case <-t.C:
		retryLater(w, 60+mrand.IntN(240), "too many agent package downloads, retry later") //nolint:gosec // jitter, not a secret
		return nil, false
	case <-r.Context().Done():
		return nil, false
	}
}

// ---- fetching releases ----

type ghRelease struct {
	Tag         string    `json:"tag_name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
		Size int64  `json:"size"`
	} `json:"assets"`
}

var releaseClient = &http.Client{Timeout: 5 * time.Minute}

// releaseLoop looks for new releases at start and every hour: one GitHub
// API request, well below its limit of 60 an hour per address.
func (s *Server) releaseLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if n, err := s.fetchReleases(ctx); err != nil {
			s.log.Error("agent releases", "err", err)
		} else if n > 0 {
			s.log.Info("agent releases fetched", "new", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// fetchReleases downloads agent packages of new releases and verifies them
// against the release checksums. It returns the number of new versions.
func (s *Server) fetchReleases(ctx context.Context) (int, error) {
	if !repoNameRe.MatchString(s.cfg.ReleaseRepo) {
		return 0, nil
	}
	// off means no hold at all: a release fetched before its signature was
	// uploaded is stored with an empty sums_sig, offered to no device and
	// listed as unsigned until addReleaseSignature adds it at a later run
	var hold time.Duration
	if set := s.settings(); set.AgentReleaseHold {
		hold = time.Duration(set.AgentReleaseHoldMinutes) * time.Minute
	}
	var rels []ghRelease
	if err := getJSON(ctx, "https://api.github.com/repos/"+s.cfg.ReleaseRepo+"/releases?per_page=5", &rels); err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, rel := range rels {
		version := strings.TrimPrefix(rel.Tag, "v")
		if rel.Draft || rel.Prerelease || !api.PackageRe.MatchString(api.PackageName(version, "amd64", "deb")) {
			continue
		}
		if time.Since(rel.PublishedAt) < hold {
			continue // not shown nor offered before the hold ends
		}
		var sig *string
		if err := s.db.QueryRow(ctx, `SELECT sums_sig FROM agent_releases WHERE version=$1`, version).Scan(&sig); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return n, err
		}
		// imported by another instance but not here yet, or only in part:
		// every instance keeps its own copy of all packages it serves, the
		// marker is written once all of them are in place
		_, statErr := os.Stat(filepath.Join(s.cfg.ReleaseDir, version, releaseComplete))
		if sig != nil && statErr == nil {
			if *sig == "" { // fetched before the signature was uploaded
				if err := s.addReleaseSignature(ctx, version, rel); err != nil {
					s.log.Warn("release signature", "version", version, "err", err)
				}
			}
			continue
		}
		// one broken release must not keep the older ones out
		if err := s.fetchRelease(ctx, version, rel); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", version, err))
			continue
		}
		n++
	}
	// releases recorded but missing here (a restore onto a new host, an
	// instance added later) and older than the five listed: fetched by
	// tag, a few per run to stay within the GitHub request limit
	listed := map[string]bool{}
	for _, rel := range rels {
		listed[strings.TrimPrefix(rel.Tag, "v")] = true
	}
	rows, err := s.db.Query(ctx, `SELECT version FROM agent_releases ORDER BY published_at DESC`)
	if err != nil {
		return n, errors.Join(append(errs, err)...)
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return n, errors.Join(append(errs, err)...)
	}
	tries := 0
	for _, version := range versions {
		if _, err := os.Stat(filepath.Join(s.cfg.ReleaseDir, version, releaseComplete)); listed[version] || err == nil {
			continue
		}
		if tries++; tries > missingReleasesPerRun {
			break
		}
		var rel ghRelease
		if err := getJSON(ctx, "https://api.github.com/repos/"+s.cfg.ReleaseRepo+"/releases/tags/v"+version, &rel); err != nil {
			s.log.Warn("recorded agent release not fetched again", "version", version, "err", err)
			continue
		}
		if err := s.fetchRelease(ctx, version, rel); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", version, err))
		}
	}
	return n, errors.Join(errs...)
}

// missingReleasesPerRun bounds the extra GitHub requests of one run.
// ponytail: newest first, so releases gone from GitHub keep using the
// tries; skip versions that failed before if that ever matters.
const missingReleasesPerRun = 3

// addReleaseSignature stores the SHA256SUMS signature of a release that was
// imported without one.
func (s *Server) addReleaseSignature(ctx context.Context, version string, rel ghRelease) error {
	name := "limdm_" + version + "_SHA256SUMS.sig"
	for _, a := range rel.Assets {
		if a.Name == name {
			sig, err := getBytes(ctx, a.URL, 4<<10)
			if err != nil {
				return err
			}
			var sums string
			if err := s.db.QueryRow(ctx, `SELECT sums FROM agent_releases WHERE version=$1`, version).Scan(&sums); err != nil {
				return err
			}
			_, err = s.db.Exec(ctx, `UPDATE agent_releases SET sums_sig=$2 WHERE version=$1 AND sums_sig=''`, version, s.releaseSig(sums, sig))
			return err
		}
	}
	return nil
}

// releaseSig is the signature of a release's sums when it verifies with the
// server's release key, otherwise empty: such a release is not rolled out
// and addReleaseSignature tries again at the next run. Without a configured
// key the signature is kept as it is (the agents check it).
func (s *Server) releaseSig(sums string, sig []byte) string {
	v := strings.TrimSpace(string(sig))
	pub, err := hex.DecodeString(s.cfg.ReleaseKey)
	if err == nil && len(pub) == ed25519.PublicKeySize && api.VerifySums(ed25519.PublicKey(pub), sums, v) != nil {
		return ""
	}
	return v
}

// releaseComplete marks a release directory with every package in place.
const releaseComplete = ".complete"

func (s *Server) fetchRelease(ctx context.Context, version string, rel ghRelease) error {
	assets := map[string]string{}
	for _, a := range rel.Assets {
		assets[a.Name] = a.URL
	}
	sumsName := "limdm_" + version + "_SHA256SUMS"
	// a release recorded before (restored, or imported by another
	// instance): its packages are checked against the recorded, signed
	// sums, not against sums the release may carry now
	var recorded string
	if err := s.db.QueryRow(ctx, `SELECT sums FROM agent_releases WHERE version=$1`, version).Scan(&recorded); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	sums := []byte(recorded)
	var err error
	if recorded == "" {
		if sums, err = getBytes(ctx, assets[sumsName], 1<<20); err != nil {
			return fmt.Errorf("%s: %w", sumsName, err)
		}
	}
	var sig []byte
	if u := assets[sumsName+".sig"]; u != "" && recorded == "" {
		if sig, err = getBytes(ctx, u, 4<<10); err != nil {
			return err
		}
	}
	dir := filepath.Join(s.cfg.ReleaseDir, version)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	found := 0
	for name, u := range assets {
		if m := api.PackageRe.FindStringSubmatch(name); m == nil || m[1] != version {
			continue
		}
		want, err := api.SumsEntry(string(sums), name)
		if err != nil {
			return err
		}
		found++
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil && fmt.Sprintf("%x", sha256.Sum256(b)) == want {
			continue // fetched before an earlier attempt failed
		}
		if err := download(ctx, u, filepath.Join(dir, name), want); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if found == 0 {
		return errors.New("release has no agent packages")
	}
	// audited once per installation (another instance may have imported it): the history charts mark it
	if err := s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		tag, err := tx.Exec(ctx, `INSERT INTO agent_releases(version, published_at, sums, sums_sig) VALUES ($1,$2,$3,$4) ON CONFLICT (version) DO NOTHING`,
			version, rel.PublishedAt, string(sums), s.releaseSig(string(sums), sig))
		if err != nil || tag.RowsAffected() == 0 {
			return "", "", "", "", err
		}
		return "system", "agent_release.fetch", version, "", nil
	}); err != nil {
		return err
	}
	// a package the sums list but whose upload is missing: fetched at the
	// next run, the release stays incomplete until then
	if missing := missingPackages(string(sums), version, assets); len(missing) > 0 {
		return fmt.Errorf("packages not uploaded yet: %s", strings.Join(missing, ", "))
	}
	return os.WriteFile(filepath.Join(dir, releaseComplete), nil, 0o600)
}

// missingPackages lists the agent packages of version the sums name but
// the release assets lack.
func missingPackages(sums, version string, assets map[string]string) []string {
	var missing []string
	for _, line := range strings.Split(sums, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		name := strings.TrimPrefix(f[1], "*")
		if m := api.PackageRe.FindStringSubmatch(name); m != nil && m[1] == version && assets[name] == "" {
			missing = append(missing, name)
		}
	}
	return missing
}

func githubRequest(ctx context.Context, u string) (*http.Response, error) {
	if !strings.HasPrefix(u, "https://") {
		return nil, errors.New("asset URL missing or not https")
	}
	// callers pass GitHub release assets (Flathub icons go through flathubGet)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "limdm-server")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := releaseClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return resp, nil
}

func getJSON(ctx context.Context, u string, v any) error {
	b, err := getBytes(ctx, u, 4<<20)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func getBytes(ctx context.Context, u string, limit int64) ([]byte, error) {
	resp, err := githubRequest(ctx, u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// download writes u to path when its SHA-256 matches; nothing is kept otherwise.
func download(ctx context.Context, u, path, wantHex string) error {
	resp, err := githubRequest(ctx, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dl-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, 200<<20)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantHex {
		return fmt.Errorf("checksum mismatch: %s", got)
	}
	return os.Rename(tmp.Name(), path)
}

// ---- console ----

type releaseView struct {
	agentRelease
	Devices, Failed int
}

// outdatedDevice is a device behind the newest available agent version.
type outdatedDevice struct {
	ID, Hostname, Version string
	LastSeen              *time.Time
}

// agentsView is what the agents page shows; the admin API serves it too.
type agentsView struct {
	Releases []releaseView // newest first
	Fleet    []versionCount
	Latest   string
	Outdated []outdatedDevice
}

// agentsOverview reads the releases with their spread and the devices
// behind the newest available version.
func (s *Server) agentsOverview(ctx context.Context) (agentsView, error) {
	var v agentsView
	rows, err := s.db.Query(ctx, `SELECT `+agentReleaseCols+`,
		(SELECT count(*) FROM devices d WHERE NOT d.retired AND split_part(d.agent_version, '-', 1) = r.version),
		(SELECT count(*) FROM devices d WHERE d.update_version = r.version AND d.update_state IN ('rolled_back','failed'))
		FROM agent_releases r`)
	if err != nil {
		return v, err
	}
	v.Releases, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (releaseView, error) {
		var v releaseView
		return v, row.Scan(&v.Version, &v.PublishedAt, &v.FetchedAt, &v.Sums, &v.SumsSig, &v.Blocked, &v.BlockedReason, &v.Devices, &v.Failed)
	})
	if err != nil {
		return v, err
	}
	slices.SortFunc(v.Releases, func(a, b releaseView) int { return api.CompareVersions(b.Version, a.Version) })
	rows, err = s.db.Query(ctx, `SELECT agent_version, count(*) FROM devices WHERE NOT retired GROUP BY 1 ORDER BY 2 DESC`)
	if err != nil {
		return v, err
	}
	if v.Fleet, err = pgx.CollectRows(rows, pgx.RowToStructByPos[versionCount]); err != nil {
		return v, err
	}
	// devices behind the newest available version
	for _, rel := range v.Releases {
		if !rel.Blocked {
			v.Latest = rel.Version
			break
		}
	}
	if v.Latest != "" {
		rows, err = s.db.Query(ctx, `SELECT id, hostname, agent_version, last_seen FROM devices WHERE NOT retired ORDER BY hostname`)
		if err != nil {
			return v, err
		}
		all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[outdatedDevice])
		if err != nil {
			return v, err
		}
		for _, d := range all {
			if api.NewerVersion(v.Latest, d.Version) {
				v.Outdated = append(v.Outdated, d)
			}
		}
	}
	return v, nil
}

// versionCount is the number of devices running an agent version.
type versionCount struct {
	Version string
	N       int
}

// splitOlder moves versions below the oldest agent in use, and not running
// anywhere, out of the default list (rels sorted newest first). Without
// devices the three newest stay.
func splitOlder(rels []releaseView, fleet []versionCount) (current, older []releaseView) {
	oldest := ""
	for _, v := range fleet {
		if v.Version != "" && (oldest == "" || api.NewerVersion(oldest, v.Version)) {
			oldest = v.Version
		}
	}
	for i, r := range rels {
		old := r.Devices == 0 && r.Failed == 0
		if oldest != "" {
			old = old && api.NewerVersion(oldest, r.Version)
		} else {
			old = old && i >= 3
		}
		if old {
			older = append(older, r)
		} else {
			current = append(current, r)
		}
	}
	return current, older
}

// requestAgentUpdate marks a device for an agent update at its next check
// in, without waiting for its rollout offset: target is an unblocked
// version, or empty for the newest.
// errNotFound when the device is unknown or retired, errDeviceWiped when
// it was wiped.
func (s *Server) requestAgentUpdate(ctx context.Context, actor, id, target string) error {
	var wiped bool
	var running string
	if err := s.db.QueryRow(ctx, `SELECT wiped_at IS NOT NULL, agent_version FROM devices WHERE id=$1`, id).Scan(&wiped, &running); err == nil && wiped {
		return errDeviceWiped
	}
	if target != "" {
		var ok bool
		if err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agent_releases WHERE version=$1 AND NOT blocked)`, target).Scan(&ok); err != nil || !ok {
			return &userError{http.StatusBadRequest, "unknown or blocked version"}
		}
		// agents never downgrade: dueUpdate would drop the pick silently
		if running != "" && !api.NewerVersion(target, running) {
			return &userError{http.StatusBadRequest, "the device already runs this version or a newer one"}
		}
	}
	return s.auditAction(ctx, actor, "agent_update.request", id, target, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET update_requested=true, update_target=$2 WHERE id=$1 AND NOT retired`, id, target)
		if err == nil && tag.RowsAffected() == 0 {
			err = errNotFound
		}
		return err
	})
}

var errNotFound = errors.New("not found")
