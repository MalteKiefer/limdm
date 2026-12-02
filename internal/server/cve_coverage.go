package server

import (
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// cveStale is the age after which imported CVE data no longer counts as
// current: the import runs daily, a week means it keeps failing.
const cveStale = 7 * 24 * time.Hour

// purgeDisabledFeeds drops the data of feeds switched off in the settings.
// Nothing refreshes it any more, and matched as if current it would let the
// devices of that distribution look free of vulnerabilities. Switched on
// again, the feed counts as never imported and loads at once.
// The import writes cve_fixes and its cve_feeds row together, so the small
// cve_feeds table names what there is to drop.
func purgeDisabledFeeds(ctx context.Context, db *pgxpool.Pool, enabled []string) error {
	off, err := collect(ctx, db, pgx.RowTo[string], `SELECT distro FROM cve_feeds WHERE distro <> ALL($1::text[])`, append([]string{}, enabled...))
	if err != nil || len(off) == 0 {
		return err
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM cve_fixes WHERE distro = ANY($1::text[])`, off); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM cve_feeds WHERE distro = ANY($1::text[])`, off)
		return err
	})
}

// noCVESource: the rolling SUSE releases (Tumbleweed, Slowroll, MicroOS
// and its desktops) have neither a CVE feed here nor patches with CVE IDs:
// their updates come by distribution upgrade, so nothing names their CVEs.
// Fedora's advisories carry Bugzilla references only, so dnf updateinfo
// --with-cve never names a CVE there either.
// ponytail: listed as uncovered until a SUSE OVAL or an OSV (SUSE, Fedora) feed is imported.
func noCVESource(osID string) bool {
	switch osID {
	case "opensuse-tumbleweed", "opensuse-slowroll", "opensuse-microos", "opensuse-aeon", "opensuse-kalpa", "fedora":
		return true
	}
	return false
}

// cveUncovered lists (up to 500) the devices in scope whose distribution a
// CVE feed tracks but which have no current data: the feed is switched off,
// never imported, older than cveStale or lacks their release. They show no
// findings without being checked. Devices of other distributions (RHEL
// family dnf, zypper) name CVEs through their pending updates and are not
// listed, except the rolling SUSE releases and Fedora (noCVESource).
func (s *Server) cveUncovered(ctx context.Context, sess session) ([]vulnDeviceRef, error) {
	scope, args := scopeCond(sess, 0)
	type dev struct {
		ID, Hostname, OSID, Version, Like, Base string
	}
	devs, err := collect(ctx, s.db, pgx.RowToStructByPos[dev], `SELECT d.id, d.hostname, `+osReleaseCols+` FROM devices d
		WHERE NOT d.retired AND `+scope+` ORDER BY d.hostname, d.id`, args...)
	if err != nil {
		return nil, err
	}
	type feed struct {
		Distro    string
		FetchedAt *time.Time
	}
	feeds, err := collect(ctx, s.db, pgx.RowToStructByPos[feed], `SELECT distro, fetched_at FROM cve_feeds`)
	if err != nil {
		return nil, err
	}
	enabled := s.settings().CVEFeeds.enabled()
	current := map[string]bool{}
	for _, f := range feeds {
		current[f.Distro] = slices.Contains(enabled, f.Distro) && f.FetchedAt != nil && time.Since(*f.FetchedAt) < cveStale
	}
	hasRelease := map[[2]string]bool{}
	out := []vulnDeviceRef{}
	for _, d := range devs {
		distro, release, _, tracked := cveRelease(d.OSID, d.Version, d.Like, d.Base)
		if !tracked {
			if noCVESource(d.OSID) {
				out = append(out, vulnDeviceRef{ID: d.ID, Hostname: d.Hostname})
				if len(out) >= 500 {
					break
				}
			}
			continue
		}
		key := [2]string{distro, release}
		ok, seen := hasRelease[key]
		if !seen && current[distro] {
			if err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM cve_fixes WHERE distro=$1 AND release=$2)`, distro, release).Scan(&ok); err != nil {
				return nil, err
			}
			hasRelease[key] = ok
		}
		if !ok {
			out = append(out, vulnDeviceRef{ID: d.ID, Hostname: d.Hostname})
			if len(out) >= 500 {
				break
			}
		}
	}
	return out, nil
}
