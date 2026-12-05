package server

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Catalog apps, managed Flatpak remotes and the user list of a device make
// devices act as root (packages, repositories, sudo membership). Like
// library items they are signed with the command key when an admin saves
// them, never when they are delivered: whoever can only write to the
// database cannot have them signed. Delivery checks the signature, and the
// agent checks it again with its pinned key (api.CheckinResponse.SignedData).

// signData signs msg with the command key; "" without a key.
func signData(msg []byte) string {
	if itemKey == nil {
		return ""
	}
	sig, err := signEd25519(itemKey, msg)
	if err != nil {
		slog.Error("signing data", "err", err) // unsigned: withheld from devices
		return ""
	}
	return hex.EncodeToString(sig)
}

// dataSigOK checks a signature against the command key and, while a
// rotation runs, the previous one.
func dataSigOK(msg []byte, sig string) bool {
	if itemKey == nil {
		return true // no key (tools without the CA directory)
	}
	return api.VerifySigned(itemKey.Public().(ed25519.PublicKey), msg, sig) ||
		(itemPrevKey != nil && api.VerifySigned(itemPrevKey, msg, sig))
}

// seqNow is the next sequence number of a signed entry (api.SignedSeq):
// the database clock in microseconds, so numbers keep growing after a
// restore from a backup, and at least one above the entry's last.
const seqNow = `(extract(epoch from clock_timestamp()) * 1000000)::bigint`

// signCatalogApp signs the entries of an app as the app reads back from the
// database, inside the transaction of the admin action that wrote it, with
// the app's next sequence number (api.SignedSeq): each entry with its mode,
// all with the same seq, so the entry that wins on a device can change
// between catalogs without the seq going down.
func (s *Server) signCatalogApp(ctx context.Context, tx pgx.Tx, slug string) error {
	if _, err := tx.Exec(ctx, `UPDATE catalog_apps SET seq=greatest(seq + 1, `+seqNow+`) WHERE slug=$1`, slug); err != nil {
		return err
	}
	apps, err := s.catalogApps(ctx, tx, `WHERE slug=$1`, slug)
	if err != nil || len(apps) == 0 {
		return err
	}
	// the app on its own, the anchor while it has no entries (appIntact)
	a := apps[0].CatalogApp
	a.Mode = ""
	if _, err := tx.Exec(ctx, `UPDATE catalog_apps SET app_signature=$2 WHERE slug=$1`, slug, signData(api.CatalogAppSigned(a))); err != nil {
		return err
	}
	entries, err := appEntries(ctx, tx, slug)
	if err != nil {
		return err
	}
	for _, e := range entries {
		a := apps[0].CatalogApp
		a.Mode = e.mode
		if _, err := tx.Exec(ctx, `UPDATE catalog_entries SET signature=$3 WHERE catalog_id=$1 AND app=$2`, e.catalog, slug, signData(api.CatalogAppSigned(a))); err != nil {
			return err
		}
	}
	return nil
}

// SignCatalogApps signs apps and their entries as a save in the console
// does (signCatalogApp), for the end to end seed (scripts/e2eseed), which
// writes them into the test database.
func (s *Server) SignCatalogApps(ctx context.Context, slugs ...string) error {
	apps := map[string]bool{}
	for _, a := range slugs {
		apps[a] = true
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// a slug that is not in the database would sign nothing
		for a := range apps {
			var ok bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_apps WHERE slug=$1)`, a).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("catalog app %q not found", a)
			}
		}
		return s.signApps(ctx, tx, apps)
	})
}

type appEntry struct {
	catalog   int64
	mode, sig string
}

func appEntries(ctx context.Context, q querier, slug string) ([]appEntry, error) {
	rows, err := q.Query(ctx, `SELECT catalog_id, mode, signature FROM catalog_entries WHERE app=$1 ORDER BY catalog_id`, slug)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (appEntry, error) {
		var e appEntry
		return e, row.Scan(&e.catalog, &e.mode, &e.sig)
	})
}

// errChangedOutside refuses a partial change of a row whose signature does
// not verify: signing it would sign what someone wrote into the database.
var errChangedOutside = &userError{http.StatusConflict, "this entry was changed outside the console; save it again in full"}

// errAppChangedOutside is the first line of the 409 for an app whose
// entries no longer verify; the second names the app and its catalogs.
const errAppChangedOutside = "an app was changed outside the console; save the app again in full, then add it to these catalogs again. App and catalogs:"

// brokenEntries finds the entries of an app that do not verify against
// its stored row, with the app's name and the names of those catalogs of
// tenant, the caller's (others only counted: the caller may not know
// them; tenant 0 names all). An app without entries is broken when its
// own signature does not verify: ids is then empty and bare is true.
func (s *Server) brokenEntries(ctx context.Context, tx pgx.Tx, slug string, tenant int64) (name string, ids []int64, list string, bare bool, err error) {
	apps, err := s.catalogApps(ctx, tx, `WHERE slug=$1`, slug)
	if err != nil || len(apps) == 0 {
		return "", nil, "", false, err
	}
	rows, err := tx.Query(ctx, `SELECT e.catalog_id, e.mode, e.signature, CASE WHEN $2 = 0 OR c.tenant_id = $2 THEN c.name END
		FROM catalog_entries e JOIN catalogs c ON c.id = e.catalog_id WHERE e.app=$1 ORDER BY lower(c.name), c.id`, slug, tenant)
	if err != nil {
		return "", nil, "", false, err
	}
	defer rows.Close()
	var names []string
	others, seen := 0, 0
	for rows.Next() {
		seen++
		var id int64
		var mode, sig string
		var name *string
		if err := rows.Scan(&id, &mode, &sig, &name); err != nil {
			return "", nil, "", false, err
		}
		a := apps[0].CatalogApp
		a.Mode = mode
		if dataSigOK(api.CatalogAppSigned(a), sig) {
			continue
		}
		ids = append(ids, id)
		if name != nil {
			names = append(names, *name)
		} else {
			others++
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, "", false, err
	}
	list = strings.Join(names, ", ")
	if others > 0 {
		list = strings.TrimPrefix(fmt.Sprintf("%s (+%d)", list, others), " ")
	}
	if seen == 0 {
		bare = !appSigOK(apps[0])
	}
	return apps[0].Name, ids, list, bare, nil
}

// appSigOK checks an app's own signature (signCatalogApp), or for an app
// no 0.46 server signed yet the one an older server wrote with its mode.
func appSigOK(r catalogRow) bool {
	a := r.CatalogApp
	a.Mode = ""
	if r.AppSig != "" || r.LegacySig == "" {
		return dataSigOK(api.CatalogAppSigned(a), r.AppSig)
	}
	a.Mode = r.LegacyMode
	return dataSigOK(api.CatalogAppSigned(a), r.LegacySig)
}

// appIntact is checked before a change that keeps an app's signed fields:
// every entry of the app must verify, and an app without entries its own
// signature. The 409 names the app and the catalogs of tenant (the
// caller's) whose entries fail.
func (s *Server) appIntact(ctx context.Context, tx pgx.Tx, slug string, tenant int64) error {
	name, broken, cats, bare, err := s.brokenEntries(ctx, tx, slug, tenant)
	if err != nil || len(broken) == 0 && !bare {
		return err
	}
	return &userError{http.StatusConflict, errAppChangedOutside + "\n" + fmt.Sprintf("%s (%s): %s", name, slug, cats)}
}

// dropBrokenEntries removes the entries of an app that no longer verify
// before a full save of the app signs it again: their mode or the app's
// fields were written into the database, and signing them would launder
// that. The removal is logged and audited; the admin adds the app to those
// catalogs again.
func (s *Server) dropBrokenEntries(ctx context.Context, tx pgx.Tx, slug string) error {
	_, broken, cats, _, err := s.brokenEntries(ctx, tx, slug, 0)
	if err != nil || len(broken) == 0 {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM catalog_entries WHERE app=$1 AND catalog_id = ANY($2)`, slug, broken); err != nil {
		return err
	}
	slog.Warn("catalog entries changed outside the console removed", "app", slug, "catalogs", cats)
	return audit(ctx, tx, "system", "catalog.save", slug, "entries changed outside the console removed from catalogs: "+cats)
}

// catalogRemoteIntact is appIntact for a managed remote.
func (s *Server) catalogRemoteIntact(ctx context.Context, tx pgx.Tx, name string) error {
	var r api.CatalogRemote
	err := tx.QueryRow(ctx, `SELECT name, url, title, state, catalog_only, signature, seq FROM catalog_remotes WHERE name=$1`, name).
		Scan(&r.Name, &r.URL, &r.Title, &r.State, &r.CatalogOnly, &r.Signature, &r.Seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // the caller answers not found
	}
	if err != nil || dataSigOK(api.CatalogRemoteSigned(r), r.Signature) {
		return err
	}
	return errChangedOutside
}

// signCatalogRemote signs a managed remote like signCatalogApp.
func (s *Server) signCatalogRemote(ctx context.Context, tx pgx.Tx, name string) error {
	var r api.CatalogRemote
	err := tx.QueryRow(ctx, `UPDATE catalog_remotes SET seq=greatest(seq + 1, `+seqNow+`) WHERE name=$1
		RETURNING name, url, title, state, catalog_only, seq`, name).
		Scan(&r.Name, &r.URL, &r.Title, &r.State, &r.CatalogOnly, &r.Seq)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // removed
		}
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE catalog_remotes SET signature=$2 WHERE name=$1`, name, signData(api.CatalogRemoteSigned(r)))
	return err
}

// signDeviceUsers signs the user list of a device like signCatalogApp.
func signDeviceUsers(ctx context.Context, tx pgx.Tx, id string) error {
	var raw []byte
	var seq int64
	if err := tx.QueryRow(ctx, `UPDATE devices SET users_seq=greatest(users_seq + 1, `+seqNow+`) WHERE id=$1 RETURNING users, users_seq`, id).Scan(&raw, &seq); err != nil {
		return err
	}
	var users []api.User
	if err := json.Unmarshal(raw, &users); err != nil {
		return err
	}
	sig := signData(api.UsersSigned(id, users, seq))
	if sig == "" && itemKey != nil { // signer failed: the save rolls back, devices would refuse the list
		return fmt.Errorf("signing the user list of device %s failed", id)
	}
	_, err := tx.Exec(ctx, `UPDATE devices SET users_sig=$2 WHERE id=$1`, id, sig)
	return err
}

// storedData is one signed row: its table key, what is signed and the signature.
type storedData struct {
	table, key string
	id         any
	msg        []byte
	sig        string
}

// signedRows reads every catalog entry, managed remote and device user list.
func (s *Server) signedRows(ctx context.Context, q querier) ([]storedData, error) {
	var out []storedData
	apps, err := s.catalogApps(ctx, q, ``)
	if err != nil {
		return nil, err
	}
	byID := map[string]api.CatalogApp{}
	for _, a := range apps {
		byID[a.ID] = a.CatalogApp
		bare := a.CatalogApp
		bare.Mode = ""
		out = append(out, storedData{"catalog_apps", "slug", a.ID, api.CatalogAppSigned(bare), a.AppSig})
	}
	rows, err := q.Query(ctx, `SELECT catalog_id, app, mode, signature FROM catalog_entries ORDER BY catalog_id, app`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var cat int64
		var app, mode, sig string
		if err := rows.Scan(&cat, &app, &mode, &sig); err != nil {
			rows.Close()
			return nil, err
		}
		a := byID[app]
		a.Mode = mode
		out = append(out, storedData{"catalog_entries", "catalog_id::text||'/'||app", fmt.Sprintf("%d/%s", cat, app), api.CatalogAppSigned(a), sig})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	remotes, err := s.catalogRemotes(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, r := range remotes {
		out = append(out, storedData{"catalog_remotes", "name", r.Name, api.CatalogRemoteSigned(r), r.Signature})
	}
	rows, err = q.Query(ctx, `SELECT id, users, users_sig, users_seq FROM devices WHERE NOT retired`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, sig string
		var raw []byte
		var seq int64
		if err := rows.Scan(&id, &raw, &sig, &seq); err != nil {
			return nil, err
		}
		var users []api.User
		if err := json.Unmarshal(raw, &users); err != nil {
			return nil, fmt.Errorf("device %s users: %w", id, err)
		}
		out = append(out, storedData{"devices", "id", id, api.UsersSigned(id, users, seq), sig})
	}
	return out, rows.Err()
}

// resignRows signs again the rows need selects, comparing the old
// signature so a concurrent save is not overwritten.
func (s *Server) resignRows(ctx context.Context, q interface {
	querier
	execer
}, need func(storedData) bool) error {
	list, err := s.signedRows(ctx, q)
	if err != nil {
		return err
	}
	for _, d := range list {
		if !need(d) {
			continue
		}
		sig := signData(d.msg)
		if sig == "" {
			return fmt.Errorf("signing %s %v failed", d.table, d.id)
		}
		col := map[string]string{"devices": "users_sig", "catalog_apps": "app_signature"}[d.table]
		if col == "" {
			col = "signature"
		}
		if _, err := q.Exec(ctx, `UPDATE `+d.table+` SET `+col+`=$2 WHERE `+d.key+`=$1 AND `+col+`=$3`, d.id, sig, d.sig); err != nil {
			return err
		}
	}
	return nil
}

// signExistingData signs the unsigned rows once per installation, on a
// fresh installation (seeded apps and remotes). The database records it
// (settings key data-signed-v1) and so does a file next to the key, which
// a database writer cannot remove: an instance added or rebuilt later, or
// a start after the settings row was deleted, never signs rows written
// into the database meanwhile. Signing needs both records missing and a
// demonstrably new database (no device, no signed row); missing
// signatures alone are no reason. The signing and the settings row are one
// transaction, so a failed first start signs everything on the next one.
// The caller holds lockStartup. Migrations that seed such rows later must
// sign them themselves.
func (s *Server) signExistingData(ctx context.Context) error {
	if itemKey == nil {
		return nil
	}
	marker := filepath.Join(s.cfg.CADir, "data-signed-v1")
	_, statErr := os.Stat(marker)
	writeMarker := func() error {
		if statErr == nil {
			return nil
		}
		return os.WriteFile(marker, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
	}
	var done bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM settings WHERE key='data-signed-v1')`).Scan(&done); err != nil {
		return err
	}
	if done { // releases before 0.28.2 never wrote the file here
		return writeMarker()
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var fresh bool
	if err := tx.QueryRow(ctx, `SELECT NOT (EXISTS(SELECT 1 FROM catalog_entries WHERE signature <> '')
		OR EXISTS(SELECT 1 FROM catalog_remotes WHERE signature <> '')
		OR EXISTS(SELECT 1 FROM devices))`).Scan(&fresh); err != nil {
		return err
	}
	if statErr != nil && fresh {
		if err := s.resignRows(ctx, tx, func(d storedData) bool { return d.sig == "" }); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('data-signed-v1', to_jsonb(now())) ON CONFLICT (key) DO NOTHING`); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return writeMarker()
}

// resignData signs again what carries a signature of the previous command
// key only, while a command key rotation runs (like resignItems).
func (s *Server) resignData(ctx context.Context) error {
	if s.kr.cmdPrev == nil {
		return nil
	}
	prev := s.kr.cmdPrev.Public().(ed25519.PublicKey)
	cur := s.cmdKey.Public().(ed25519.PublicKey)
	return s.resignRows(ctx, s.db, func(d storedData) bool {
		return !api.VerifySigned(cur, d.msg, d.sig) && api.VerifySigned(prev, d.msg, d.sig)
	})
}
