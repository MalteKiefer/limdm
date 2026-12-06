package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Secret params of catalog apps (S8, section 16 of the 0.49 design): the
// values are sealed with the session key (secretField binds app and name),
// written only by an installer save, never returned to the console, and
// fetched by a device over mTLS for one hook run of an app it holds. The
// signed app names each secret with a version (api.SecretRef); a new value
// is a new version and changes the signed app.

// secretStatus lists what the console sees of an app's secret params.
func secretStatus(ctx context.Context, q querier, sess session, app string) ([]api.SecretStatus, error) {
	cond, args := appVisibleCond(sess, 1)
	rows, err := q.Query(ctx, `SELECT s.name, s.version, true, s.updated_by, s.updated_at FROM catalog_app_secrets s
		JOIN catalog_apps a ON a.slug = s.app WHERE s.app=$1 AND `+cond+` ORDER BY s.name`, append([]any{app}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (api.SecretStatus, error) {
		var st api.SecretStatus
		var at time.Time
		err := row.Scan(&st.Name, &st.Version, &st.Set, &st.UpdatedBy, &at)
		st.UpdatedAt = &at
		return st, err
	})
}

func (s *Server) apiAppSecrets(w http.ResponseWriter, r *http.Request, c apiCaller) {
	ctx := r.Context()
	id := r.PathValue("id")
	cond, args := appVisibleCond(c.sess(), 1)
	var ok bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM catalog_apps a WHERE slug=$1 AND `+cond+`)`, append([]any{id}, args...)...).Scan(&ok); err != nil {
		s.apiFail(w, err)
		return
	}
	if !ok {
		problem(w, http.StatusNotFound, "Unknown app.")
		return
	}
	list, err := secretStatus(ctx, s.db, c.sess(), id)
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, nonNilSlice(list))
}

var errNoSecrets = &userError{http.StatusNotFound, "no secrets for this app on this device"}

// agentSecrets answers a device's SecretFetchRequest (mTLS, deviceAuth):
// only for a device level app of its current catalog whose signature
// verifies, that names secrets, while the device reports allow_scripts on.
// Every fetch is audited with names and versions, never values.
func (s *Server) agentSecrets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	device, _ := ctx.Value(deviceKey).(string)
	var req api.SecretFetchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || !slices.Contains(api.HookPhases, req.Phase) || req.App == "" {
		problem(w, http.StatusBadRequest, "app and phase required")
		return
	}
	var out api.SecretFetchResponse
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var err error
		out, err = s.deviceSecrets(ctx, tx, device, req)
		return err
	})
	var ue *userError
	if errors.As(err, &ue) {
		problem(w, ue.Status, ue.Msg)
		return
	}
	if err != nil {
		s.failAPI(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) deviceSecrets(ctx context.Context, tx pgx.Tx, device string, req api.SecretFetchRequest) (api.SecretFetchResponse, error) {
	out := api.SecretFetchResponse{Secrets: []api.SecretValue{}}
	var scripts bool
	var tenant int64
	if err := tx.QueryRow(ctx, `SELECT coalesce((inventory->>'allow_scripts')::boolean, false), tenant_id FROM devices WHERE id=$1`, device).Scan(&scripts, &tenant); err != nil {
		return out, err
	}
	if !scripts {
		return out, &userError{http.StatusForbidden, "the device does not allow scripts"}
	}
	chain, err := deviceChain(ctx, tx, device)
	if err != nil {
		return out, err
	}
	res, err := s.resolveCatalogs(ctx, tx, device, chain, false)
	if err != nil {
		return out, err
	}
	h, ok := res.Device[req.App]
	if !ok {
		return out, errNoSecrets
	}
	apps, err := s.catalogApps(ctx, tx, `WHERE slug=$1`, req.App)
	if err != nil || len(apps) == 0 {
		return out, cmpErr(err, errNoSecrets)
	}
	app, ok := entryApp(apps[0], h)
	if !ok {
		return out, errNoSecrets
	}
	refs := map[string]int64{}
	for _, src := range app.Sources {
		for _, ref := range src.Secrets {
			refs[ref.Name] = ref.Version
		}
	}
	if len(refs) == 0 {
		return out, errNoSecrets
	}
	rows, err := tx.Query(ctx, `SELECT name, value, version FROM catalog_app_secrets WHERE app=$1 ORDER BY name`, req.App)
	if err != nil {
		return out, err
	}
	type row struct {
		Name, Value string
		Version     int64
	}
	stored, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return out, err
	}
	var names []string
	for _, st := range stored {
		if v, ok := refs[st.Name]; !ok || v != st.Version {
			continue // the agent refuses the run on a missing or other version
		}
		plain, err := s.openField(secretField(req.App, st.Name), st.Value)
		if err != nil {
			return out, fmt.Errorf("secret %s of %s: %w", st.Name, req.App, err)
		}
		out.Secrets = append(out.Secrets, api.SecretValue{Name: st.Name, Version: st.Version, Value: plain})
		names = append(names, fmt.Sprintf("%s@%d", st.Name, st.Version))
	}
	return out, audit(withAuditTenant(ctx, tenant), tx, "device:"+device, "catalog.secret_fetch", req.App,
		fmt.Sprintf("device %s phase %s secrets %s", device, req.Phase, strings.Join(names, ",")))
}

// resealSecrets seals the secret params again with the first session key.
func (s *Server) resealSecrets(ctx context.Context, dry bool) (int, error) {
	rows, err := s.db.Query(ctx, `SELECT app, name, value FROM catalog_app_secrets`)
	if err != nil {
		return 0, err
	}
	type row struct{ App, Name, Value string }
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range list {
		out, changed, err := s.resealField(secretField(r.App, r.Name), r.Value)
		if err != nil {
			return n, fmt.Errorf("secret %s of %s: %w", r.Name, r.App, err)
		}
		if !changed {
			continue
		}
		n++
		if dry {
			continue
		}
		if _, err := s.db.Exec(ctx, `UPDATE catalog_app_secrets SET value=$3 WHERE app=$1 AND name=$2 AND value=$4`, r.App, r.Name, out, r.Value); err != nil {
			return n, err
		}
	}
	return n, nil
}

// resealInstallApprovals seals the new secret values of pending installer
// requests (installApproval.Sealed) again with the first session key.
func (s *Server) resealInstallApprovals(ctx context.Context, dry bool) (int, error) {
	rows, err := s.db.Query(ctx, `SELECT id, payload FROM approvals WHERE action=$1 AND status='pending' AND payload ? 'sealed'`, installAction)
	if err != nil {
		return 0, err
	}
	type row struct {
		ID      int64
		Payload []byte
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range list {
		var p struct {
			App struct {
				ID string `json:"id"`
			} `json:"app"`
			Sealed map[string]string `json:"sealed"`
		}
		if err := json.Unmarshal(r.Payload, &p); err != nil {
			return n, fmt.Errorf("approval #%d: %w", r.ID, err)
		}
		changed := false
		for name, v := range p.Sealed {
			out, ch, err := s.resealField(secretField(p.App.ID, name), v)
			if err != nil {
				return n, fmt.Errorf("secret %s of approval #%d: %w", name, r.ID, err)
			}
			p.Sealed[name], changed = out, changed || ch
		}
		if !changed {
			continue
		}
		n++
		if dry {
			continue
		}
		sealed, _ := json.Marshal(p.Sealed)
		if _, err := s.db.Exec(ctx, `UPDATE approvals SET payload=jsonb_set(payload, '{sealed}', $2::jsonb) WHERE id=$1 AND payload=$3::jsonb`,
			r.ID, sealed, r.Payload); err != nil {
			return n, err
		}
	}
	return n, nil
}
