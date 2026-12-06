package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// scriptResultsKept is how many script results a device keeps.
const scriptResultsKept = 200

// storeScriptResults keeps the structured results of script commands and
// recurring scripts a check in carries, the newest scriptResultsKept per device.
func storeScriptResults(ctx context.Context, tx pgx.Tx, id string, req api.CheckinRequest) error {
	var results []api.ScriptResult
	for _, r := range req.Results {
		if r.Script != nil {
			res := *r.Script
			res.CommandID, res.Name = r.ID, "" // the command it answers, not what the device claims
			results = append(results, res)
		}
	}
	for _, r := range req.ScriptResults {
		r.CommandID = 0
		results = append(results, r)
	}
	if len(results) > 100 {
		results = results[len(results)-100:]
	}
	type deviceApp struct {
		srcs   []api.AppSource
		tenant int64 // the device's, 0 when the device may not run the app
	}
	apps := map[string]deviceApp{}
	for _, r := range results {
		var cmd *int64
		if r.CommandID != 0 {
			cmd = &r.CommandID
		}
		if app, phase, ok := strings.Cut(r.Name, ":"); ok && r.CommandID == 0 && slices.Contains(api.HookPhases, phase) {
			da, seen := apps[app]
			if !seen {
				var err error
				if da.srcs, da.tenant, err = appSources(ctx, tx, id, app); err != nil {
					return err
				}
				apps[app] = da
			}
			vals := paramValues(da.srcs)
			r.Stdout, r.Stderr = redactValues(r.Stdout, vals), redactValues(r.Stderr, vals)
			// one audit entry per hook run of an app the device may run: what
			// ran (the signed body's hash), never its output, in the device's tenant
			if da.tenant != 0 {
				if err := audit(withAuditTenant(ctx, da.tenant), tx, "device:"+id, "catalog.hook_run", truncate(app, 120), fmt.Sprintf("device=%s app=%s phase=%s body_sha256=%s exit=%d",
					id, truncate(app, 120), phase, hookBodySHA(da.srcs, phase), r.ExitCode)); err != nil {
					return err
				}
			}
		}
		// a command result only for this device's own script commands
		if _, err := tx.Exec(ctx, `INSERT INTO script_results(device_id, command_id, name, exit_code, stdout, stderr, started_at, ended_at)
			SELECT $1, $2::bigint, $3, $4, $5, $6, $7, $8
			WHERE $2::bigint IS NULL OR EXISTS (SELECT 1 FROM commands WHERE id=$2::bigint AND device_id=$1 AND type='script')`, id, cmd, truncate(r.Name, 64), r.ExitCode,
			truncate(r.Stdout, api.MaxScriptOutput), truncate(r.Stderr, api.MaxScriptOutput), r.Start, r.End); err != nil {
			return err
		}
	}
	if len(results) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `DELETE FROM script_results WHERE device_id=$1 AND id NOT IN
		(SELECT id FROM script_results WHERE device_id=$1 ORDER BY id DESC LIMIT $2)`, id, scriptResultsKept)
	return err
}

// appSources are the stored (signed) sources of a catalog app the device
// may run (one of its tenant or a shared one of the default tenant) and
// the device's tenant; nil and 0 when there is none: a device never reads
// another tenant's app.
func appSources(ctx context.Context, q querier, device, app string) ([]api.AppSource, int64, error) {
	var raw []byte
	var tenant int64
	err := q.QueryRow(ctx, `SELECT a.sources, d.tenant_id FROM catalog_apps a JOIN devices d ON d.id=$2
		WHERE a.slug=$1 AND (a.tenant_id = d.tenant_id OR a.tenant_id = 1 AND a.shared)`, app, device).Scan(&raw, &tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var sources []api.AppSource
	return sources, tenant, json.Unmarshal(raw, &sources)
}

// hookBodySHA is the SHA-256 of the first hook body of phase among the
// sources, "unknown" when none has one.
func hookBodySHA(srcs []api.AppSource, phase string) string {
	for _, src := range srcs {
		if h := src.HookOf(phase); h != nil {
			sum := sha256.Sum256([]byte(h.Body))
			return hex.EncodeToString(sum[:])
		}
	}
	return "unknown"
}

// appParamValues are the plain param values of a catalog app the device
// may run with 8 or more characters: a hook run's output and errors are
// stored without them (C9).
func appParamValues(ctx context.Context, q querier, device, app string) ([]string, error) {
	srcs, _, err := appSources(ctx, q, device, app)
	return paramValues(srcs), err
}

// paramValues are the param values of 8 or more characters, longest
// first, so a value inside another is not left half.
func paramValues(sources []api.AppSource) []string {
	var out []string
	for _, src := range sources {
		for _, v := range src.Params {
			if len(v) >= 8 {
				out = append(out, v)
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// redactValues replaces every value in s.
func redactValues(s string, vals []string) string {
	for _, v := range vals {
		s = strings.ReplaceAll(s, v, "[redacted]")
	}
	return s
}

// scriptCommandPayload builds the payload of a script command from the
// form: the plain body (understood by every agent) or, with parameters
// ("NAME=value" lines) or a timeout, an api.ScriptCommand.
func scriptCommandPayload(r *http.Request) (string, error) {
	body := r.FormValue("payload")
	if strings.TrimSpace(body) == "" {
		return "", errors.New("the script is empty")
	}
	sc := api.ScriptCommand{Body: body, Params: map[string]string{}}
	for _, line := range strings.Split(r.FormValue("params"), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return "", fmt.Errorf("parameter line %q: NAME=value", line)
		}
		sc.Params[strings.TrimSpace(k)] = v
	}
	if t := strings.TrimSpace(r.FormValue("timeout_minutes")); t != "" {
		n, err := strconv.Atoi(t)
		if err != nil {
			return "", errors.New("timeout: minutes as a number")
		}
		sc.TimeoutMinutes = n
	}
	if err := api.ValidateScriptParams(sc.Params, sc.TimeoutMinutes); err != nil {
		return "", err
	}
	if len(sc.Params) == 0 && sc.TimeoutMinutes == 0 {
		return body, nil
	}
	b, err := json.Marshal(sc)
	return string(b), err
}
