package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// bulkCommands are the command types a bulk action may send: their payload
// does not depend on the device. Device specific ones (accounts, firewall
// rules, packages, uninstall release, lost mode, wipe, workloads) go to one
// device at a time, where their checks run against that device.
var bulkCommands = []string{"sync", "update", "reboot", "shutdown", "lock", "unlock", "message", "script", "app_install", "app_remove", "diagnostics"}

// bulkResult is what a bulk action did: devices handled (queued, changed or
// requested), approvals filed, devices skipped by reason, and the devices
// whose step failed (the others were done; a retry repeats only those).
type bulkResult struct {
	Status          string   `json:"status"` // queued | approval
	Devices         int      `json:"devices"`
	Approvals       int      `json:"approvals"`
	Skipped         int      `json:"skipped"` // all skipped devices
	SkippedWiped    int      `json:"skipped_wiped"`
	SkippedRetired  int      `json:"skipped_retired"`
	SkippedActive   int      `json:"skipped_active"`   // delete: not retired
	SkippedCooldown int      `json:"skipped_cooldown"` // sync asked less than the cooldown ago
	SkippedCatalog  int      `json:"skipped_catalog"`  // app outside the device's catalog
	Failed          []string `json:"failed"`
}

// bulkAction runs one action ("command:<type>", "agent-update", "tag-add",
// "tag-remove", "blueprint", "retire", "delete") on 1 to 1000 devices of
// the caller's scope, with the form fields of r as parameters (tag,
// payload, blueprint_id, confirm, reason, ...). Tags apply to every device;
// commands and agent updates skip retired and wiped devices, blueprint and
// retire skip retired ones, delete acts on retired ones only. When nothing
// is left the action is refused. Each device is its own step: a failing
// one is listed in Failed and the others go on. Refusals are userErrors.
func (s *Server) bulkAction(r *http.Request, sess session, ids []string, action string) (bulkResult, error) {
	res := bulkResult{Status: "queued", Failed: []string{}}
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	if len(ids) == 0 || len(ids) > 1000 {
		return res, &userError{http.StatusBadRequest, "select 1 to 1000 devices"}
	}
	op, typ, _ := strings.Cut(action, ":")
	switch op {
	case "command":
		if typ == "lost" || typ == "wipe" || typ == "workload_action" {
			return res, &userError{http.StatusBadRequest, "lost mode, wipe and workload actions are sent to one device at a time"}
		}
		if !slices.Contains(bulkCommands, typ) {
			return res, &userError{http.StatusBadRequest, "this command is sent to one device at a time"}
		}
	case "tag-add", "tag-remove", "agent-update", "blueprint", "retire", "delete":
		if sess.Role != "admin" {
			return res, &userError{http.StatusForbidden, "this action requires the admin role"}
		}
	default:
		return res, &userError{http.StatusBadRequest, "unknown action"}
	}
	// a started bulk runs to its end even when the client goes away
	ctx := context.WithoutCancel(r.Context())
	var known int
	var retired, wiped []string
	cond, sargs := scopeCond(sess, 1)
	if err := s.db.QueryRow(ctx, `SELECT count(*), coalesce(array_agg(d.id) FILTER (WHERE d.retired), '{}'),
		coalesce(array_agg(d.id) FILTER (WHERE d.wiped_at IS NOT NULL AND NOT d.retired), '{}')
		FROM devices d WHERE d.id = ANY($1) AND `+cond, append([]any{ids}, sargs...)...).Scan(&known, &retired, &wiped); err != nil {
		return res, err
	}
	if known != len(ids) {
		return res, &userError{http.StatusBadRequest, "device not found"}
	}
	skip := func(drop func(string) bool, n *int) {
		before := len(ids)
		ids = slices.DeleteFunc(ids, drop)
		*n += before - len(ids)
	}
	isRetired := func(id string) bool { return slices.Contains(retired, id) }
	switch op {
	case "command", "agent-update":
		skip(isRetired, &res.SkippedRetired)
		skip(func(id string) bool { return slices.Contains(wiped, id) }, &res.SkippedWiped)
	case "blueprint", "retire":
		skip(isRetired, &res.SkippedRetired)
	case "delete":
		skip(func(id string) bool { return !isRetired(id) }, &res.SkippedActive)
	}
	if len(ids) == 0 {
		res.sum()
		switch {
		case op == "delete":
			return res, &userError{http.StatusConflict, "retire the device before deleting it"}
		case res.SkippedRetired == 0:
			return res, errDeviceWiped
		}
		return res, errDeviceRetired
	}
	if (op == "retire" || op == "delete") && strings.TrimSpace(r.FormValue("confirm")) != strconv.Itoa(len(ids)) {
		return res, &userError{http.StatusBadRequest, "type the number of devices to confirm"}
	}
	err := s.bulkRun(ctx, r, sess, ids, op, typ, &res)
	res.sum()
	return res, err
}

// sum adds up the skipped devices.
func (b *bulkResult) sum() {
	b.Skipped = b.SkippedWiped + b.SkippedRetired + b.SkippedActive + b.SkippedCooldown + b.SkippedCatalog
}

// bulkStep is the outcome of one device: done, skipped (counted in skip) or
// failed.
type bulkStep func(id string) (skip *int, err error)

// each runs step for every device. A failure is listed and the next device
// goes on; only when no device was done or skipped is the first error
// returned, so a refusal of the request itself still reaches the caller.
func (b *bulkResult) each(ids []string, step bulkStep) error {
	var first error
	for _, id := range ids {
		n, err := step(id)
		switch {
		case err != nil:
			first = cmp.Or(first, err)
			b.Failed = append(b.Failed, id)
		case n != nil:
			*n++
		default:
			b.Devices++
		}
	}
	if len(b.Failed) == len(ids) {
		return first
	}
	return nil
}

// bulkRun runs the action of bulkAction on the checked devices.
func (s *Server) bulkRun(ctx context.Context, r *http.Request, sess session, ids []string, op, typ string, res *bulkResult) error {
	switch op {
	case "tag-add", "tag-remove":
		tags, err := parseTags(r.FormValue("tag"))
		if err != nil || len(tags) != 1 {
			return &userError{http.StatusBadRequest, "one tag: up to 32 letters, digits, dot, dash, underscore"}
		}
		sql := `UPDATE devices SET tags = array_append(tags, $2) WHERE id = $1 AND NOT $2 = ANY(tags)`
		if op == "tag-remove" {
			sql = `UPDATE devices SET tags = array_remove(tags, $2) WHERE id = $1`
		}
		return res.each(ids, func(id string) (*int, error) {
			return nil, s.auditAction(ctx, sess.Email, "device."+op, id, tags[0], func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, sql, id, tags[0])
				return err
			})
		})
	case "agent-update":
		return res.each(ids, func(id string) (*int, error) {
			return nil, s.auditAction(ctx, sess.Email, "agent_update.request", id, "", func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE devices SET update_requested=true, update_target='' WHERE id=$1 AND NOT retired`, id)
				return err
			})
		})
	case "blueprint":
		return s.bulkBlueprint(ctx, r, sess, ids, res)
	case "retire":
		reason := strings.TrimSpace(r.FormValue("reason"))
		if s.settings().FourEyes { // one request per device, as for scripts
			res.Status = "approval"
			err := res.each(ids, func(id string) (*int, error) {
				_, err := s.requestApproval(ctx, sess, "device.retire", id, struct{}{}, reason)
				return nil, err
			})
			res.Approvals = res.Devices
			return err
		}
		return res.each(ids, func(id string) (*int, error) {
			return nil, s.retireDevice(ctx, sess.Email, id)
		})
	case "delete":
		return res.each(ids, func(id string) (*int, error) {
			var host string
			if err := s.db.QueryRow(ctx, `SELECT hostname FROM devices WHERE id=$1`, id).Scan(&host); err != nil {
				return nil, err
			}
			return nil, s.deleteDevice(ctx, sess.Email, id, host)
		})
	}
	// command
	payload, code, msg := s.commandPayload(r, sess, ids[0], typ)
	if code != 0 {
		return &userError{code, msg}
	}
	appCmd := typ == "app_install" || typ == "app_remove"
	var everywhere []catalogReach // catalogs for all devices that hold the app
	if appCmd {
		var err error
		if everywhere, err = allDeviceCatalogs(ctx, s.db, payload); err != nil {
			return err
		}
	}
	approval := s.needsApproval(typ, payload)
	if approval {
		res.Status = "approval"
	}
	err := res.each(ids, func(id string) (*int, error) {
		if appCmd { // the app must be in the device's catalog
			var tenant int64
			if err := s.db.QueryRow(ctx, `SELECT tenant_id FROM devices WHERE id=$1`, id).Scan(&tenant); err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(everywhere, func(c catalogReach) bool { return c.Tenant == tenant || c.Tenant == defaultTenant && c.Shared }) {
				in, err := s.appDelivered(ctx, id, payload)
				if err != nil || !in {
					return &res.SkippedCatalog, err
				}
			}
		}
		if approval { // bulk scripts: one four eyes request per device
			_, err := s.requestApproval(ctx, sess, "command", id, commandApproval{Type: typ, Payload: payload}, strings.TrimSpace(r.FormValue("reason")))
			return nil, err
		}
		if typ == "sync" { // one sync per device and cooldown, as for a single sync
			wait, err := s.syncWait(ctx, id)
			if err != nil || wait > 0 {
				return &res.SkippedCooldown, err
			}
		}
		switch err := s.queueCommand(ctx, sess.Email, id, typ, payload); {
		case errors.Is(err, errDeviceWiped): // since the selection was read
			return &res.SkippedWiped, nil
		case errors.Is(err, errDeviceRetired):
			return &res.SkippedRetired, nil
		case err != nil:
			return nil, err
		}
		s.notifyCommand(sess.Email, id, typ)
		return nil, nil
	})
	if approval {
		res.Approvals = res.Devices
	}
	return err
}

// bulkBlueprint assigns one blueprint (blueprint_id; empty or 0: the
// default) to the devices, with the tenant check of the device page per
// device and its audit action.
func (s *Server) bulkBlueprint(ctx context.Context, r *http.Request, sess session, ids []string, res *bulkResult) error {
	var bp *int64
	if v := strings.TrimSpace(r.FormValue("blueprint_id")); v != "" && v != "0" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return &userError{http.StatusBadRequest, "blueprint_id must be a number or null"}
		}
		bp = &n
	}
	detail := "blueprint=null"
	if bp != nil {
		detail = fmt.Sprintf("blueprint=%d", *bp)
	}
	return res.each(ids, func(id string) (*int, error) {
		return nil, s.auditAction(ctx, sess.Email, "device.assign", id, detail, func(tx pgx.Tx) error {
			if bp != nil { // the device's tenant decides, not the caller's
				var ok bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM blueprints b JOIN devices d ON d.id=$2
					WHERE b.id=$1 AND (b.tenant_id=d.tenant_id OR b.tenant_id=1 AND b.shared))`, *bp, id).Scan(&ok); err != nil {
					return err
				}
				if !ok {
					return &userError{http.StatusBadRequest, "unknown blueprint"}
				}
			}
			_, err := tx.Exec(ctx, `UPDATE devices SET blueprint_id=$2 WHERE id=$1 AND NOT retired`, id, bp)
			return err
		})
	})
}

// catalogReach is a catalog for all devices: of its tenant, or shared.
type catalogReach struct {
	Tenant int64
	Shared bool
}

// allDeviceCatalogs lists the catalogs for all devices that hold the app,
// enabled and allowed in the catalog: a device they reach gets the app
// without resolving its catalogs (bulk fast path).
func allDeviceCatalogs(ctx context.Context, q querier, app string) ([]catalogReach, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT c.tenant_id, c.shared FROM catalogs c JOIN catalog_entries e ON e.catalog_id = c.id AND e.app = $1
		JOIN catalog_apps a ON a.slug = e.app AND a.enabled AND (a.tenant_id = c.tenant_id OR a.tenant_id = 1 AND a.shared)
		WHERE c.all_devices`, app)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[catalogReach])
}

// appDelivered reports whether the catalog the device gets holds the app
// (device level: the console installs system wide).
func (s *Server) appDelivered(ctx context.Context, id, app string) (bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	chain, err := deviceChain(ctx, tx, id)
	if err != nil {
		return false, err
	}
	c, err := s.deviceCatalog(ctx, tx, id, chain, nil)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(c.Apps, func(a api.CatalogApp) bool { return a.ID == app }), nil
}
