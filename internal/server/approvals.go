package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// Four eyes approval: with the setting on, wipe, lost mode, scripts,
// console role changes, root effective library items, required catalog apps
// or ones with a repository and admin API tokens (foureyes.go), settings
// changes that weaken four eyes itself (four eyes or its options off, SSO
// provider or role mapping, local login on; settings.go), new backup
// recipients and new or changed backup targets (backup_web.go), and
// optionally recovery key views and remote shells, are stored as a request; another admin approves or rejects it. The requester can never
// approve their own request, requests expire after a day, every step is
// audited. With the setting off nothing changes.

const (
	approvalTTL = 24 * time.Hour
	// viewWindow is how long an approved recovery key view stays usable.
	viewWindow = time.Hour
)

type approval struct {
	ID                          int64
	Action, Target              string
	Payload                     json.RawMessage
	Reason, RequestedBy, Status string
	DecidedBy                   *string
	DecidedAt                   *time.Time
	CreatedAt, ExpiresAt        time.Time
}

// commandApproval is the payload of a command request.
type commandApproval struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

// needsApproval: commands four eyes approval covers; workload actions by
// their payload (stop and restart, app_workloads.go).
func (s *Server) needsApproval(typ, payload string) bool {
	if typ == "workload_action" {
		return s.workloadNeedsApproval(payload)
	}
	return s.settings().FourEyes && (typ == "wipe" || typ == "lost" || typ == "script" || typ == "package_downgrade" || typ == "firewall_remove_rule")
}

// requestApproval stores a request, audits and announces it, and returns its ID.
func (s *Server) requestApproval(ctx context.Context, sess session, action, target string, payload any, reason string) (int64, error) {
	if utf8.RuneCountInString(reason) > 500 { // characters, as the console counts
		return 0, &fieldError{"reason", "reason: up to 500 characters"}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int64
	var tenant *int64
	// a request belongs to the tenant its caller acts for (a tenant account's
	// or the one a global account views); in the global view to the target
	// device's or account's tenant; to no tenant when approving it acts
	// beyond one tenant
	own := sess.Tenant
	global := globalRequest(approval{Action: action, Payload: b})
	detail := truncate(string(b), 2000)
	if action == "settings.save" { // the settings document holds webhook and feed URLs
		var c settingsApproval
		_ = json.Unmarshal(b, &c)
		detail = fmt.Sprintf("section=%s weakens=%s", c.Section, strings.Join(c.Weakens, ","))
	}
	if action == "catalog.save" { // the hash first: a long definition is cut, never the hash
		var c catalogApproval
		_ = json.Unmarshal(b, &c)
		detail = truncate("sha256="+appHash(c.App)+" "+string(b), 2000)
	}
	if action == installAction { // sealed secret values stay in the payload only
		var c installApproval
		_ = json.Unmarshal(b, &c)
		detail = installDetail(c.App, c.Entries, c.Removed, c.Sealed, "")
	}
	if action == "backup.config" { // the configuration holds sealed target secrets
		var c backupApproval
		_ = json.Unmarshal(b, &c)
		detail = fmt.Sprintf("%s: %s", c.What, strings.Join(c.Changes, "; "))
	}
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO approvals(action, target, payload, reason, requested_by, expires_at, tenant_id)
			VALUES ($1,$2,$3,$4,$5, now() + make_interval(secs => $6),
				CASE WHEN $8 OR $1 IN ('user.update', 'user.reset') AND (EXISTS(SELECT 1 FROM console_users WHERE email=$2 AND tenant_id IS NULL)
					OR EXISTS(SELECT 1 FROM local_admins WHERE 'local:' || name = $2 AND tenant_id IS NULL)) THEN NULL
				ELSE coalesce(nullif($7::bigint, 0), (SELECT tenant_id FROM devices WHERE id=$2), (SELECT tenant_id FROM console_users WHERE email=$2),
					(SELECT tenant_id FROM local_admins WHERE 'local:' || name = $2), 1) END)
			RETURNING id, tenant_id`,
			action, target, b, reason, sess.Email, approvalTTL.Seconds(), own, global).Scan(&id, &tenant)
		if err != nil {
			return err
		}
		// filed under the request's tenant, so its auditors see it
		return audit(withAuditTenant(ctx, derefTenant(tenant)), tx, sess.Email, "approval.request", target, fmt.Sprintf("#%d %s %s reason=%q", id, action, detail, reason))
	})
	if err != nil {
		return 0, err
	}
	s.notify(notice{Type: "approval.request", Severity: "warning", Title: "Approval requested: " + action + " " + target,
		Text: fmt.Sprintf("%s asks for %s on %s. Reason: %s. Another admin decides under Approvals within 24 hours.", sess.Email, action, target, firstNonEmpty(reason, "none given")),
		URL:  s.cfg.PublicURL + "/approvals", Tenant: derefTenant(tenant)}) // the tenant's channels and the global ones; 0 for global requests
	return id, nil
}

func derefTenant(t *int64) int64 {
	if t == nil {
		return 0
	}
	return *t
}

// errApproval is a refusal shown to the deciding admin.
type errApproval string

func (e errApproval) Error() string { return string(e) }

// expireApprovals ends pending requests and unused recovery views past
// their time, with an audit entry each.
func (s *Server) expireApprovals(ctx context.Context) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `UPDATE approvals SET status='expired', payload = CASE WHEN action = 'software.install' THEN payload - 'sealed' ELSE payload END
		WHERE (status = 'pending' OR status = 'approved' AND action IN ('recovery.view', 'remote_shell')) AND expires_at < now()
		RETURNING id, action, target, requested_by, tenant_id`)
	if err != nil {
		return err
	}
	type row struct {
		ID                  int64
		Action, Target, Req string
		Tenant              *int64
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return err
	}
	var drops []func()
	for _, a := range list {
		if err := audit(withAuditTenant(ctx, derefTenant(a.Tenant)), tx, "system", "approval.expire", a.Target, fmt.Sprintf("#%d %s requested by %s", a.ID, a.Action, a.Req)); err != nil {
			return err
		}
		if a.Action == "artifact.upload" {
			drop, err := s.dropUnapprovedUpload(ctx, tx, a.ID, a.Target)
			if err != nil {
				return err
			}
			drops = append(drops, drop)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, d := range drops {
		d()
	}
	return nil
}

// sameActor reports whether a request was made by the deciding admin:
// both sides are traced to every person behind them (an API token to its
// creator, a token made by a token to that one's creator, and so on), and
// to whoever received the secret of a token or the credentials of a local
// account (handed_to): an approver who was handed an identity cannot use it
// to decide alone, nor can the requester who holds a second account.
func (s *Server) sameActor(ctx context.Context, tx pgx.Tx, requestedBy, email string) bool {
	if requestedBy == email {
		return true
	}
	a, ok1 := actorPersons(ctx, tx, requestedBy)
	b, ok2 := actorPersons(ctx, tx, email)
	// an actor we cannot resolve never passes as someone else
	return !ok1 || !ok2 || slices.ContainsFunc(a, func(x string) bool {
		return slices.ContainsFunc(b, func(y string) bool { return strings.EqualFold(x, y) })
	})
}

// actorPersons lists the identities behind actor: itself, the creators and
// holders of an API token chain and the holders of local accounts.
func actorPersons(ctx context.Context, q querier, actor string) ([]string, bool) {
	out, todo := []string{}, []string{actor}
	for len(todo) > 0 {
		if len(out) > 20 {
			return nil, false
		}
		a := todo[0]
		todo = todo[1:]
		if slices.ContainsFunc(out, func(x string) bool { return strings.EqualFold(x, a) }) {
			continue
		}
		out = append(out, a)
		var holder *string
		if rest, ok := strings.CutPrefix(a, "api:"); ok {
			i := strings.LastIndexByte(rest, '#')
			if i < 0 {
				return nil, false
			}
			id, err := strconv.ParseInt(rest[i+1:], 10, 64)
			var creator string
			if err != nil || q.QueryRow(ctx, `SELECT created_by, handed_to FROM api_tokens WHERE id=$1`, id).Scan(&creator, &holder) != nil {
				return nil, false
			}
			todo = append(todo, creator)
		} else if name, ok := strings.CutPrefix(a, localPrefix); ok {
			if err := q.QueryRow(ctx, `SELECT handed_to FROM local_admins WHERE name=$1`, name).Scan(&holder); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, false
			}
		}
		if holder != nil && *holder != "" {
			todo = append(todo, *holder)
		}
	}
	return out, true
}

// rootActor returns the person behind an actor: "api:name#id" is replaced
// by the creator of token id until a person is reached.
func rootActor(ctx context.Context, q querier, actor string) (string, bool) {
	for range 10 {
		rest, ok := strings.CutPrefix(actor, "api:")
		if !ok {
			return actor, true
		}
		i := strings.LastIndexByte(rest, '#')
		if i < 0 {
			return "", false
		}
		id, err := strconv.ParseInt(rest[i+1:], 10, 64)
		if err != nil || q.QueryRow(ctx, `SELECT created_by FROM api_tokens WHERE id=$1`, id).Scan(&actor) != nil {
			return "", false
		}
	}
	return "", false
}

// globalRequest reports whether approving a acts beyond one tenant: the
// catalog, a global API token, a library item saved in the global view, a
// new global account. Changes of existing global accounts are checked
// against the account in decideApproval.
func globalRequest(a approval) bool {
	switch a.Action {
	case "settings.save", "backup.config":
		return true
	case "catalog.save", "catalog.assign", installAction: // tenant 1 apps and catalogs are global
		var p struct {
			Tenant int64 `json:"tenant"`
		}
		return json.Unmarshal(a.Payload, &p) != nil || p.Tenant <= defaultTenant
	case "user.add":
		var c userAddition
		return json.Unmarshal(a.Payload, &c) != nil || c.Tenant == nil
	case "token.add":
		var t tokenApproval
		return json.Unmarshal(a.Payload, &t) != nil || t.Tenant == nil
	case "library.save":
		var c itemApproval
		return json.Unmarshal(a.Payload, &c) != nil || c.Tenant == 0
	}
	return false
}

// payloadInTenant reports whether the tenant the payload of a creates its
// object in (0 global) is tenant, the one a was filed in (0 global).
func payloadInTenant(a approval, tenant int64) bool {
	switch a.Action {
	case "catalog.save", "catalog.assign", installAction: // tenant 1 rows are filed globally
		var p struct {
			Tenant int64 `json:"tenant"`
		}
		if json.Unmarshal(a.Payload, &p) != nil {
			return false
		}
		return p.Tenant == tenant || p.Tenant <= defaultTenant && tenant == 0
	case "token.add", "user.add", "exception.add", "library.save", "artifact.upload":
	default:
		return true
	}
	var p struct {
		Tenant *int64 `json:"tenant"`
	}
	return json.Unmarshal(a.Payload, &p) == nil && derefTenant(p.Tenant) == tenant
}

// requesterRefusal checks the requester of a again before it is approved:
// the approved action runs as the requester, who must still be allowed to
// ask for it now (an enabled account or valid token with the role it
// needs) and still see the device it is about. tenant is the request's.
// It returns the requester as it is now.
func (s *Server) requesterRefusal(ctx context.Context, a approval, tenant int64) (session, error) {
	need, device := "admin", false
	switch a.Action {
	case "recovery.view", "remote_shell":
		need, device = "helpdesk", true
	case "exception.add": // the helpdesk asks for exceptions too
		need = "helpdesk"
	case "command":
		device = true
		var c commandApproval
		if json.Unmarshal(a.Payload, &c) == nil && c.Type == "workload_action" {
			need = "workload"
		}
	case "device.retire":
		device = true
	case "catalog.save", "catalog.assign", installAction, "artifact.upload": // software managers file these too
		need = api.RoleSoftware
	}
	var req session
	if id, ok := tokenActorID(a.RequestedBy); ok {
		c, refusal, err := s.tokenCaller(ctx, "k.id=$1", id)
		if err != nil {
			return req, err
		}
		if refusal != "" || c.ReadOnly {
			return req, errApproval("the requester can no longer make this request")
		}
		req = c.sess()
	} else {
		var err error
		if req, err = s.accountSession(ctx, a.RequestedBy, tenant); err != nil {
			return req, errApproval("the requester can no longer make this request")
		}
	}
	allowed := roleCovers(req.Role, need)
	if need == "workload" {
		allowed = s.mayControlWorkloads(req.Role)
	}
	switch {
	case !allowed:
		return req, errApproval("the requester can no longer make this request")
	case device && !s.inScope(ctx, req, a.Target):
		return req, errApproval("the device is no longer in the requester's scope")
	}
	return req, nil
}

// sharedRequest reports a software request about something shared (it
// reaches every tenant): a shared catalog, app or upload, as filed or as
// stored now.
func sharedRequest(ctx context.Context, tx pgx.Tx, a approval) (bool, error) {
	var p struct {
		Catalog struct {
			Shared bool `json:"shared"`
		} `json:"catalog"`
		ID  int64 `json:"id"`
		App struct {
			ID     string `json:"id"`
			Shared bool   `json:"shared"`
		} `json:"app"`
		Entries []struct {
			CatalogID int64 `json:"catalog_id"`
		} `json:"entries"`
		Tenant int64 `json:"tenant"`
	}
	if err := json.Unmarshal(a.Payload, &p); err != nil {
		return false, err
	}
	var q string
	var args []any
	switch a.Action {
	case "catalog.assign":
		q, args = `SELECT $1 OR EXISTS(SELECT 1 FROM catalogs WHERE id=$2 AND shared)`, []any{p.Catalog.Shared, p.ID}
	case "catalog.save", installAction:
		cats := make([]int64, 0, len(p.Entries))
		for _, e := range p.Entries {
			cats = append(cats, e.CatalogID)
		}
		q, args = `SELECT $1 OR EXISTS(SELECT 1 FROM catalog_apps WHERE slug=$2 AND shared) OR EXISTS(SELECT 1 FROM catalogs WHERE id = ANY($3) AND shared)`,
			[]any{p.App.Shared, p.App.ID, cats}
	case "artifact.upload":
		q, args = `SELECT EXISTS(SELECT 1 FROM artifacts WHERE tenant_id=$1 AND sha256=$2 AND shared)`, []any{p.Tenant, a.Target}
	default:
		return false, nil
	}
	var shared bool
	err := tx.QueryRow(ctx, q, args...).Scan(&shared)
	return shared, err
}

// softwareDecides reports the requests a software manager may decide:
// catalog and software changes and uploads (section 14 of the 0.49
// design), never its
// own (sameActor) and never other actions.
func softwareDecides(action string) bool {
	return strings.HasPrefix(action, "catalog.") || strings.HasPrefix(action, "software.") || action == "artifact.upload"
}

// tokenActorID is the token id of an actor "api:name#id".
func tokenActorID(actor string) (int64, bool) {
	rest, ok := strings.CutPrefix(actor, "api:")
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(rest[strings.LastIndexByte(rest, '#')+1:], 10, 64)
	return id, err == nil
}

// decideApproval approves or rejects a pending request for the console and
// the admin API, with the decider's reason (may be empty). It returns new
// local credentials (shown once to the approver) and notifications to send
// after the commit.
func (s *Server) decideApproval(ctx context.Context, sess session, id int64, op, reason string) (creds string, notices []func(), err error) {
	if utf8.RuneCountInString(reason) > 500 {
		return "", nil, errApproval("reason: up to 500 characters")
	}
	err = func() error {
		tx, err := s.db.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		var a approval
		var tenant *int64
		tcond, targs := tenantCond(sess, "tenant_id", 1)
		if sess.Role == api.RoleSoftware && !sess.TenantOnly() { // as approvalCond: requests of other tenants are not found
			tcond += " AND (tenant_id = 1 OR tenant_id IS NULL)"
		}
		err = tx.QueryRow(ctx, `SELECT id, action, target, payload, reason, requested_by, status, decided_by, decided_at, created_at, expires_at, tenant_id
			FROM approvals WHERE id=$1 AND `+tcond+` FOR UPDATE`, append([]any{id}, targs...)...).Scan(&a.ID, &a.Action, &a.Target, &a.Payload, &a.Reason, &a.RequestedBy, &a.Status,
			&a.DecidedBy, &a.DecidedAt, &a.CreatedAt, &a.ExpiresAt, &tenant)
		if err != nil {
			return err
		}
		// a global decider's steps are filed under the request's tenant
		ctx := withAuditTenant(ctx, derefTenant(tenant))
		switch {
		case a.Status != "pending":
			return errApproval("this request was decided already")
		case time.Now().After(a.ExpiresAt):
			return errApproval("this request has expired")
		case s.sameActor(ctx, tx, a.RequestedBy, sess.Email):
			return errApproval("you cannot decide your own request")
		case sess.Role == api.RoleSoftware && !softwareDecides(a.Action):
			return errApproval("a software manager decides software requests only")
		case sess.Role == api.RoleSoftware && !sess.TenantOnly() && (derefTenant(tenant) > defaultTenant || !payloadInTenant(a, defaultTenant) && !payloadInTenant(a, 0)):
			return errApproval("a global software manager decides requests of the default tenant only")
		case sess.Tenant != 0 && (globalRequest(a) || (a.Action == "user.update" || a.Action == "user.reset") && !s.userInTenant(ctx, sess, a.Target)):
			// stored under tenant 1 (or the tenant its name matched), but
			// approving it acts for every tenant
			return errApproval("a global request is decided in the global view")
		case op == "approve" && !payloadInTenant(a, derefTenant(tenant)):
			// what it creates would land in another tenant than the one
			// whose admins decide it
			return errApproval("this request names another tenant than the one it was filed in")
		}
		if sess.Role == api.RoleSoftware {
			// shared objects reach every tenant: only an admin decides them
			shared, err := sharedRequest(ctx, tx, a)
			if err != nil {
				return err
			}
			if shared {
				return errApproval("a shared change is decided by an administrator")
			}
		}
		var requester session
		if op == "approve" {
			if requester, err = s.requesterRefusal(ctx, a, derefTenant(tenant)); err != nil {
				return err
			}
		}
		status, expires := "rejected", a.ExpiresAt
		if op != "approve" && a.Action == "artifact.upload" {
			drop, err := s.dropUnapprovedUpload(ctx, tx, a.ID, a.Target)
			if err != nil {
				return err
			}
			notices = append(notices, drop)
		}
		if op == "approve" {
			status = "approved"
			switch a.Action {
			case "command":
				var c commandApproval
				if err := json.Unmarshal(a.Payload, &c); err != nil {
					return err
				}
				var active bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM devices WHERE id=$1 AND NOT retired)`, a.Target).Scan(&active); err != nil {
					return err
				}
				if !active {
					return errApproval("the device is retired or deleted")
				}
				cmdID, err := s.insertCommand(ctx, tx, a.Target, c.Type, c.Payload, a.RequestedBy)
				if errors.Is(err, errDeviceWiped) {
					return errApproval(errDeviceWiped.Msg)
				}
				if err != nil {
					return err
				}
				detail := truncate(c.Payload, 2000)
				if c.Type == "wipe" {
					detail = wipeMethod(ctx, tx, a.Target)
				}
				if err := audit(ctx, tx, a.RequestedBy, "command."+c.Type, a.Target, fmt.Sprintf("command %d ", cmdID)+detail+fmt.Sprintf(" (approval #%d by %s)", a.ID, sess.Email)); err != nil {
					return err
				}
				notices = append(notices, func() { s.notifyCommand(a.RequestedBy, a.Target, c.Type) })
			case "device.retire": // apiDeviceRetire and bulk retire under four eyes
				ok, err := retireTx(ctx, tx, a.Target)
				if err != nil {
					return err
				}
				if !ok {
					return errApproval("the device is retired or deleted")
				}
				if err := audit(ctx, tx, a.RequestedBy, "device.retire", a.Target, fmt.Sprintf("client certificate revoked (approval #%d by %s)", a.ID, sess.Email)); err != nil {
					return err
				}
			case "user.update":
				var c userChange
				if err := json.Unmarshal(a.Payload, &c); err != nil {
					return err
				}
				old, err := s.currentRole(ctx, a.Target)
				if err != nil {
					return err
				}
				if c.Base != nil {
					now, err := s.storedUserChange(ctx, a.Target)
					if err != nil {
						return err
					}
					if now.String() != c.Base.String() {
						return errApproval("the account changed since this request; approving it would undo that change. Reject it and file it again.")
					}
				}
				if err := s.applyUserChange(ctx, tx, a.Target, c); err != nil {
					return errApproval(err.Error())
				}
				if err := audit(ctx, tx, a.RequestedBy, "user.update", a.Target, c.String()+fmt.Sprintf(" (approval #%d by %s)", a.ID, sess.Email)); err != nil {
					return err
				}
				if old != c.Role {
					notices = append(notices, func() { s.notifyRoleChange(ctx, a.RequestedBy, a.Target, old, c.Role, sess.Email) })
				}
			case "user.add":
				var c userAddition
				if err := json.Unmarshal(a.Payload, &c); err != nil {
					return err
				}
				if creds, err = c.apply(ctx, tx, s.sessionKeys(), sess.Email); err != nil {
					return errApproval(err.Error())
				}
				if err := audit(ctx, tx, a.RequestedBy, "user.add", a.Target, c.Kind+" "+c.Role+fmt.Sprintf(" (approval #%d by %s)", a.ID, sess.Email)); err != nil {
					return err
				}
			case "user.reset":
				name := strings.TrimPrefix(a.Target, localPrefix)
				if creds, err = localReset(ctx, tx, s.sessionKeys(), name, sess.Email); err != nil {
					return errApproval(err.Error())
				}
				if err := audit(ctx, tx, a.RequestedBy, "user.reset", a.Target, fmt.Sprintf("new credentials and TOTP (approval #%d by %s)", a.ID, sess.Email)); err != nil {
					return err
				}
			case "library.save":
				if err := applyItemApproval(ctx, tx, a, sess.Email); err != nil {
					return err
				}
			case "catalog.save":
				if err := s.applyCatalogApproval(ctx, tx, a, sess.Email); err != nil {
					return err
				}
			case "catalog.assign": // catalogs.go
				if err := s.applyCatalogAssignApproval(ctx, tx, a, sess.Email, requester.Role); err != nil {
					return err
				}
			case installAction: // installers.go
				if err := s.applyInstallApproval(ctx, tx, a, sess.Email); err != nil {
					return err
				}
			case "settings.save": // applied under the settings locks; on a refusal the request stays pending
				if err := s.applySettingsApproval(ctx, sess, a); err != nil {
					var ue *userError
					if errors.As(err, &ue) {
						return errApproval(ue.Msg)
					}
					return err
				}
			case "backup.config": // backup_web.go; on a refusal the request stays pending
				if err := s.applyBackupApproval(ctx, sess, a); err != nil {
					var ue *userError
					if errors.As(err, &ue) {
						return errApproval(ue.Msg)
					}
					return err
				}
			case "token.add":
				if creds, err = applyTokenApproval(ctx, tx, a, sess.Email); err != nil {
					return err
				}
			case "exception.add":
				if err := applyExceptionApproval(ctx, tx, a, sess.Email); err != nil {
					return err
				}
			case "artifact.upload": // the upload becomes installable (packages.go)
				var c struct {
					Tenant int64 `json:"tenant"`
				}
				if err := json.Unmarshal(a.Payload, &c); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE artifacts SET approved_by=$3 WHERE tenant_id=$1 AND sha256=$2 AND approved_by IS NULL`, c.Tenant, a.Target, sess.Email); err != nil {
					return err
				}
			case "recovery.view", "remote_shell":
				expires = time.Now().Add(viewWindow) // the requester opens the key or shell within the hour
			default:
				return fmt.Errorf("unknown approval action %q", a.Action)
			}
		}
		// sealed secret values of an installer request end with it: stored with the app or dropped
		if _, err := tx.Exec(ctx, `UPDATE approvals SET status=$2, decided_by=$3, decided_at=now(), expires_at=$4, decision_reason=$5,
			payload = CASE WHEN action = 'software.install' THEN payload - 'sealed' ELSE payload END WHERE id=$1`,
			a.ID, status, sess.Email, expires, reason); err != nil {
			return err
		}
		detail := fmt.Sprintf("#%d %s requested by %s", a.ID, a.Action, a.RequestedBy)
		if reason != "" {
			detail += fmt.Sprintf(" reason=%q", reason)
		}
		if err := audit(ctx, tx, sess.Email, "approval."+op, a.Target, detail); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}()
	return creds, notices, err
}
