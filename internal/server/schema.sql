-- Idempotent schema applied at startup under an advisory lock; data conversions run in Go at startup (library.go migrate).

-- marks this transaction as run by a binary that knows the restore guard
-- (guardOldBinaries, server.go); schema.sql of 0.46 and older lacks it
SELECT set_config('limdm.restore_guard', 'v1', true);

-- Reusable configuration building blocks (one declaration type each).
CREATE TABLE IF NOT EXISTS library_items (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    type        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    payload     JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Assignment maps: a tree of assign / if nodes, optionally inheriting from a parent.
CREATE TABLE IF NOT EXISTS blueprints (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS parent_id BIGINT REFERENCES blueprints(id) ON DELETE SET NULL;
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS tree JSONB NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS devices (
    id             TEXT PRIMARY KEY,
    cert_serial    TEXT NOT NULL,           -- only this client certificate is accepted
    cert_not_after TIMESTAMPTZ NOT NULL,
    hostname       TEXT NOT NULL DEFAULT '',
    machine_id     TEXT NOT NULL DEFAULT '',
    users          JSONB NOT NULL DEFAULT '[]',
    agent_version  TEXT NOT NULL DEFAULT '',
    inventory      JSONB NOT NULL DEFAULT '{}',
    checks         JSONB NOT NULL DEFAULT '[]',
    decl_status    JSONB NOT NULL DEFAULT '[]',
    status_hash    TEXT NOT NULL DEFAULT '',
    packages       JSONB NOT NULL DEFAULT '[]',
    packages_hash  TEXT NOT NULL DEFAULT '',
    failing        INT NOT NULL DEFAULT 0,
    enrolled_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen      TIMESTAMPTZ,
    retired        BOOLEAN NOT NULL DEFAULT false
);

-- One blueprint per device; NULL means the blueprint named 'default'.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS blueprint_id BIGINT REFERENCES blueprints(id) ON DELETE SET NULL;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT '{}';

-- Directory: people and groups from SCIM or Google Workspace.
CREATE TABLE IF NOT EXISTS dir_users (
    id           BIGSERIAL PRIMARY KEY,
    external_id  TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL, -- scim | google
    user_name    TEXT NOT NULL,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    department   TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL DEFAULT '',
    active       BOOLEAN NOT NULL DEFAULT true,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS dir_groups (
    id          BIGSERIAL PRIMARY KEY,
    external_id TEXT NOT NULL,
    source      TEXT NOT NULL,
    name        TEXT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, external_id)
);
CREATE TABLE IF NOT EXISTS dir_members (
    group_id BIGINT NOT NULL REFERENCES dir_groups(id) ON DELETE CASCADE,
    user_id  BIGINT NOT NULL REFERENCES dir_users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
-- A device without an explicit blueprint gets the one of its primary user's group.
CREATE TABLE IF NOT EXISTS blueprint_group_assignments (
    group_id     BIGINT PRIMARY KEY REFERENCES dir_groups(id) ON DELETE CASCADE,
    blueprint_id BIGINT NOT NULL REFERENCES blueprints(id) ON DELETE CASCADE,
    priority     INT NOT NULL DEFAULT 100
);
-- Compliance policy state: since when failing, end of grace, last webhook, policy lock.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS noncompliant_since TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS grace_until TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS notified_at TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS auto_locked BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS primary_user_id BIGINT REFERENCES dir_users(id) ON DELETE SET NULL;

-- History for charts: per device at most every 15 minutes, fleet once a day; 30 days kept.
CREATE TABLE IF NOT EXISTS device_metrics (
    device_id     TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    at            TIMESTAMPTZ NOT NULL,
    mem_used_mb   BIGINT NOT NULL,
    mem_total_mb  BIGINT NOT NULL,
    root_used_pct REAL NOT NULL,
    load1         REAL NOT NULL,
    PRIMARY KEY (device_id, at)
);
CREATE TABLE IF NOT EXISTS fleet_history (
    day           DATE PRIMARY KEY,
    compliant     INT NOT NULL,
    noncompliant  INT NOT NULL,
    in_grace      INT NOT NULL,
    stale         INT NOT NULL,
    pending       INT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS enroll_tokens (
    token_hash   BYTEA PRIMARY KEY,
    note         TEXT NOT NULL DEFAULT '',
    blueprint_id BIGINT REFERENCES blueprints(id) ON DELETE CASCADE,
    uses_left    INT NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_by   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commands (
    id         BIGSERIAL PRIMARY KEY,
    device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    type       TEXT NOT NULL,
    payload    TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'pending', -- pending | sent | ok | failed | expired
    output     TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS commands_device_status ON commands(device_id, status);

-- Fallback admin accounts when no OIDC provider is available. Password (argon2id)
-- and TOTP are both required; credentials are generated by `limdm-server local-admin`.
CREATE TABLE IF NOT EXISTS local_admins (
    name           TEXT PRIMARY KEY,
    role           TEXT NOT NULL CHECK (role IN ('admin', 'helpdesk', 'auditor')),
    password_hash  TEXT NOT NULL,
    totp_secret    TEXT NOT NULL,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    failures       INT NOT NULL DEFAULT 0,
    locked_until   TIMESTAMPTZ,
    disabled       BOOLEAN NOT NULL DEFAULT false,
    last_login     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- OIDC console users; the environment lists only seed this table.
CREATE TABLE IF NOT EXISTS console_users (
    email      TEXT PRIMARY KEY,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'helpdesk', 'auditor')),
    disabled   BOOLEAN NOT NULL DEFAULT false,
    last_login TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Settings edited in the UI (secrets sealed with a key derived from LIMDM_SESSION_KEY).
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Append only, hash chained audit trail (ISO 27001 A.8.15, BSI OPS.1.1.5).
CREATE TABLE IF NOT EXISTS audit_log (
    id      BIGSERIAL PRIMARY KEY,
    at      TIMESTAMPTZ NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL DEFAULT '',
    detail  TEXT NOT NULL DEFAULT '',
    prev    BYTEA NOT NULL,
    hash    BYTEA NOT NULL
);

-- UPDATE and TRUNCATE are refused always; DELETE only inside a transaction
-- that set limdm.retention (the audit retention job, retention.go), which
-- records a signed cut so the remaining chain stays verifiable.
CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('limdm.retention', true) = 'on' THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'audit_log is append only';
END $$;

DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log;
CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

CREATE TABLE IF NOT EXISTS recovery_keys (
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    uuid        TEXT NOT NULL,
    device_path TEXT NOT NULL,
    sealed      BYTEA NOT NULL,
    escrowed_at TIMESTAMPTZ NOT NULL,
    viewed_at   TIMESTAMPTZ,
    viewed_by   TEXT,
    rotate      BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (device_id, uuid)
);

ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS totp_pending TEXT;

CREATE TABLE IF NOT EXISTS local_recovery_codes (
    name    TEXT NOT NULL REFERENCES local_admins(name) ON DELETE CASCADE,
    hash    TEXT NOT NULL,
    used_at TIMESTAMPTZ,
    PRIMARY KEY (name, hash)
);

-- Indexes for check in and console paths (lookups by member, inactive directory
-- users, blueprint and primary user, metric retention).
CREATE INDEX IF NOT EXISTS dir_members_user ON dir_members(user_id, group_id);
CREATE INDEX IF NOT EXISTS dir_users_inactive ON dir_users(email) WHERE NOT active;
CREATE INDEX IF NOT EXISTS dir_users_scim_username ON dir_users(lower(user_name)) WHERE source = 'scim';
CREATE INDEX IF NOT EXISTS dir_users_source_ext ON dir_users(source, external_id);
CREATE INDEX IF NOT EXISTS devices_blueprint ON devices(blueprint_id);
CREATE INDEX IF NOT EXISTS devices_primary_user ON devices(primary_user_id);
CREATE INDEX IF NOT EXISTS device_metrics_at ON device_metrics USING brin(at);
-- last_seen and status updates change no indexed column: leave room for HOT updates
ALTER TABLE devices SET (fillfactor = 70);

-- Certificate renewal: the new serial is pending until the device first uses
-- it, so a lost renewal response cannot lock the device out.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS pending_serial TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS pending_not_after TIMESTAMPTZ;

-- People deleted from the directory (SCIM DELETE) must lose their device
-- accounts like deactivated ones: a tombstone remembers the email until the
-- person is provisioned again. Triggers cover every write path.
CREATE TABLE IF NOT EXISTS dir_tombstones (
    email      TEXT PRIMARY KEY,
    removed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Console users seeded from LIMDM_ADMINS / LIMDM_AUDITORS are disabled at start
-- once they are no longer listed; users edited in the console are not.
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS from_env BOOLEAN NOT NULL DEFAULT false;

-- Session generation: bumped on sign out, credential changes, reset, role
-- change and disable; sessions issued under an older generation end.
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS session_gen BIGINT NOT NULL DEFAULT 0;
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS session_gen BIGINT NOT NULL DEFAULT 0;

-- Last tamper event reported by the agent or its watchdog.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tampered_at TIMESTAMPTZ;

-- Routine agent events (changes made, desktop logins) are high volume; they
-- live here instead of the hash chained audit log, append only, one multi row
-- insert per check in and no global lock. Security events (tamper, escrow,
-- command results, enrollment) stay in audit_log. Kept 365 days.
CREATE TABLE IF NOT EXISTS device_events (
    id        BIGSERIAL PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    at        TIMESTAMPTZ NOT NULL,
    detail    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS device_events_device ON device_events(device_id, id DESC);
CREATE INDEX IF NOT EXISTS device_events_at ON device_events USING brin(at);
CREATE OR REPLACE FUNCTION device_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'device_events is append only'; END $$;
DROP TRIGGER IF EXISTS device_events_append_only ON device_events;
CREATE TRIGGER device_events_append_only BEFORE UPDATE ON device_events
    FOR EACH ROW EXECUTE FUNCTION device_events_append_only();

-- Columns for list views, computed once on write instead of detoasting the
-- inventory and check JSON of every device on every page view.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS os_name TEXT GENERATED ALWAYS AS (coalesce(inventory->>'os_name', '')) STORED;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS desktop TEXT GENERATED ALWAYS AS (coalesce(inventory->>'desktop', '')) STORED;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS memory_mb BIGINT GENERATED ALWAYS AS (coalesce((inventory->>'memory_mb')::bigint, 0)) STORED;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS checks_count INT GENERATED ALWAYS AS (CASE WHEN jsonb_typeof(checks) = 'array' THEN jsonb_array_length(checks) ELSE 0 END) STORED;

-- Last verified position of the audit hash chain (incremental verification).
CREATE TABLE IF NOT EXISTS audit_checkpoint (
    one         BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    last_id     BIGINT NOT NULL,
    last_hash   BYTEA NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL
);

-- Agent releases fetched from GitHub; devices get the newest unblocked one,
-- spread over a window from fetched_at (agentupdates.go).
CREATE TABLE IF NOT EXISTS agent_releases (
    version        TEXT PRIMARY KEY,
    published_at   TIMESTAMPTZ NOT NULL,
    fetched_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    sums           TEXT NOT NULL,
    sums_sig       TEXT NOT NULL DEFAULT '',
    approved_at    TIMESTAMPTZ, -- unused since 0.28 (no approval step), kept so 0.27 still runs
    approved_by    TEXT,
    blocked        BOOLEAN NOT NULL DEFAULT false,
    blocked_reason TEXT NOT NULL DEFAULT ''
);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS update_requested BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS update_state TEXT NOT NULL DEFAULT '';   -- offered, ok, failed, rolled_back
ALTER TABLE devices ADD COLUMN IF NOT EXISTS update_version TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS update_at TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS update_target TEXT NOT NULL DEFAULT '';  -- version an admin picked for this device
ALTER TABLE devices ADD COLUMN IF NOT EXISTS external_ip TEXT NOT NULL DEFAULT '';   -- peer address of the last check in
ALTER TABLE devices ADD COLUMN IF NOT EXISTS geo JSONB;                              -- location of external_ip (geo.go)
ALTER TABLE devices ADD COLUMN IF NOT EXISTS geo_at TIMESTAMPTZ;

-- Software catalog (self service, catalog.go). sources and detect hold the
-- api.AppSource list and extra package names; scope lists blueprint IDs
-- (empty: every device).
CREATE TABLE IF NOT EXISTS catalog_apps (
    slug        TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT '',
    mode        TEXT NOT NULL DEFAULT 'available',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    sources     JSONB NOT NULL,
    detect      TEXT[] NOT NULL DEFAULT '{}',
    scope       BIGINT[] NOT NULL DEFAULT '{}',
    icon        BYTEA,
    icon_tried  TIMESTAMPTZ,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS catalog_requests (
    id          BIGSERIAL PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    app         TEXT NOT NULL REFERENCES catalog_apps(slug) ON DELETE CASCADE,
    username    TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending', -- pending | approved | denied
    decided_by  TEXT,
    decided_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS catalog_requests_device ON catalog_requests(device_id, app, created_at DESC);

-- Flatpak remotes IT manages (software catalog): allowed ones are added on
-- devices, blocked ones disabled; catalog_only remotes get the catalog filter.
CREATE TABLE IF NOT EXISTS catalog_remotes (
    name         TEXT PRIMARY KEY,
    url          TEXT NOT NULL,
    title        TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'allowed',
    catalog_only BOOLEAN NOT NULL DEFAULT true,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- requests for Flatpaks outside the catalog: app is set when approved
ALTER TABLE catalog_requests ALTER COLUMN app DROP NOT NULL;
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS flatpak TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS remote TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS app_name TEXT NOT NULL DEFAULT '';

-- icon hash computed once per write, not per catalog query and check in
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS icon_hash TEXT GENERATED ALWAYS AS (coalesce(encode(sha256(icon), 'hex'), '')) STORED;

-- Ed25519 signature of each command (command.key), checked by the agent
ALTER TABLE commands ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';

-- Ed25519 signature of each library item (command.key), checked before delivery
ALTER TABLE library_items ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';

-- Notification channels (email, Slack, Discord, webhook); secret is sealed
CREATE TABLE IF NOT EXISTS notification_channels (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('email', 'slack', 'discord', 'webhook')),
    config     JSONB NOT NULL DEFAULT '{}',
    secret     TEXT NOT NULL DEFAULT '',
    events     TEXT[] NOT NULL DEFAULT '{}',
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS notification_log (
    id         BIGSERIAL PRIMARY KEY,
    channel_id BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    event      TEXT NOT NULL,
    ok         BOOLEAN NOT NULL,
    error      TEXT NOT NULL DEFAULT '',
    at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notification_log_channel ON notification_log(channel_id, id DESC);
-- the one off repair of checks and decl_status is migration 9 (library.go)
-- users of a device already reported as disabled (notified once)
ALTER TABLE devices ADD COLUMN IF NOT EXISTS users_disabled TEXT[] NOT NULL DEFAULT '{}';
-- addresses a directory user had before (renames, domain moves): device user
-- lists still name the old one, and a later suspension must reach it
ALTER TABLE dir_users ADD COLUMN IF NOT EXISTS previous_emails TEXT[] NOT NULL DEFAULT '{}';
CREATE OR REPLACE FUNCTION dir_users_previous_email() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF lower(OLD.email) <> lower(NEW.email) AND NOT lower(OLD.email) = ANY(NEW.previous_emails) THEN
        NEW.previous_emails := array_append(NEW.previous_emails, lower(OLD.email));
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS dir_users_previous_email ON dir_users;
CREATE TRIGGER dir_users_previous_email BEFORE UPDATE OF email ON dir_users
    FOR EACH ROW EXECUTE FUNCTION dir_users_previous_email();
CREATE OR REPLACE FUNCTION dir_users_tombstone() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        INSERT INTO dir_tombstones(email) SELECT DISTINCT e FROM unnest(array_append(OLD.previous_emails, lower(OLD.email))) e
            ON CONFLICT (email) DO UPDATE SET removed_at = now();
        RETURN OLD;
    END IF;
    DELETE FROM dir_tombstones WHERE email = lower(NEW.email);
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS dir_users_tombstone ON dir_users;
CREATE TRIGGER dir_users_tombstone AFTER INSERT OR UPDATE OF email OR DELETE ON dir_users
    FOR EACH ROW EXECUTE FUNCTION dir_users_tombstone();

-- W3
CREATE OR REPLACE FUNCTION rows_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% is append only', TG_TABLE_NAME; END $$;
-- Catalog version of the device's last check report (evidence export).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS catalog_version TEXT NOT NULL DEFAULT '';

-- Compliance history: one row per change of a check result (devices report
-- only changes). Pruned after 365 days like device_events, keeping the last
-- row before the cutoff so the state at any date stays known.
CREATE TABLE IF NOT EXISTS compliance_changes (
    id              BIGSERIAL PRIMARY KEY,
    device_id       TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    at              TIMESTAMPTZ NOT NULL,
    check_id        TEXT NOT NULL,
    status          TEXT NOT NULL, -- pass | fail | na | excepted | advisory | removed
    detail          TEXT NOT NULL DEFAULT '',
    catalog_version TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS compliance_changes_device ON compliance_changes(device_id, check_id, id);
CREATE INDEX IF NOT EXISTS compliance_changes_at ON compliance_changes USING brin(at);
DROP TRIGGER IF EXISTS compliance_changes_append_only ON compliance_changes;
CREATE TRIGGER compliance_changes_append_only BEFORE UPDATE ON compliance_changes
    FOR EACH ROW EXECUTE FUNCTION rows_append_only();
-- the baseline for devices that reported before the history existed is
-- migration 9 (library.go)

-- Versions of library items and blueprints: every save, rollback and delete
-- (the deleted payload stays). No foreign key, versions outlive the object.
CREATE TABLE IF NOT EXISTS library_item_versions (
    id          BIGSERIAL PRIMARY KEY,
    item_id     BIGINT NOT NULL,
    version     INT NOT NULL,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    payload     JSONB NOT NULL,
    signature   TEXT NOT NULL DEFAULT '',
    deleted     BOOLEAN NOT NULL DEFAULT false,
    note        TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (item_id, version)
);
CREATE TABLE IF NOT EXISTS blueprint_versions (
    id           BIGSERIAL PRIMARY KEY,
    blueprint_id BIGINT NOT NULL,
    version      INT NOT NULL,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    parent_id    BIGINT,
    tree         JSONB NOT NULL,
    deleted      BOOLEAN NOT NULL DEFAULT false,
    note         TEXT NOT NULL DEFAULT '',
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (blueprint_id, version)
);
DROP TRIGGER IF EXISTS library_item_versions_append_only ON library_item_versions;
CREATE TRIGGER library_item_versions_append_only BEFORE UPDATE OR DELETE ON library_item_versions
    FOR EACH ROW EXECUTE FUNCTION rows_append_only();
DROP TRIGGER IF EXISTS blueprint_versions_append_only ON blueprint_versions;
CREATE TRIGGER blueprint_versions_append_only BEFORE UPDATE OR DELETE ON blueprint_versions
    FOR EACH ROW EXECUTE FUNCTION rows_append_only();
-- the baseline version of blueprints saved before versioning existed is
-- migration 10 (library.go); library items get theirs at startup in server.go
-- W2
-- Four eyes approvals: a second admin approves wipe, lost mode, scripts, role
-- changes and (optionally) recovery key views before they run.
CREATE TABLE IF NOT EXISTS approvals (
    id           BIGSERIAL PRIMARY KEY,
    action       TEXT NOT NULL,             -- command | user.update | recovery.view
    target       TEXT NOT NULL,             -- device id or console login
    payload      JSONB NOT NULL DEFAULT '{}',
    reason       TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending', -- pending | approved | rejected | expired | used
    decided_by   TEXT,
    decided_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status, expires_at);
-- Role scopes: helpdesk and auditor accounts limited to device tags or
-- directory group names; empty means every device. Roles taken from
-- directory groups (from_group) are derived again on every request.
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS scope_tags TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS scope_groups TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS from_group BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS oidc_groups TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS scope_tags TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS scope_groups TEXT[] NOT NULL DEFAULT '{}';
-- Risk acceptance: exceptions with reason, owner, approver and expiry; only
-- active ones reach the agents (merged into the compliance declaration).
CREATE TABLE IF NOT EXISTS risk_exceptions (
    id         BIGSERIAL PRIMARY KEY,
    check_id   TEXT NOT NULL,
    mode       TEXT NOT NULL CHECK (mode IN ('exclude', 'advisory')),
    tag        TEXT NOT NULL DEFAULT '',   -- '' = every device
    reason     TEXT NOT NULL,
    owner      TEXT NOT NULL,
    approver   TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
-- Retention: rows of audit_log and device_events are deleted only by the
-- retention job and the device deletion, which set limdm.retention for their
-- transaction (audit_log_immutable above). audit_cut records where the chain
-- starts after a prune, with an HMAC under the audit chain key, so the
-- remaining chain stays verifiable.
CREATE OR REPLACE FUNCTION device_events_retention_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('limdm.retention', true) = 'on' THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'device_events rows are deleted by the retention job only';
END $$;
DROP TRIGGER IF EXISTS device_events_retention_only ON device_events;
CREATE TRIGGER device_events_retention_only BEFORE DELETE OR TRUNCATE ON device_events
    FOR EACH STATEMENT EXECUTE FUNCTION device_events_retention_only();
CREATE TABLE IF NOT EXISTS audit_cut (
    one       BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    last_id   BIGINT NOT NULL,
    last_hash BYTEA NOT NULL,
    mac       BYTEA NOT NULL,
    cut_at    TIMESTAMPTZ NOT NULL
);
-- W4
-- limdm_version_key turns a package version into numbers for comparing:
-- the epoch is dropped and every run of digits is one element, so
-- '1:3.0.13-1~deb12u1' becomes {3,0,13,1,12,1}
CREATE OR REPLACE FUNCTION limdm_version_key(v text) RETURNS numeric[] LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(array_agg(m.x[1]::numeric ORDER BY m.n), '{}')
    FROM regexp_matches(regexp_replace(coalesce(v, ''), '^[0-9]+:', ''), '[0-9]+', 'g') WITH ORDINALITY AS m(x, n)
$$;
-- tokens for the admin REST API and the metrics endpoint; only the hash is stored
CREATE TABLE IF NOT EXISTS api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    prefix       TEXT NOT NULL,
    token_hash   BYTEA NOT NULL UNIQUE,
    role         TEXT NOT NULL CHECK (role IN ('admin', 'helpdesk', 'auditor', 'metrics')),
    read_only    BOOLEAN NOT NULL DEFAULT false,
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
-- E1
-- EAP-TLS device certificates issued by the network CA. No foreign key: a
-- revoked certificate stays on the CRL until it expires, also when the
-- device record is gone.
CREATE TABLE IF NOT EXISTS network_certs (
    serial        TEXT PRIMARY KEY,
    device_id     TEXT NOT NULL,
    subject       TEXT NOT NULL,
    sans          TEXT NOT NULL DEFAULT '',
    not_before    TIMESTAMPTZ NOT NULL,
    not_after     TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    revoke_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS network_certs_device ON network_certs(device_id);
-- integration v0.16.0
-- device scope of helpdesk and auditor API tokens (tags, as for console users)
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS scope_tags TEXT[] NOT NULL DEFAULT '{}';
-- W1
-- Structured results of script commands and recurring scripts (newest 200 per device).
CREATE TABLE IF NOT EXISTS script_results (
    id          BIGSERIAL PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    command_id  BIGINT,
    name        TEXT NOT NULL DEFAULT '',
    exit_code   INTEGER NOT NULL,
    stdout      TEXT NOT NULL DEFAULT '',
    stderr      TEXT NOT NULL DEFAULT '',
    started_at  TIMESTAMPTZ NOT NULL,
    ended_at    TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS script_results_device ON script_results(device_id, id);
-- Log bundles of the diagnostics command (newest 10 per device), downloaded by admins and helpdesk.
CREATE TABLE IF NOT EXISTS diagnostics (
    command_id BIGINT PRIMARY KEY,
    device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    content    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS diagnostics_device ON diagnostics(device_id, command_id);
-- E3
-- remote shell sessions: who opened which shell on which device, and its output
CREATE TABLE IF NOT EXISTS shell_sessions (
    id           TEXT PRIMARY KEY,
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    command_id   BIGINT,
    requested_by TEXT NOT NULL,
    local_user   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    connected_at TIMESTAMPTZ,
    ended_at     TIMESTAMPTZ,
    end_reason   TEXT NOT NULL DEFAULT '',
    transcript   BYTEA NOT NULL DEFAULT '',
    truncated    BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS shell_sessions_device ON shell_sessions(device_id, created_at DESC);
-- E4c
-- running server instances (high availability): heartbeat every 10 s; a
-- remote shell runs on the instance that started it
CREATE TABLE IF NOT EXISTS server_instances (
    id         TEXT PRIMARY KEY,
    hostname   TEXT NOT NULL DEFAULT '',
    version    TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE shell_sessions ADD COLUMN IF NOT EXISTS instance TEXT NOT NULL DEFAULT '';
-- every instance reloads the console settings when one of them saves them
CREATE OR REPLACE FUNCTION settings_notify() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('limdm_settings', NEW.key);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS settings_notify ON settings;
CREATE TRIGGER settings_notify AFTER INSERT OR UPDATE ON settings FOR EACH ROW EXECUTE FUNCTION settings_notify();
-- syslog forwarding position, so a new leader continues where the last one stopped
CREATE TABLE IF NOT EXISTS syslog_cursor (
    stream  TEXT PRIMARY KEY,
    last_id BIGINT NOT NULL
);
-- schema versions applied to this database, checked by /readyz
CREATE TABLE IF NOT EXISTS schema_applied (
    hash       TEXT PRIMARY KEY,
    version    TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- E4a
-- Multi tenancy: every company of an MSP or a group is a tenant. Tenant 1
-- ("Default") owns all data from before tenants existed and the global
-- objects; installs with one company never see more. Console users, API
-- tokens and notification channels with a NULL tenant are global (super
-- admins, all tenants). Audit entries with a NULL tenant are global entries.
CREATE TABLE IF NOT EXISTS tenants (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    disabled     BOOLEAN NOT NULL DEFAULT false,
    company_name TEXT NOT NULL DEFAULT '',
    logo         BYTEA NOT NULL DEFAULT '',
    color        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO tenants(id, name) VALUES (1, 'Default') ON CONFLICT DO NOTHING;
SELECT setval(pg_get_serial_sequence('tenants', 'id'), (SELECT max(id) FROM tenants));
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE enroll_tokens ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE library_items ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE library_items ADD COLUMN IF NOT EXISTS shared BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS shared BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE risk_exceptions ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE network_certs ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE device_events ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE compliance_changes ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id);
ALTER TABLE console_users ADD COLUMN IF NOT EXISTS tenant_id BIGINT REFERENCES tenants(id);
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS tenant_id BIGINT REFERENCES tenants(id);
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS tenant_id BIGINT REFERENCES tenants(id);
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS tenant_id BIGINT REFERENCES tenants(id);
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS tenant_id BIGINT;
-- the default blueprint applies to every device without one, in every tenant
UPDATE blueprints SET shared = true WHERE name = 'default' AND tenant_id = 1 AND NOT shared;
CREATE INDEX IF NOT EXISTS devices_tenant ON devices(tenant_id);
CREATE INDEX IF NOT EXISTS audit_log_tenant ON audit_log(tenant_id, id) WHERE tenant_id IS NOT NULL;
-- rows written per device take the tenant of their device, so no write path
-- can file them under another tenant
CREATE OR REPLACE FUNCTION limdm_device_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.tenant_id := coalesce((SELECT tenant_id FROM devices WHERE id = NEW.device_id), NEW.tenant_id);
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS device_events_tenant ON device_events;
CREATE TRIGGER device_events_tenant BEFORE INSERT ON device_events FOR EACH ROW EXECUTE FUNCTION limdm_device_tenant();
DROP TRIGGER IF EXISTS compliance_changes_tenant ON compliance_changes;
CREATE TRIGGER compliance_changes_tenant BEFORE INSERT ON compliance_changes FOR EACH ROW EXECUTE FUNCTION limdm_device_tenant();
DROP TRIGGER IF EXISTS network_certs_tenant ON network_certs;
CREATE TRIGGER network_certs_tenant BEFORE INSERT ON network_certs FOR EACH ROW EXECUTE FUNCTION limdm_device_tenant();
-- E4b
-- key rotation (keys.go): how far each device has moved to the active device
-- CA (set when its certificate is from that CA and it trusts the CA bundle)
-- and which command key it has pinned; the CA that issued a network certificate
ALTER TABLE devices ADD COLUMN IF NOT EXISTS cert_ca TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS command_key TEXT;
ALTER TABLE network_certs ADD COLUMN IF NOT EXISTS ca TEXT NOT NULL DEFAULT '';
-- the current audit key (its id): an instance with another key cannot write entries
CREATE TABLE IF NOT EXISTS audit_key (
    one    BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    key_id TEXT NOT NULL
);
-- the version history stays append only, except that a session key rotation
-- may seal a login client secret again (payload only, flag set per transaction)
CREATE OR REPLACE FUNCTION rows_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'library_item_versions' AND current_setting('limdm.reseal', true) = 'on' THEN
        IF to_jsonb(NEW) - 'payload' = to_jsonb(OLD) - 'payload' THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION '% is append only', TG_TABLE_NAME;
END $$;
-- L
-- Allowed states and references, checked for new and changed rows. NOT VALID:
-- adding them does not scan the tables, and existing rows are not checked.
DO $$
BEGIN
    ALTER TABLE commands ADD CONSTRAINT commands_status_check
        CHECK (status IN ('pending', 'sent', 'ok', 'failed', 'expired')) NOT VALID;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$
BEGIN
    ALTER TABLE approvals ADD CONSTRAINT approvals_status_check
        CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'used')) NOT VALID;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$
BEGIN
    ALTER TABLE catalog_requests ADD CONSTRAINT catalog_requests_status_check
        CHECK (status IN ('pending', 'approved', 'denied')) NOT VALID;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$
BEGIN
    ALTER TABLE devices ADD CONSTRAINT devices_update_state_check
        CHECK (update_state IN ('', 'offered', 'ok', 'failed', 'rolled_back')) NOT VALID;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
-- results and sessions outlive the retention of their command
DO $$
BEGIN
    ALTER TABLE script_results ADD CONSTRAINT script_results_command_fk
        FOREIGN KEY (command_id) REFERENCES commands(id) ON DELETE SET NULL NOT VALID;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
DO $$
BEGIN
    ALTER TABLE shell_sessions ADD CONSTRAINT shell_sessions_command_fk
        FOREIGN KEY (command_id) REFERENCES commands(id) ON DELETE SET NULL NOT VALID;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS scopes TEXT[] NOT NULL DEFAULT '{}'; -- tokenScopes (adminapi.go), empty: all of the role
-- Idempotency-Key of admin API requests (adminapi_admin.go): the first
-- answer per token and key, replayed for 24 hours
CREATE TABLE IF NOT EXISTS api_idempotency (
    token_id     BIGINT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    key          TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status       INT NOT NULL DEFAULT 0,
    location     TEXT NOT NULL DEFAULT '',
    body         BYTEA NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (token_id, key)
);
CREATE INDEX IF NOT EXISTS api_idempotency_created ON api_idempotency(created_at);

-- S1
-- signatures of what devices act on as root besides library items (datasig.go)
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_remotes ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS users_sig TEXT NOT NULL DEFAULT '';
-- library item and blueprint names are unique per tenant, not globally
ALTER TABLE library_items DROP CONSTRAINT IF EXISTS library_items_name_key;
ALTER TABLE blueprints DROP CONSTRAINT IF EXISTS blueprints_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS library_items_tenant_name ON library_items(tenant_id, name);
CREATE UNIQUE INDEX IF NOT EXISTS blueprints_tenant_name ON blueprints(tenant_id, name);
-- failed local sign ins per account and client network: a lockout from one
-- source does not lock the account for everyone else (local.go)
CREATE TABLE IF NOT EXISTS local_login_failures (
    name         TEXT NOT NULL REFERENCES local_admins(name) ON DELETE CASCADE,
    source       TEXT NOT NULL,
    failures     INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (name, source)
);
-- B
-- backup runs (backup.go): one row per run, with the targets that hold the
-- archive, the result of the checksum verification and of the last restore test
CREATE TABLE IF NOT EXISTS backups (
    id                 BIGSERIAL PRIMARY KEY,
    name               TEXT NOT NULL,
    reason             TEXT NOT NULL DEFAULT '',
    actor              TEXT NOT NULL DEFAULT '',
    started_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    size               BIGINT NOT NULL DEFAULT 0,
    sha256             TEXT NOT NULL DEFAULT '',
    targets            TEXT[] NOT NULL DEFAULT '{}',
    status             TEXT NOT NULL,
    error              TEXT NOT NULL DEFAULT '',
    keys_hash          TEXT NOT NULL DEFAULT '',
    server_version     TEXT NOT NULL DEFAULT '',
    verified_at        TIMESTAMPTZ,
    verify_error       TEXT NOT NULL DEFAULT '',
    restore_tested_at  TIMESTAMPTZ,
    restore_test_error TEXT NOT NULL DEFAULT '',
    deleted_at         TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS backups_started ON backups(started_at DESC);
ALTER TABLE backups ADD COLUMN IF NOT EXISTS schedule TEXT NOT NULL DEFAULT '';
-- a run is inserted as running at its start and finished with finished_at;
-- session_key_id and command_key name the session key and the signing key
-- the archive needs at a restore
ALTER TABLE backups ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ;
ALTER TABLE backups ADD COLUMN IF NOT EXISTS session_key_id TEXT NOT NULL DEFAULT '';
ALTER TABLE backups ADD COLUMN IF NOT EXISTS command_key TEXT NOT NULL DEFAULT '';
-- the last restore: while window_until lies ahead, a device certificate of
-- our CA issued after backup_at is pinned again (restoreRepin)
CREATE TABLE IF NOT EXISTS restore_state (
    one          BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    backup_name  TEXT NOT NULL,
    backup_at    TIMESTAMPTZ NOT NULL,
    restored_at  TIMESTAMPTZ NOT NULL,
    window_until TIMESTAMPTZ NOT NULL
);
-- after a restore, backups to external targets, log archive uploads and
-- notifications stay off until a global admin resumes them (backup.go);
-- incomplete marks a restore that failed after its commit (serve refuses)
ALTER TABLE restore_state ADD COLUMN IF NOT EXISTS outbound_paused BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE restore_state ADD COLUMN IF NOT EXISTS paused_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE restore_state ADD COLUMN IF NOT EXISTS paused_at TIMESTAMPTZ;
ALTER TABLE restore_state ADD COLUMN IF NOT EXISTS incomplete BOOLEAN NOT NULL DEFAULT false;
-- uploaded packages (packages.go): content addressed per tenant; approved_by
-- stays NULL while a four eyes approval is pending
CREATE TABLE IF NOT EXISTS artifacts (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id),
    sha256      TEXT NOT NULL,
    name        TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    filename    TEXT NOT NULL,
    size        BIGINT NOT NULL,
    store       TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    approved_by TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, sha256)
);

-- integration v0.17.0
-- installed packages per device, written by diff at check in (server.go
-- savePackages) instead of the whole list as JSONB; devices.packages is no
-- longer read or written (migration 12 moves its content here)
CREATE TABLE IF NOT EXISTS device_packages (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    version   TEXT NOT NULL,
    arch      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (device_id, name, arch, version)
);
CREATE INDEX IF NOT EXISTS device_packages_name ON device_packages(name, device_id);

-- review: sequence numbers of signed data (api.SignedSeq)
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE catalog_remotes ADD COLUMN IF NOT EXISTS seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS users_seq BIGINT NOT NULL DEFAULT 0;

-- UI-F
-- saved views of the console app (views.go): personal, or shared by an
-- admin with the tenant (tenant_id NULL: the global view)
CREATE TABLE IF NOT EXISTS saved_views (
    id         BIGSERIAL PRIMARY KEY,
    owner      TEXT NOT NULL,
    tenant_id  BIGINT REFERENCES tenants(id) ON DELETE CASCADE,
    list       TEXT NOT NULL,
    name       TEXT NOT NULL,
    query      TEXT NOT NULL DEFAULT '',
    sort       TEXT NOT NULL DEFAULT '',
    columns    TEXT[] NOT NULL DEFAULT '{}',
    shared     BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS saved_views_owner ON saved_views(owner, list);
CREATE INDEX IF NOT EXISTS saved_views_shared ON saved_views(tenant_id, list) WHERE shared;
-- the console app counts failed commands of the last day (appstats.go)
CREATE INDEX IF NOT EXISTS commands_updated ON commands(updated_at);

-- UI-D
-- why an approval was approved or rejected (app inbox, approvals.go)
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS decision_reason TEXT NOT NULL DEFAULT '';
-- daily security update and agent version counts (app_home_updates.go); NULL before recorded
ALTER TABLE fleet_history ADD COLUMN IF NOT EXISTS security_devices INT;
ALTER TABLE fleet_history ADD COLUMN IF NOT EXISTS security_old INT;
ALTER TABLE fleet_history ADD COLUMN IF NOT EXISTS agent_current INT;
ALTER TABLE fleet_history ADD COLUMN IF NOT EXISTS agent_total INT;
-- scheduled reports (app_reports_schedule.go): a saved report preset run
-- as its owner in the tenant view it was scheduled in, sent as a link
CREATE TABLE IF NOT EXISTS report_schedules (
    id         BIGSERIAL PRIMARY KEY,
    view_id    BIGINT NOT NULL REFERENCES saved_views(id) ON DELETE CASCADE,
    owner      TEXT NOT NULL,
    tenant_id  BIGINT REFERENCES tenants(id) ON DELETE CASCADE, -- NULL: the all tenants view
    cadence    TEXT NOT NULL CHECK (cadence IN ('daily', 'weekly', 'monthly')),
    channels   BIGINT[] NOT NULL DEFAULT '{}',
    emails     TEXT[] NOT NULL DEFAULT '{}',
    next_run   TIMESTAMPTZ NOT NULL,
    last_run   TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (view_id, owner)
);
CREATE INDEX IF NOT EXISTS report_schedules_due ON report_schedules(next_run);
CREATE TABLE IF NOT EXISTS report_runs (
    id          BIGSERIAL PRIMARY KEY,
    schedule_id BIGINT NOT NULL REFERENCES report_schedules(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind        TEXT NOT NULL,
    rows        INT NOT NULL DEFAULT 0,
    sha256      TEXT NOT NULL DEFAULT '',
    content     BYTEA NOT NULL DEFAULT '',
    error       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS report_runs_schedule ON report_runs(schedule_id, id DESC);
-- NULL tenant scope marks legacy files whose original access scope is unknown.
-- A recorded tenant of 0 means the global view, and NULL devices means the
-- export was not device-scoped. An empty array records a scope with no devices.
ALTER TABLE report_runs ADD COLUMN IF NOT EXISTS scope_tenant BIGINT;
ALTER TABLE report_runs ADD COLUMN IF NOT EXISTS scope_devices TEXT[];

-- ws/ui-config
-- pilot rollout of a blueprint change (app_config_pilot.go): the devices
-- moved to the pilot copy and the blueprint they had set before
CREATE TABLE IF NOT EXISTS blueprint_pilots (
    pilot_id          BIGINT NOT NULL REFERENCES blueprints(id) ON DELETE CASCADE,
    blueprint_id      BIGINT NOT NULL REFERENCES blueprints(id) ON DELETE CASCADE,
    device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    prev_blueprint_id BIGINT,
    created_by        TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (pilot_id, device_id)
);
CREATE INDEX IF NOT EXISTS blueprint_pilots_blueprint ON blueprint_pilots(blueprint_id);

-- R3-S
-- enrollment tokens: at most 500 uses and 30 days (enrollsettings.go); older
-- tokens are cut down to these limits once
UPDATE enroll_tokens SET uses_left = LEAST(uses_left, 500), expires_at = LEAST(expires_at, now() + interval '30 days')
    WHERE uses_left > 500 OR expires_at > now() + interval '30 days';
-- TPM bound device keys (tpmattest.go): the attestation key pinned at
-- enrollment and the SHA-256 of the endorsement key's public area
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tpm_bound BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tpm_ak BYTEA;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tpm_ek_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS require_tpm BOOLEAN NOT NULL DEFAULT false;
-- R3-P
-- update rings (app_patch.go): ordered per tenant; a wave starts at the
-- first ring and reaches ring N once it is deferral_days old, the ring
-- before has it and nothing is paused (or approved, with require_approval)
CREATE TABLE IF NOT EXISTS update_rings (
    id               BIGSERIAL PRIMARY KEY,
    tenant_id        BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    position         INT NOT NULL,
    deferral_days    INT NOT NULL DEFAULT 0,
    wave_days        INT NOT NULL DEFAULT 0,
    paused           BOOLEAN NOT NULL DEFAULT false,
    require_approval BOOLEAN NOT NULL DEFAULT false,
    approved_wave    INT NOT NULL DEFAULT 0,
    all_devices      BOOLEAN NOT NULL DEFAULT false,
    tags             TEXT[] NOT NULL DEFAULT '{}',
    groups           TEXT[] NOT NULL DEFAULT '{}',
    blueprints       BIGINT[] NOT NULL DEFAULT '{}',
    wave             INT NOT NULL DEFAULT 0,
    wave_at          TIMESTAMPTZ,
    UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS update_waves (
    tenant_id  BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    wave       INT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_by TEXT NOT NULL,
    PRIMARY KEY (tenant_id, wave)
);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS update_ring_id BIGINT REFERENCES update_rings(id) ON DELETE SET NULL;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS updates JSONB;
-- Debian and Ubuntu security data (app_patch_cve.go): fixed versions per
-- distribution, release, source package and CVE, the state of each feed,
-- and the CVEs matched against the installed packages of each device
ALTER TABLE device_packages ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS cve_fixes (
    distro   TEXT NOT NULL,
    release  TEXT NOT NULL,
    package  TEXT NOT NULL,
    cve      TEXT NOT NULL,
    fixed    TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (distro, release, package, cve)
);
CREATE TABLE IF NOT EXISTS cve_feeds (
    distro     TEXT PRIMARY KEY,
    url        TEXT NOT NULL DEFAULT '',
    fetched_at TIMESTAMPTZ,
    rows       INT NOT NULL DEFAULT 0,
    bytes      BIGINT NOT NULL DEFAULT 0,
    error      TEXT NOT NULL DEFAULT '',
    error_at   TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS device_cves (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    cve       TEXT NOT NULL,
    package   TEXT NOT NULL,
    installed TEXT NOT NULL,
    fixed     TEXT NOT NULL,
    severity  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (device_id, cve, package)
);
CREATE INDEX IF NOT EXISTS device_cves_cve ON device_cves(cve);
-- R3-E
-- custom device attributes for file and firewall templates ({{.Attributes.name}})
ALTER TABLE devices ADD COLUMN IF NOT EXISTS attributes JSONB NOT NULL DEFAULT '{}';
-- R3-D
-- the device timeline reads the audit entries of one device
CREATE INDEX IF NOT EXISTS audit_log_target ON audit_log(target, id);
-- R3-W
-- the latest container and VM inventory of each device (app_workloads.go)
CREATE TABLE IF NOT EXISTS device_workloads (
    device_id  TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    inventory  JSONB NOT NULL,
    hash       TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- R3-F
-- latest firewall inventory per device (app_firewall.go); no history
CREATE TABLE IF NOT EXISTS device_firewall (
    device_id  TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    inventory  JSONB NOT NULL,
    hash       TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- R4-V
-- vulnerabilities (app_vulns.go): the source version of Debian packages,
-- the history of each finding (first seen, last seen, remediated), CVSS
-- scores from the Ubuntu OSV data, the CISA KEV list and risk acceptance
-- per CVE (optionally one device or package; tenant NULL: every tenant)
ALTER TABLE device_packages ADD COLUMN IF NOT EXISTS source_version TEXT NOT NULL DEFAULT '';
ALTER TABLE device_cves ADD COLUMN IF NOT EXISTS first_seen TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE device_cves ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE device_cves ADD COLUMN IF NOT EXISTS remediated_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS cve_scores (
    cve    TEXT PRIMARY KEY,
    cvss   NUMERIC(3,1) NOT NULL,
    vector TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cve_kev (
    cve        TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    added      DATE,
    due        DATE,
    ransomware BOOLEAN NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS cve_acceptances (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT REFERENCES tenants(id) ON DELETE CASCADE,
    cve        TEXT NOT NULL,
    device_id  TEXT NOT NULL DEFAULT '',
    package    TEXT NOT NULL DEFAULT '',
    reason     TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    revoked_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS cve_acceptances_cve ON cve_acceptances(cve) WHERE revoked_at IS NULL;
-- R5-L log management (logs.go, docs/logs.md): device log lines in daily
-- partitions (created and dropped by the logs job), usage per device and
-- day for quotas, archive data keys, archived days, restores and alerts
DO $$ BEGIN
    CREATE EXTENSION IF NOT EXISTS pg_trgm;
EXCEPTION WHEN insufficient_privilege OR undefined_file OR feature_not_supported THEN
    RAISE NOTICE 'pg_trgm is not available: log text search runs without its index';
END $$;
CREATE TABLE IF NOT EXISTS device_logs (
    at        TIMESTAMPTZ NOT NULL,
    device_id TEXT NOT NULL,
    tenant_id BIGINT NOT NULL,
    source    TEXT NOT NULL,
    unit      TEXT NOT NULL DEFAULT '',
    priority  SMALLINT NOT NULL,
    host      TEXT NOT NULL DEFAULT '',
    message   TEXT NOT NULL,
    fields    JSONB,
    dedup     BYTEA NOT NULL,
    UNIQUE (device_id, dedup, at)
) PARTITION BY RANGE (at);
CREATE INDEX IF NOT EXISTS device_logs_tenant_at ON device_logs (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS device_logs_device_at ON device_logs (device_id, at DESC);
CREATE INDEX IF NOT EXISTS device_logs_unit ON device_logs (tenant_id, unit, at DESC);
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
        CREATE INDEX IF NOT EXISTS device_logs_message ON device_logs USING gin (message gin_trgm_ops);
    END IF;
END $$;
CREATE TABLE IF NOT EXISTS log_usage (
    device_id TEXT NOT NULL,
    day       DATE NOT NULL,
    tenant_id BIGINT NOT NULL,
    bytes     BIGINT NOT NULL DEFAULT 0,
    lines     BIGINT NOT NULL DEFAULT 0,
    dropped   BIGINT NOT NULL DEFAULT 0,
    last_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, day)
);
CREATE INDEX IF NOT EXISTS log_usage_tenant ON log_usage (tenant_id, day);
CREATE TABLE IF NOT EXISTS log_keys (
    id         TEXT PRIMARY KEY,
    tenant_id  BIGINT NOT NULL,
    wrapped    BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    active     BOOLEAN NOT NULL DEFAULT true
);
CREATE UNIQUE INDEX IF NOT EXISTS log_keys_active ON log_keys (tenant_id) WHERE active;
-- the key encryption key (key kind logs, keys.go) that wraps a data key;
-- empty: wrapped with the session key by earlier builds, rewrapped at start
ALTER TABLE log_keys ADD COLUMN IF NOT EXISTS kek_id TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS log_archives (
    tenant_id   BIGINT NOT NULL,
    day         DATE NOT NULL,
    target      TEXT NOT NULL,
    manifest    TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    objects     INT NOT NULL,
    lines       BIGINT NOT NULL,
    bytes       BIGINT NOT NULL,
    key_id      TEXT NOT NULL,
    verified_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, day)
);
CREATE TABLE IF NOT EXISTS log_restores (
    day         DATE PRIMARY KEY,
    until       TIMESTAMPTZ NOT NULL,
    restored_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS log_alerts (
    id             BIGSERIAL PRIMARY KEY,
    tenant_id      BIGINT REFERENCES tenants(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    query          TEXT NOT NULL,
    threshold      INT NOT NULL,
    window_minutes INT NOT NULL,
    severity       TEXT NOT NULL DEFAULT 'warning',
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_by     TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_count     INT,
    last_fired_at  TIMESTAMPTZ,
    -- the device scope of the account that saved the rule: it counts only
    -- the devices that account sees (whole installation only with global)
    scope_tags     TEXT[] NOT NULL DEFAULT '{}',
    scope_groups   TEXT[] NOT NULL DEFAULT '{}',
    global         BOOLEAN NOT NULL DEFAULT false
);
-- cvederiv: the base distribution whose CVE feed matched a derivative
-- (ubuntu, debian, arch); empty for a direct match or a pending update
ALTER TABLE device_cves ADD COLUMN IF NOT EXISTS via TEXT NOT NULL DEFAULT '';
-- approval-install: an approval either lets the user install the app or has
-- the agent install it at once (install); the agent's result lands in
-- install_state (installed | install_failed) with the error. Rows from
-- before this column were installed by the agent on approval: they get
-- true once, new rows default to false.
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS install BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE catalog_requests ALTER COLUMN install SET DEFAULT false;
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS install_state TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS install_error TEXT NOT NULL DEFAULT '';
-- restore-tenant: versions record the owner of the object, so restoring a
-- deleted item or blueprint puts it back into its tenant (NULL: versions
-- from before, restored into the tenant of the caller)
ALTER TABLE library_item_versions ADD COLUMN IF NOT EXISTS tenant_id BIGINT;
ALTER TABLE library_item_versions ADD COLUMN IF NOT EXISTS shared BOOLEAN;
ALTER TABLE blueprint_versions ADD COLUMN IF NOT EXISTS tenant_id BIGINT;
ALTER TABLE blueprint_versions ADD COLUMN IF NOT EXISTS shared BOOLEAN;
-- Set when a wipe command reported ok: the device erases itself after the
-- result, so the server queues nothing more for it (retire or delete it).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS wiped_at TIMESTAMPTZ;
-- devices wiped before 0.28.1 recorded only the command result
UPDATE devices d SET wiped_at = w.at
FROM (SELECT device_id, max(updated_at) AS at FROM commands WHERE type = 'wipe' AND status = 'ok' GROUP BY device_id) w
WHERE d.id = w.device_id AND d.wiped_at IS NULL;
-- Device user entries name an address only, and addresses get reused: each
-- entry is bound to the directory person holding its address when it was
-- added (dir_users id, with the Google ID, since a Google sync takes over
-- the row of a reused address; '-' a deleted person, '' none: a local
-- assignment). An entry bound to a person who is no longer active stays
-- off for whoever gets the address next (activeUsers, directory.go).
CREATE OR REPLACE FUNCTION dir_identity(id BIGINT, source TEXT, external_id TEXT) RETURNS TEXT LANGUAGE sql IMMUTABLE AS $$
    SELECT id || ':' || CASE WHEN source = 'google' THEN external_id ELSE '' END
$$;
CREATE OR REPLACE FUNCTION dir_holder(e TEXT) RETURNS TEXT LANGUAGE sql STABLE AS $$
    SELECT coalesce(
        (SELECT dir_identity(u.id, u.source, u.external_id) FROM (SELECT * FROM dir_users WHERE lower(email) = e
            UNION ALL SELECT * FROM dir_users WHERE previous_emails @> ARRAY[e]) u
         ORDER BY u.active DESC, lower(u.email) = e DESC, u.updated_at DESC LIMIT 1),
        (SELECT '-' FROM dir_tombstones WHERE email = e), '')
$$;
CREATE OR REPLACE FUNCTION dir_identity_active(b TEXT) RETURNS BOOLEAN LANGUAGE sql STABLE AS $$
    SELECT EXISTS (SELECT 1 FROM dir_users u WHERE u.active
        AND u.id = CASE WHEN b ~ '^[0-9]+:' THEN split_part(b, ':', 1)::bigint END AND dir_identity(u.id, u.source, u.external_id) = b)
$$;
-- bindings of entries kept, new entries bound now
CREATE OR REPLACE FUNCTION device_users_bind(users JSONB, old JSONB) RETURNS JSONB LANGUAGE sql STABLE AS $$
    SELECT coalesce(jsonb_object_agg(e, CASE WHEN coalesce(old->>e, '') <> '' THEN old->>e ELSE dir_holder(e) END), '{}')
    FROM (SELECT DISTINCT lower(x->>'email') e FROM jsonb_array_elements(users) x) s
$$;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS users_bind JSONB;
UPDATE devices SET users_bind = device_users_bind(users, '{}') WHERE users_bind IS NULL;
ALTER TABLE devices ALTER COLUMN users_bind SET DEFAULT '{}';
ALTER TABLE devices ALTER COLUMN users_bind SET NOT NULL;
-- Retired devices that were deleted: their certificates keep getting 410,
-- so an agent that was offline at the deletion still releases its
-- management instead of locking its owner out (deviceAuth).
CREATE TABLE IF NOT EXISTS deleted_devices (
    id         TEXT PRIMARY KEY,
    deleted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION devices_tombstone() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.retired THEN
        INSERT INTO deleted_devices(id) VALUES (OLD.id) ON CONFLICT (id) DO NOTHING;
    END IF;
    RETURN OLD;
END $$;
DROP TRIGGER IF EXISTS devices_tombstone ON devices;
CREATE TRIGGER devices_tombstone AFTER DELETE ON devices FOR EACH ROW EXECUTE FUNCTION devices_tombstone();
-- Check in replays: hashes of the recent events and recurring script results
-- a device delivered, so a resent check in (answer lost after the commit)
-- does not store them twice (dropReplayed).
ALTER TABLE devices ADD COLUMN IF NOT EXISTS checkin_seen BYTEA NOT NULL DEFAULT '';
-- Poll: what the last check in evaluated of the user list, so a condition
-- a check in cannot clear (an invalid list signature, a database clock that
-- jumped back) does not make the device check in at every poll.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS users_sig_bad BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS users_seq_sent BIGINT;
UPDATE devices SET users_seq_sent = CASE WHEN last_seen IS NOT NULL
    AND users_seq > (extract(epoch from last_seen) * 1000000)::bigint THEN 0 ELSE users_seq END WHERE users_seq_sent IS NULL;
ALTER TABLE devices ALTER COLUMN users_seq_sent SET DEFAULT 0;
ALTER TABLE devices ALTER COLUMN users_seq_sent SET NOT NULL;
-- Four eyes: who received the credentials of a local account or the secret
-- of an API token (the approver of the request that made them, or whoever
-- added or reset the account directly). sameActor treats them as the same
-- person, so a handed over identity cannot approve its holder's requests.
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS handed_to TEXT;
-- Wrong second factors after a right password, counted per account across
-- all sources (NIST SP 800-63B 5.2.2): only someone with the password can
-- add to it, so it locks guessing of the TOTP code, not the account owner.
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS code_failures INT NOT NULL DEFAULT 0;
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS code_failed_at TIMESTAMPTZ;
-- Deprovisioning ends console sessions: a person deactivated or removed in
-- the directory (SCIM, Google) is signed out at once; group derived roles
-- are gone with the directory membership (memberGroups), and the identity
-- provider refuses the next sign in.
CREATE OR REPLACE FUNCTION dir_users_deprovision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR OLD.active AND NOT NEW.active THEN
        UPDATE console_users SET session_gen = session_gen + 1 WHERE lower(email) = lower(OLD.email);
    END IF;
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS dir_users_deprovision ON dir_users;
CREATE TRIGGER dir_users_deprovision AFTER UPDATE OF active OR DELETE ON dir_users FOR EACH ROW EXECUTE FUNCTION dir_users_deprovision();
-- a new TOTP seed waits for its confirmation only a short time (profile.go)
ALTER TABLE local_admins ADD COLUMN IF NOT EXISTS totp_pending_at TIMESTAMPTZ;
-- Global requests (settings, global accounts and tokens, the catalog) belong
-- to no tenant: under tenant 1 the accounts of that tenant could read them.
ALTER TABLE approvals ALTER COLUMN tenant_id DROP NOT NULL;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS handed_to TEXT;
-- Requests filed before global requests had no tenant kept tenant 1 or the
-- viewed tenant: the rules of globalRequest and requestApproval (approvals.go)
-- move them out, so that tenant's accounts no longer read their payloads.
UPDATE approvals SET tenant_id = NULL WHERE tenant_id IS NOT NULL AND (action = 'settings.save'
    OR action IN ('catalog.save', 'catalog.assign') AND coalesce(payload->>'tenant', '0') IN ('0', '1')
    OR action IN ('user.add', 'token.add') AND payload->>'tenant' IS NULL
    OR action = 'library.save' AND coalesce(payload->>'tenant', '0') = '0'
    OR action IN ('user.update', 'user.reset') AND (EXISTS(SELECT 1 FROM console_users WHERE email = target AND tenant_id IS NULL)
        OR EXISTS(SELECT 1 FROM local_admins WHERE 'local:' || name = target AND tenant_id IS NULL)));
-- Notification channel names are unique per tenant (global channels count
-- as one more): a name in use elsewhere is neither revealed nor blocked.
ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS notification_channels_tenant_name ON notification_channels ((coalesce(tenant_id, 0)), name);
-- WireGuard hub peers (wghub.go): one /32 of LIMDM_WG_POOL per device,
-- bootstrap tunnel of an enrollment token, or admin console access. Rows
-- stay after revocation for the record; key and address are unique among
-- the live ones only, so a revoked address can be handed out again.
CREATE TABLE IF NOT EXISTS wg_peers (
    id         BIGSERIAL PRIMARY KEY,
    kind       TEXT NOT NULL CHECK (kind IN ('device', 'bootstrap', 'admin')),
    public_key TEXT NOT NULL,
    address    INET NOT NULL,
    device_id  TEXT,
    token_hash BYTEA,
    login      TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS wg_peers_live_key ON wg_peers (public_key) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS wg_peers_live_address ON wg_peers (address) WHERE revoked_at IS NULL;
-- A change that may end a peer wakes the hubs at its commit; they revoke
-- what lost its reason (wgReconcile) and resync the interface.
CREATE OR REPLACE FUNCTION wg_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('limdm_wg', '');
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS wg_devices ON devices;
CREATE TRIGGER wg_devices AFTER UPDATE OF retired, wiped_at ON devices FOR EACH ROW
    WHEN (NEW.retired AND NOT OLD.retired OR NEW.wiped_at IS NOT NULL AND OLD.wiped_at IS NULL) EXECUTE FUNCTION wg_changed();
DROP TRIGGER IF EXISTS wg_devices_delete ON devices;
CREATE TRIGGER wg_devices_delete AFTER DELETE ON devices FOR EACH STATEMENT EXECUTE FUNCTION wg_changed();
DROP TRIGGER IF EXISTS wg_enroll_tokens ON enroll_tokens;
CREATE TRIGGER wg_enroll_tokens AFTER UPDATE OF uses_left ON enroll_tokens FOR EACH ROW WHEN (NEW.uses_left <= 0) EXECUTE FUNCTION wg_changed();
DROP TRIGGER IF EXISTS wg_enroll_tokens_delete ON enroll_tokens;
CREATE TRIGGER wg_enroll_tokens_delete AFTER DELETE ON enroll_tokens FOR EACH STATEMENT EXECUTE FUNCTION wg_changed();
DROP TRIGGER IF EXISTS wg_console_users ON console_users;
CREATE TRIGGER wg_console_users AFTER UPDATE OF disabled, role, from_group, session_gen, tenant_id OR DELETE ON console_users FOR EACH STATEMENT EXECUTE FUNCTION wg_changed();
DROP TRIGGER IF EXISTS wg_local_admins ON local_admins;
CREATE TRIGGER wg_local_admins AFTER UPDATE OF disabled, role, session_gen, tenant_id OR DELETE ON local_admins FOR EACH STATEMENT EXECUTE FUNCTION wg_changed();
DROP TRIGGER IF EXISTS wg_dir_users ON dir_users;
CREATE TRIGGER wg_dir_users AFTER UPDATE OF active ON dir_users FOR EACH STATEMENT EXECUTE FUNCTION wg_changed();
-- the name an admin gave a console access peer (wgconsole.go)
ALTER TABLE wg_peers ADD COLUMN IF NOT EXISTS note TEXT NOT NULL DEFAULT '';
-- A peer whose reason ended but whose last answer still has to get out
-- through it: the 410 of a retired device, the enroll answer of a used
-- bootstrap slot (wgReconcile revokes it at this time).
ALTER TABLE wg_peers ADD COLUMN IF NOT EXISTS revoke_after TIMESTAMPTZ;
-- A person deleted in the directory (SCIM DELETE) loses console access at
-- once; tenants switched off and changed group memberships wake the hubs.
CREATE OR REPLACE FUNCTION wg_dir_user_gone() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE wg_peers SET revoke_after = now() WHERE kind = 'admin' AND revoked_at IS NULL AND lower(login) = lower(OLD.email);
    PERFORM pg_notify('limdm_wg', '');
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS wg_dir_users_delete ON dir_users;
CREATE TRIGGER wg_dir_users_delete AFTER DELETE ON dir_users FOR EACH ROW EXECUTE FUNCTION wg_dir_user_gone();
DROP TRIGGER IF EXISTS wg_tenants ON tenants;
CREATE TRIGGER wg_tenants AFTER UPDATE OF disabled ON tenants FOR EACH STATEMENT EXECUTE FUNCTION wg_changed();
DROP TRIGGER IF EXISTS wg_dir_members ON dir_members;
CREATE TRIGGER wg_dir_members AFTER INSERT OR DELETE ON dir_members FOR EACH STATEMENT EXECUTE FUNCTION wg_changed();
-- The tenant a peer belongs to, set at insert: quotas and the audit of
-- revocations whose device, token or account is gone. Console access also
-- records the account's session generation and ends with its sessions
-- (sign out everywhere, credential change). A device peer keeps its
-- enrollment token and certificate, so an installer whose answer got lost
-- gets the same answer again (wgEnrolledAgain).
ALTER TABLE wg_peers ADD COLUMN IF NOT EXISTS tenant_id BIGINT;
ALTER TABLE wg_peers ADD COLUMN IF NOT EXISTS session_gen BIGINT;
ALTER TABLE wg_peers ADD COLUMN IF NOT EXISTS enroll_cert TEXT;
CREATE INDEX IF NOT EXISTS wg_peers_device ON wg_peers (device_id) WHERE revoked_at IS NULL;
-- A deleted device: a retired one keeps its peer for the 410 until its
-- certificate can no longer be renewed (180 days after it expires,
-- expiredRenewGrace); one deleted without retirement never gets a 410 and
-- loses its peer at once.
CREATE OR REPLACE FUNCTION wg_device_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE wg_peers SET revoke_after = CASE WHEN OLD.retired
            THEN greatest(OLD.cert_not_after, OLD.pending_not_after) + interval '180 days' ELSE now() END
        WHERE kind = 'device' AND device_id = OLD.id AND revoked_at IS NULL AND (revoke_after IS NULL OR NOT OLD.retired);
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS wg_device_deleted ON devices;
CREATE TRIGGER wg_device_deleted AFTER DELETE ON devices FOR EACH ROW EXECUTE FUNCTION wg_device_deleted();
-- Whether an instance runs the WireGuard hub: one with the hub refuses to
-- start while a live instance runs without it (checkWGState). NULL: an
-- instance of an older version, which has no hub.
ALTER TABLE server_instances ADD COLUMN IF NOT EXISTS wg_on BOOLEAN;
-- Flathub metadata of catalog apps: the summary, category and icon hash
-- last fetched, so a refresh only overwrites fields an admin did not change
-- (storeCatalogMeta).
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS meta_summary TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS meta_category TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS meta_icon_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS meta_at TIMESTAMPTZ;
-- Requests for Flatpaks outside the catalog: what Flathub says about the
-- app, looked up by the server (lookupRequestMeta). meta_state: '' lookup
-- pending, found, not_found, error (retried), unchecked (another remote).
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS meta_state TEXT NOT NULL DEFAULT ''
    CHECK (meta_state IN ('', 'found', 'not_found', 'error', 'unchecked'));
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS meta_name TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS meta_summary TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS meta_developer TEXT NOT NULL DEFAULT '';
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS meta_icon BYTEA;
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS meta_at TIMESTAMPTZ;
-- lookups and the duplicate check find requests by Flatpak ID
CREATE INDEX IF NOT EXISTS catalog_requests_flatpak ON catalog_requests(flatpak, meta_at DESC) WHERE flatpak <> '';
-- Software catalogs (catalogs.go): apps belong to a tenant (tenant 1 apps
-- may be shared with every tenant); catalogs hold entries (app and mode)
-- and reach devices by their targets. catalog_apps.mode, scope and
-- signature are no longer used after migration 15.
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS tenant_id BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id) ON DELETE CASCADE;
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS shared BOOLEAN NOT NULL DEFAULT false;
DO $$ BEGIN
    ALTER TABLE catalog_apps ADD CONSTRAINT catalog_apps_shared_t1 CHECK (shared = false OR tenant_id = 1);
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
CREATE INDEX IF NOT EXISTS catalog_apps_tenant ON catalog_apps(tenant_id);
-- CatalogAppSigned(app with Mode=''): verifies an app while no entry holds it
ALTER TABLE catalog_apps ADD COLUMN IF NOT EXISTS app_signature TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS catalogs (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL DEFAULT 1 REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    shared      BOOLEAN NOT NULL DEFAULT false,   -- tenant 1 only: reaches devices of every tenant
    all_devices BOOLEAN NOT NULL DEFAULT false,
    devices     TEXT[]   NOT NULL DEFAULT '{}',   -- devices.id
    blueprints  BIGINT[] NOT NULL DEFAULT '{}',   -- blueprints.id, matched against chain and pilot originals
    tags        TEXT[]   NOT NULL DEFAULT '{}',
    groups      BIGINT[] NOT NULL DEFAULT '{}',   -- dir_groups.id
    users       TEXT[]   NOT NULL DEFAULT '{}',   -- lower case email of a device user entry
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    CHECK (shared = false OR tenant_id = 1),
    CHECK (shared = false OR (cardinality(devices) = 0 AND cardinality(groups) = 0 AND cardinality(users) = 0))
);
CREATE TABLE IF NOT EXISTS catalog_entries (
    catalog_id BIGINT NOT NULL REFERENCES catalogs(id) ON DELETE CASCADE,
    app        TEXT NOT NULL REFERENCES catalog_apps(slug) ON DELETE CASCADE ON UPDATE CASCADE,
    mode       TEXT NOT NULL CHECK (mode IN ('available','request','required')),
    signature  TEXT NOT NULL DEFAULT '',   -- CatalogAppSigned(app with Mode=mode, Seq=catalog_apps.seq)
    PRIMARY KEY (catalog_id, app)
);
CREATE INDEX IF NOT EXISTS catalog_entries_app ON catalog_entries(app);
-- requests: the catalog whose entry made the app requestable
ALTER TABLE catalog_requests ADD COLUMN IF NOT EXISTS catalog_id BIGINT REFERENCES catalogs(id) ON DELETE SET NULL;
-- Custom installs, hooks and secret params (0.49, api/software.go).
-- Uploads: families and arch the admin confirmed, the metadata the server
-- parsed (pkgname, version, obsoletes, conflicts, replaces, provides) and,
-- for tenant 1 rows, whether other tenants may reference them (never kind
-- file).
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS families TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS arch TEXT NOT NULL DEFAULT 'any';
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS meta JSONB NOT NULL DEFAULT '{}';
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS shared BOOLEAN NOT NULL DEFAULT false;
DO $$ BEGIN
    ALTER TABLE artifacts ADD CONSTRAINT artifacts_shared_t1 CHECK (shared = false OR (tenant_id = 1 AND kind <> 'file'));
EXCEPTION WHEN duplicate_object THEN NULL; END $$;
-- Chunked uploads: the bytes go to <state dir>/spool/<id> (0600); the
-- janitor drops sessions older than 24 hours and their files.
CREATE TABLE IF NOT EXISTS upload_sessions (
    id         TEXT PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL,
    filename   TEXT NOT NULL,
    size       BIGINT NOT NULL CHECK (size > 0),
    received   BIGINT NOT NULL DEFAULT 0 CHECK (received >= 0 AND received <= size),
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE upload_sessions ADD COLUMN IF NOT EXISTS shared BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS upload_sessions_tenant ON upload_sessions(tenant_id);
-- Failed hook runs per device, app and phase as the agent reports them
-- (api.AppState Phase and Failures); a success of the app clears its rows.
CREATE TABLE IF NOT EXISTS hook_failures (
    device_id  TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    app        TEXT NOT NULL,
    phase      TEXT NOT NULL CHECK (phase IN ('check', 'pre', 'install', 'post', 'uninstall')),
    count      INT NOT NULL DEFAULT 0,
    error      TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, app, phase)
);
-- Secret params of catalog apps: the value sealed with the session key
-- (sealField, field "catalog-secret:<app>:<name>"), never returned to the
-- console; version is the signed api.SecretRef.Version.
CREATE TABLE IF NOT EXISTS catalog_app_secrets (
    app        TEXT NOT NULL REFERENCES catalog_apps(slug) ON DELETE CASCADE ON UPDATE CASCADE,
    name       TEXT NOT NULL,
    value      TEXT NOT NULL,
    version    BIGINT NOT NULL DEFAULT 1,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (app, name)
);
-- A tenant's opt out of the second admin for root risk apps (api.SingleAdminRisk),
-- set only by a global admin.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS single_admin_risk BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS single_admin_risk_by TEXT NOT NULL DEFAULT '';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS single_admin_risk_at TIMESTAMPTZ;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS single_admin_risk_reason TEXT NOT NULL DEFAULT '';
-- MAC of an enrollment token with the session key (enrollTokenMAC): a row
-- written outside the console, or before this column, is refused.
ALTER TABLE enroll_tokens ADD COLUMN IF NOT EXISTS mac TEXT NOT NULL DEFAULT '';

-- The signed end of the audit chain: audit() moves it with every entry under
-- the audit lock, with an HMAC under the audit chain key (chainMAC), so
-- deleting the newest entries breaks verification. initAuditKey sets it at
-- the first start. The checkpoint of the incremental verification is signed
-- the same way; one without a valid mac is ignored.
CREATE TABLE IF NOT EXISTS audit_head (
    one       BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    last_id   BIGINT NOT NULL,
    last_hash BYTEA NOT NULL,
    mac       BYTEA NOT NULL
);
ALTER TABLE audit_checkpoint ADD COLUMN IF NOT EXISTS mac BYTEA;

-- Policy library (policylib.go): signed bundles as released, the body as
-- the exact signed bytes, so every read verifies it again and a database
-- write alone cannot offer other policies for import. Only a higher
-- version than the stored ones is accepted.
CREATE TABLE IF NOT EXISTS policy_bundles (
    version    INT PRIMARY KEY,
    sha256     TEXT NOT NULL,
    sums       TEXT NOT NULL,
    sig        TEXT NOT NULL,
    body       TEXT NOT NULL,
    source     TEXT NOT NULL CHECK (source IN ('github', 'upload')),
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Items and blueprints imported from the library: the policy or pack ID,
-- its version and the SHA-256 of the canonical payload (tree) as imported;
-- another hash now means the row was changed locally (forked).
ALTER TABLE library_items ADD COLUMN IF NOT EXISTS upstream_id TEXT;
ALTER TABLE library_items ADD COLUMN IF NOT EXISTS upstream_version INT;
ALTER TABLE library_items ADD COLUMN IF NOT EXISTS upstream_hash TEXT;
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS upstream_id TEXT;
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS upstream_version INT;
ALTER TABLE blueprints ADD COLUMN IF NOT EXISTS upstream_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS library_items_tenant_upstream ON library_items(tenant_id, upstream_id) WHERE upstream_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS blueprints_tenant_upstream ON blueprints(tenant_id, upstream_id) WHERE upstream_id IS NOT NULL;
