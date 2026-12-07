// Package server implements the LiMDM management server: declarative agent API
// over mTLS, admin web UI with OIDC login, and the audit trail.
package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/singleflight"

	"github.com/maltekiefer/limdm/internal/api"
)

//go:embed schema.sql
var schema string

type Config struct {
	DatabaseURL    string
	Listen         string // admin UI
	PublicURL      string // admin UI URL, used for the OIDC redirect
	TLSCert        string // admin UI certificate (public CA); without it the UI binds to loopback only
	TLSKey         string
	AgentListen    string   // agent API, mTLS terminated here, never by a proxy
	AgentURL       string   // URL agents use, its host goes into the server certificate
	AgentHosts     []string // additional names/IPs for the agent certificate, e.g. the IP older agents enrolled with
	ReleaseRepo    string   // GitHub owner/name the install script downloads agent packages from
	ReleaseKey     string   // hex Ed25519 public release key /install.sh verifies SHA256SUMS with
	PolicyRepo     string   // GitHub owner/name of the policy library (LIMDM_POLICY_REPO)
	PolicyKey      string   // hex Ed25519 public key of policy bundles (LIMDM_POLICY_PUBLIC_KEY)
	GeoIPURL       string   // location lookup for device addresses, the IP is appended; "" disables
	CADir          string
	LocalLogin     bool // local admin accounts with password and TOTP
	OIDCIssuer     string
	OIDCClientID   string
	OIDCSecret     string
	AllowedDomain  string
	Admins         []string
	Auditors       []string
	SessionKey     []byte   // the first key of LIMDM_SESSION_KEY: seals and signs
	OldSessionKeys [][]byte // further keys during a rotation: open only (keys.go)
	Keys           KeyProvider
	ReleaseDir     string
	StaleAfter     time.Duration
	// initial values of Settings, Operations (OpsSettings): LIMDM_SYSLOG,
	// LIMDM_SYSLOG_CA (read into PEM), LIMDM_LOG_LEVEL and the ones below
	Syslog   string
	LogLevel string
	// proxies (load balancers) whose X-Forwarded-For is trusted for the client address, besides loopback
	TrustedProxies []netip.Prefix
	DrainDelay     time.Duration // between failing /readyz and closing connections at shutdown
	MultiTenant    bool          // tenant pages and switcher (tenant.go); isolation applies always
	DBMaxConns     int           // connections in the pool of this instance (LIMDM_DB_MAX_CONNS)
	// parallel agent package downloads per instance; more wait, then get 503 (LIMDM_UPDATE_DOWNLOADS)
	UpdateDownloads int
	MaxCheckins     int    // check ins decoded and processed at once per instance (LIMDM_MAX_CHECKINS)
	SessionRate     int    // console API requests per minute and session (LIMDM_SESSION_RATE)
	SyslogCA        string // PEM of the CA for tcp+tls syslog targets; empty: system roots
	AccessLog       bool   // a log line per request (LIMDM_ACCESS_LOG)
	AuditAPIReads   string // off, sensitive or all: API reads written to the audit log (LIMDM_AUDIT_API_READS)
	// load balancers that send a PROXY v2 header to the agent listener (LIMDM_AGENT_PROXY_PROTOCOL)
	AgentProxyFrom []netip.Prefix
	WG             WGConfig // WireGuard hub, off without LIMDM_WG_ENDPOINT (wghub.go)
}

// envInt reads a number setting within [lo, hi]; def when unset.
func envInt(k string, def, lo, hi int) (int, error) {
	n, err := strconv.Atoi(envOr(k, strconv.Itoa(def)))
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s must be %d to %d", k, lo, hi)
	}
	return n, nil
}

func ConfigFromEnv() (Config, error) {
	split := func(s string) []string {
		var out []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	c := Config{
		DatabaseURL:   os.Getenv("LIMDM_DATABASE_URL"),
		PublicURL:     strings.TrimRight(os.Getenv("LIMDM_PUBLIC_URL"), "/"),
		TLSCert:       os.Getenv("LIMDM_TLS_CERT"),
		TLSKey:        os.Getenv("LIMDM_TLS_KEY"),
		AgentListen:   envOr("LIMDM_AGENT_LISTEN", ":8444"),
		AgentURL:      strings.TrimRight(os.Getenv("LIMDM_AGENT_URL"), "/"),
		CADir:         envOr("LIMDM_CA_DIR", "/var/lib/limdm-server/ca"),
		OIDCIssuer:    os.Getenv("LIMDM_OIDC_ISSUER"),
		OIDCClientID:  os.Getenv("LIMDM_OIDC_CLIENT_ID"),
		OIDCSecret:    os.Getenv("LIMDM_OIDC_CLIENT_SECRET"),
		AllowedDomain: strings.ToLower(os.Getenv("LIMDM_OIDC_ALLOWED_DOMAIN")),
		Admins:        split(os.Getenv("LIMDM_ADMINS")),
		Auditors:      split(os.Getenv("LIMDM_AUDITORS")),
		ReleaseDir:    envOr("LIMDM_RELEASE_DIR", "/var/lib/limdm-server/agent-releases"),
		LocalLogin:    os.Getenv("LIMDM_LOCAL_LOGIN") == "true",
		AgentHosts:    split(os.Getenv("LIMDM_AGENT_HOSTS")),
		ReleaseRepo:   os.Getenv("LIMDM_RELEASE_REPO"),
		ReleaseKey:    envOr("LIMDM_RELEASE_PUBLIC_KEY", ReleasePubKey),
		PolicyRepo:    envOr("LIMDM_POLICY_REPO", "MalteKiefer/limdm-policies"),
		PolicyKey:     envOr("LIMDM_POLICY_PUBLIC_KEY", PolicyPubKey),
		GeoIPURL:      envOr("LIMDM_GEOIP_URL", "https://ipwho.is/"),
		Syslog:        os.Getenv("LIMDM_SYSLOG"),
		AccessLog:     os.Getenv("LIMDM_ACCESS_LOG") == "true",
		AuditAPIReads: envOr("LIMDM_AUDIT_API_READS", "sensitive"),
		MultiTenant:   os.Getenv("LIMDM_MULTI_TENANT") == "true",
	}
	// "ca/" would put the restore's ca/.restore inside the CA directory
	c.CADir = filepath.Clean(c.CADir)
	if !filepath.IsAbs(c.CADir) {
		return c, errors.New("LIMDM_CA_DIR must be an absolute path")
	}
	// a typo in the pin would fail every backup run, not the start
	if _, err := parseRecipients(recipientPin()); err != nil {
		return c, fmt.Errorf("LIMDM_BACKUP_RECIPIENTS: %w", err)
	}
	if c.GeoIPURL == "off" {
		c.GeoIPURL = ""
	}
	if c.ReleaseRepo == "" {
		c.ReleaseRepo = "MalteKiefer/limdm"
	}
	if !repoNameRe.MatchString(c.PolicyRepo) {
		return c, errors.New("LIMDM_POLICY_REPO must be owner/name")
	}
	if c.PolicyKey != "" && !releaseKeyRe.MatchString(c.PolicyKey) {
		return c, errors.New("LIMDM_POLICY_PUBLIC_KEY must be 64 hex characters")
	}
	c.Listen = os.Getenv("LIMDM_LISTEN")
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
		if c.TLSCert != "" {
			c.Listen = ":8443"
		}
	}
	hours, err := strconv.Atoi(envOr("LIMDM_STALE_HOURS", "24"))
	if err != nil || hours < 1 {
		return c, errors.New("LIMDM_STALE_HOURS must be a positive integer")
	}
	c.StaleAfter = time.Duration(hours) * time.Hour
	if c.TrustedProxies, err = parseProxies(os.Getenv("LIMDM_TRUSTED_PROXIES")); err != nil {
		return c, err
	}
	if c.AgentProxyFrom, err = parseProxies(os.Getenv("LIMDM_AGENT_PROXY_PROTOCOL")); err != nil {
		return c, fmt.Errorf("LIMDM_AGENT_PROXY_PROTOCOL: %w", err)
	}
	drain, err := strconv.Atoi(envOr("LIMDM_DRAIN_SECONDS", "5"))
	if err != nil || drain < 0 || drain > 300 {
		return c, errors.New("LIMDM_DRAIN_SECONDS must be 0 to 300")
	}
	c.DrainDelay = time.Duration(drain) * time.Second
	if c.WG, err = wgConfigFromEnv(); err != nil {
		return c, err
	}
	if c.WG.on() {
		if c.AgentListen, err = wgListenCheck(c.WG, c.AgentListen, os.Getenv("LIMDM_AGENT_LISTEN") != ""); err != nil {
			return c, err
		}
		// a proxy whose X-Forwarded-For or PROXY header could name a pool
		// address: the WireGuard checks read the socket, this is refused anyway
		for _, p := range slices.Concat(c.TrustedProxies, c.AgentProxyFrom) {
			if p.Overlaps(c.WG.Pool) {
				return c, fmt.Errorf("LIMDM_TRUSTED_PROXIES or LIMDM_AGENT_PROXY_PROTOCOL (%s) overlaps LIMDM_WG_POOL (%s): proxies are never inside the WireGuard pool", p, c.WG.Pool)
			}
		}
		if err := wgConsoleCheck(c.WG, c.Listen, c.TrustedProxies); err != nil {
			return c, err
		}
	}
	if c.DBMaxConns, err = envInt("LIMDM_DB_MAX_CONNS", 32, 4, 1000); err != nil {
		return c, err
	}
	if c.UpdateDownloads, err = envInt("LIMDM_UPDATE_DOWNLOADS", 20, 1, 10000); err != nil {
		return c, err
	}
	if c.MaxCheckins, err = envInt("LIMDM_MAX_CHECKINS", 64, 1, 10000); err != nil {
		return c, err
	}
	if c.SessionRate, err = envInt("LIMDM_SESSION_RATE", 600, 60, 100000); err != nil {
		return c, err
	}
	if !slices.Contains([]string{"off", "sensitive", "all"}, c.AuditAPIReads) {
		return c, errors.New("LIMDM_AUDIT_API_READS must be off, sensitive or all")
	}
	c.LogLevel = envOr("LIMDM_LOG_LEVEL", "info")
	if f := os.Getenv("LIMDM_SYSLOG_CA"); f != "" {
		pem, err := os.ReadFile(f) //nolint:gosec // a path from the administrator's environment
		if err != nil {
			return c, fmt.Errorf("LIMDM_SYSLOG_CA: %w", err)
		}
		c.SyslogCA = string(pem)
	}
	if _, err := envSettings(c).Ops.validate(); err != nil {
		return c, fmt.Errorf("LIMDM_SYSLOG, LIMDM_SYSLOG_CA or LIMDM_LOG_LEVEL: %w", err)
	}
	var missing []string
	required := map[string]string{
		"LIMDM_DATABASE_URL": c.DatabaseURL, "LIMDM_PUBLIC_URL": c.PublicURL, "LIMDM_AGENT_URL": c.AgentURL,
	}
	if c.OIDCIssuer != "" {
		required["LIMDM_OIDC_CLIENT_ID"] = c.OIDCClientID
	}
	for k, v := range required {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("missing env: %s", strings.Join(missing, ", "))
	}
	keys, err := parseSessionKeys(os.Getenv("LIMDM_SESSION_KEY"))
	if err != nil {
		return c, err
	}
	c.SessionKey, c.OldSessionKeys = keys[0], keys[1:]
	c.Keys = KeyProviderFromEnv()
	if err := c.Keys.validate(); err != nil {
		return c, err
	}
	if c.OIDCIssuer == "" && !c.LocalLogin {
		return c, errors.New("enable at least one login method: LIMDM_OIDC_ISSUER or LIMDM_LOCAL_LOGIN=true")
	}
	if c.OIDCIssuer != "" && len(c.Admins) == 0 {
		return c, errors.New("LIMDM_ADMINS must name at least one admin email")
	}
	if !strings.HasPrefix(c.PublicURL, "https://") {
		return c, errors.New("LIMDM_PUBLIC_URL must be https")
	}
	if u, err := url.Parse(c.AgentURL); err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return c, errors.New("LIMDM_AGENT_URL must be https://host:port")
	}
	if c.TLSCert == "" && !isLoopback(c.Listen) {
		return c, errors.New("without LIMDM_TLS_CERT the admin UI may only listen on loopback (behind a local TLS reverse proxy)")
	}
	return c, nil
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// requireDBTLS refuses unencrypted or unverified database connections to
// anything but a local socket or loopback.
func requireDBTLS(pc *pgxpool.Config) error {
	cc := pc.ConnConfig
	hosts := append([]*pgconn.FallbackConfig{{Host: cc.Host, TLSConfig: cc.TLSConfig}}, cc.Fallbacks...)
	for _, h := range hosts { // each host on its own: a local primary does not cover a remote fallback
		if strings.HasPrefix(h.Host, "/") || h.Host == "localhost" || net.ParseIP(h.Host).IsLoopback() {
			continue
		}
		if h.TLSConfig == nil || h.TLSConfig.InsecureSkipVerify {
			return errors.New("database connection must use sslmode=verify-full (" + h.Host + ")")
		}
	}
	return nil
}

type Server struct {
	cfg    Config
	db     *pgxpool.Pool
	ca     *deviceCA
	netCA  *deviceCA     // issues EAP-TLS device certificates (devicecerts.go)
	cmdKey crypto.Signer // signs commands (command.key next to the CA, or in the HSM)
	kr     keyring       // keys of running rotations (keys.go)
	log    *slog.Logger
	limit  limiter
	rt     atomic.Pointer[runtimeState] // settings editable in the UI and the OIDC client built from them
	hooks  *http.Client                 // webhook client; nil uses http.DefaultClient (tests inject one)
	whKey  []byte                       // webhook signing secret, loaded at startup (webhooksecret.go)
	geoSem chan struct{}                // one location lookup at a time

	saveMu     sync.Mutex  // serializes settings saves in this instance (clusterLock across instances)
	rediscover atomic.Bool // OIDC discovery failed at startup and is retried
	fleet      atomic.Pointer[fleetCache]
	shells     shellHub // remote shell sessions this instance holds
	ha         cluster  // instance identity, notifications, relay (cluster.go)
	brands     sync.Map // tenant id -> brandEntry (tenant.go)

	// load limits of the agent API; nil: no limit
	downloads *slots // agent package downloads running (agentPackage)
	// check ins running, and those with a body over 1 MiB (inventory, package
	// list) among them (checkinSlot); sizes from Settings, Operations (applyOps)
	checkins, bigCheckins *slots
	rolloutC              atomic.Pointer[rolloutCache]    // agentupdates.go
	auditFull             singleflight.Group              // full audit chain verification (web.go)
	wg                    *wgHub                          // nil: no WireGuard hub (wghub.go)
	wgStray               atomic.Bool                     // without the hub while the installation runs it: no agent API (wgStrayCheck)
	wgStrayConsole        atomic.Bool                     // ... and the installation's console only through the tunnel: no console either
	metaRefresh           sync.Mutex                      // one refresh of the Flathub metadata at a time (refreshCatalogMeta)
	metaLookup            sync.Mutex                      // one lookup of requested Flatpaks at a time (lookupRequestMeta)
	metaKick              atomic.Bool                     // a lookup waits for new requests (kickRequestMeta)
	life                  atomic.Pointer[context.Context] // the context Background runs with (lifeCtx)
}

func pgxPoolConfig(databaseURL string, maxConns int) (*pgxpool.Config, error) {
	pc, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	// explicit limits instead of the pgx default of max(4, CPUs); a pool_max_conns
	// parameter in the URL still wins
	if !strings.Contains(databaseURL, "pool_max_conns") {
		mc := max(maxConns, 4)
		if mc > 1000 {
			mc = 1000 // more connections than any PostgreSQL serves
		}
		if mc <= math.MaxInt32 {
			pc.MaxConns = int32(mc)
		}
	}
	pc.MinConns = 2
	pc.MaxConnIdleTime = 5 * time.Minute
	// a hanging query or a transaction left open must not hold connections
	// until the pool runs dry; parameters in the URL still win
	for k, v := range map[string]string{"statement_timeout": "30s", "idle_in_transaction_session_timeout": "60s", "lock_timeout": "10s"} {
		if _, set := pc.ConnConfig.RuntimeParams[k]; !set {
			pc.ConnConfig.RuntimeParams[k] = v
		}
	}
	return pc, requireDBTLS(pc)
}

func newPool(ctx context.Context, pc *pgxpool.Config) (*pgxpool.Pool, error) {
	return pgxpool.NewWithConfig(ctx, pc)
}

func New(ctx context.Context, cfg Config, log *slog.Logger) (*Server, error) {
	pc, err := pgxPoolConfig(cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		return nil, err
	}
	db, err := newPool(ctx, pc)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		return nil, err
	}
	trustedProxies = cfg.TrustedProxies
	// instances starting at once must not each create keys or migrate data
	unlock, err := clusterLock(ctx, db, lockStartup, 5*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("startup lock: %w", err)
	}
	defer unlock()
	if err := refuseIncomplete(ctx, db); err != nil {
		return nil, err
	}
	sweepTemps(cfg.CADir, log)
	s, err := openCore(ctx, cfg, log, db)
	if err != nil {
		return nil, err
	}
	log.Info("device CA ready", "fingerprint", s.tlsCA().Fingerprint())
	if err := signExistingItems(ctx, db, cfg.CADir); err != nil {
		return nil, fmt.Errorf("signing library items: %w", err)
	}
	if err := s.resignItems(ctx); err != nil {
		return nil, fmt.Errorf("signing library items with the new command key: %w", err)
	}
	if err := s.signExistingData(ctx); err != nil {
		return nil, fmt.Errorf("signing catalog and device users: %w", err)
	}
	if err := s.resignData(ctx); err != nil {
		return nil, fmt.Errorf("signing catalog and device users with the new command key: %w", err)
	}
	if err := s.sealLoginSecrets(ctx); err != nil {
		return nil, fmt.Errorf("sealing login client secrets: %w", err)
	}
	// baseline version of items saved before versioning existed; here and not
	// in schema.sql, so it holds the signed payload with secrets sealed.
	// Network items get theirs masked at their first change (versions.go).
	if _, err := db.Exec(ctx, `INSERT INTO library_item_versions(item_id, version, name, type, description, payload, signature, note, created_by, created_at)
		SELECT i.id, 1, i.name, i.type, i.description, i.payload, i.signature, 'baseline', 'system', i.updated_at FROM library_items i
		WHERE i.type <> $1 AND NOT EXISTS (SELECT 1 FROM library_item_versions v WHERE v.item_id = i.id)`, api.TypeNetwork); err != nil {
		return nil, fmt.Errorf("library baseline versions: %w", err)
	}
	if err := s.seedConsoleUsers(ctx); err != nil {
		return nil, err
	}
	if err := s.loadSettings(ctx); err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	old, err := s.checkWGState(ctx)
	if err != nil {
		return nil, fmt.Errorf("WireGuard hub: %w", err)
	}
	if cfg.WG.on() {
		err = s.startWG(ctx) // a failed start takes down what it set up
	} else {
		err = s.wgOff(old)
	}
	if err != nil {
		return nil, fmt.Errorf("WireGuard hub: %w", err)
	}
	if err := s.recordWGState(ctx); err != nil { // only after the start succeeded
		if s.wg != nil {
			s.stopWG()
		}
		return nil, fmt.Errorf("WireGuard hub: %w", err)
	}
	if err := s.startCluster(); err != nil {
		return nil, err
	}
	return s, nil
}

// openCore loads the keys and the audit chain state: what the server and
// limdm-server keys need.
func openCore(ctx context.Context, cfg Config, log *slog.Logger, db *pgxpool.Pool) (*Server, error) {
	s := &Server{cfg: cfg, db: db, log: log, geoSem: make(chan struct{}, 1), downloads: newSlots(cfg.UpdateDownloads),
		checkins: newSlots(cfg.MaxCheckins), bigCheckins: newSlots(cfg.MaxCheckins / 8)}
	if err := checkCAPresent(ctx, db, cfg.CADir); err != nil {
		return nil, err
	}
	if err := s.loadKeys(); err != nil {
		return nil, err
	}
	itemKey = s.cmdKey
	if s.kr.cmdPrev != nil {
		itemPrevKey = s.kr.cmdPrev.Public().(ed25519.PublicKey)
	}
	if err := s.checkSharedKeys(ctx); err != nil {
		return nil, err
	}
	if err := checkAuditSwitch(ctx, db, cfg.CADir); err != nil {
		return nil, err
	}
	if err := initAuditKey(ctx, db, cfg.CADir, s.cmdKey, s.kr.cmdPrev); err != nil {
		return nil, fmt.Errorf("audit key: %w", err)
	}
	var err error
	if itemSecrets, err = s.aead(infoItems); err != nil {
		return nil, err
	}
	if s.whKey, err = s.loadWebhookSecret(ctx); err != nil {
		return nil, fmt.Errorf("webhook secret: %w", err)
	}
	return s, nil
}

// checkCAPresent refuses to create keys for a database that already
// belongs to an installation: the recorded key fingerprints or enrolled
// devices with no device CA in the CA directory mean a lost or not yet
// restored CA directory. New keys would only be refused later
// (checkSharedKeys) and leave a CA directory that a restore then finds
// not empty.
func checkCAPresent(ctx context.Context, db *pgxpool.Pool, caDir string) error {
	st, err := readKeyStates(caDir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(caDir, st[kindCA].Active+".crt")); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var used bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM settings WHERE key = 'key_fingerprints') OR EXISTS (SELECT 1 FROM devices)`).Scan(&used); err != nil {
		return err
	}
	if used {
		return fmt.Errorf("%s holds no device CA, but the database belongs to an installation that has one: restore the CA directory (limdm-server backup restore) or give every instance the same CA directory; no keys were created (https://docs.limdm.com/operations/backup/)", caDir)
	}
	return nil
}

// refuseIncomplete stops the server, a resume and key rotations on a
// database whose restore did not finish: the CA directory may not match
// it. OpenKeys does not check: restore -force -from opens the server to
// download the archive again.
func refuseIncomplete(ctx context.Context, db *pgxpool.Pool) error {
	if _, incomplete, err := restoreFlags(ctx, db); err != nil {
		return fmt.Errorf("restore state: %w", err)
	} else if incomplete {
		return errors.New("the last restore did not finish (restore_state.incomplete): run limdm-server backup restore -force again with the same flags before starting the server (https://docs.limdm.com/operations/backup/restore/#restore-an-archive)")
	}
	return nil
}

// errOutboundPaused: after a restore, jobs that write to external targets
// or notify wait until a global administrator resumes them.
var errOutboundPaused = errors.New("outbound jobs are paused after a restore: a global administrator resumes them in the console or with limdm-server backup resume")

// restoreFlags reads what a restore leaves in restore_state
// (backup_restore.go): outbound jobs paused, and a restore that did not
// finish.
func restoreFlags(ctx context.Context, db *pgxpool.Pool) (paused, incomplete bool, err error) {
	err = db.QueryRow(ctx, `SELECT outbound_paused, incomplete FROM restore_state`).Scan(&paused, &incomplete)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	return paused, incomplete, err
}

// outboundPaused reports whether outbound jobs (outboundScope) must wait. A failed read counts
// as paused: a restored copy must not write to production targets because
// its database hiccuped.
func (s *Server) outboundPaused(ctx context.Context) bool {
	if s.db == nil { // test servers without a database
		return false
	}
	paused, _, err := restoreFlags(ctx, s.db)
	return paused || err != nil
}

// ResumeOutbound ends the pause after a restore (limdm-server backup
// resume; the console calls it through POST /api/v1/backup/resume-outbound).
// It reports whether anything was paused.
func (s *Server) ResumeOutbound(ctx context.Context, actor string) (bool, error) {
	if err := refuseIncomplete(ctx, s.db); err != nil {
		return false, err
	}
	resumed := false
	err := s.auditActionFn(ctx, func(tx pgx.Tx) (string, string, string, string, error) {
		tag, err := tx.Exec(ctx, `UPDATE restore_state SET outbound_paused = false WHERE outbound_paused`)
		if err != nil || tag.RowsAffected() == 0 {
			return "", "", "", "", err
		}
		// nothing is left that an older binary would ignore: a lagging
		// package instance may upgrade with its own pre-upgrade backup
		if _, err := tx.Exec(ctx, `DROP TRIGGER IF EXISTS limdm_restore_guard ON tenants; DROP FUNCTION IF EXISTS limdm_restore_guard()`); err != nil {
			return "", "", "", "", err
		}
		resumed = true
		return actor, "backup.resume_outbound", "", outboundScope + " resumed", nil
	})
	if resumed && err == nil {
		s.noticeResumed(ctx, actor)
	}
	return resumed, err
}

func init() { auditActions["backup.resume_outbound"] = "Outbound jobs resumed after restore" }

// guardOldBinaries makes limdm-server 0.46 and older refuse a restored or
// paused database: they know neither the pause nor the incomplete mark and
// would run every outbound job or mint keys into an empty CA directory.
// The restore and backup pause call it inside their transaction; the
// resume drops it. Every schema.sql since 0.37
// inserts the default tenant; the trigger refuses that insert unless the
// transaction ran this schema.sql, which sets limdm.restore_guard. The old
// schema transaction rolls back, so nothing of the old binary is applied.
// Emptying schema_applied makes every binary run its schema.sql once.
func guardOldBinaries(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `DELETE FROM schema_applied;
CREATE OR REPLACE FUNCTION limdm_restore_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF NEW.id = 1 AND coalesce(current_setting('limdm.restore_guard', true), '') = '' THEN
		RAISE EXCEPTION 'this database was restored by a newer limdm-server: run that version or newer on every instance (https://docs.limdm.com/operations/backup/restore/)';
	END IF;
	RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS limdm_restore_guard ON tenants;
CREATE TRIGGER limdm_restore_guard BEFORE INSERT ON tenants FOR EACH ROW EXECUTE FUNCTION limdm_restore_guard()`)
	return err
}

// sweepTemps sweeps the temporary directory and the state tmp directory
// next to the CA directory (the restore test stages there).
func sweepTemps(caDir string, log *slog.Logger) {
	for _, d := range []string{os.TempDir(), filepath.Join(filepath.Dir(caDir), "tmp")} {
		sweepTemp(d, 24*time.Hour, log)
	}
}

// sweepLoop sweeps every hour: a long running server outlives what a
// killed run left behind at its start.
func (s *Server) sweepLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweepTemps(s.cfg.CADir, s.log)
		}
	}
}

// sweepTemp removes what killed backup, restore test and log archive runs
// left in the temporary directory (decrypted keys and table dumps):
// entries of ours older than age, so a run still going is kept.
func sweepTemp(dir string, age time.Duration, log *slog.Logger) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "limdm-") {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > age {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				log.Warn("stale temporary file not removed", "path", filepath.Join(dir, e.Name()), "err", err)
			}
		}
	}
}

// OpenKeys opens the database and the keys for limdm-server keys.
func OpenKeys(ctx context.Context, cfg Config, log *slog.Logger) (*Server, error) {
	pc, err := pgxPoolConfig(cfg.DatabaseURL, cfg.DBMaxConns)
	if err != nil {
		return nil, err
	}
	db, err := newPool(ctx, pc)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	s, err := openCore(ctx, cfg, log, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	s.kr.cli = true
	return s, nil
}

// Close stops heartbeat and listener, deregisters the instance and closes
// the database pool.
func (s *Server) Close() {
	if s.wg != nil {
		s.stopWG()
	}
	if s.ha.cancel != nil {
		s.ha.cancel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = s.db.Exec(ctx, `DELETE FROM server_instances WHERE id=$1`, s.ha.id)
		cancel()
	}
	s.db.Close()
}

// Background runs periodic jobs until ctx ends.
func (s *Server) Background(ctx context.Context) {
	s.life.Store(&ctx)
	for name, loop := range map[string]func(context.Context){"google sync": s.googleSyncLoop, "history": s.historyLoop,
		"catalog icons": s.iconLoop, "syslog": s.syslogLoop, "reseal": s.resealLoop, "backup": s.backupLoop,
		"reports": s.reportLoop, "update rings": s.ringLoop, "cve feeds": s.cveLoop, "logs": s.logsLoop} {
		go s.background(ctx, name, loop, true)
	}
	go s.background(ctx, "policy library", s.policyLoop, true) // leader only: bundles live in the database
	// every instance serves agent packages from its own release directory
	go s.background(ctx, "releases", s.releaseLoop, false)
	go s.background(ctx, "sweep", s.sweepLoop, false) // every host its own directories
	if s.wg != nil {
		go s.background(ctx, "wireguard", s.wgLoop, false) // every instance runs its own interface
	}
	go s.rediscoverLoop(ctx)
}

// background runs a loop for the life of the server: a panic is logged and
// the loop restarts after a minute instead of taking the server down. With
// several server instances only the one holding the loop's advisory lock
// runs it (leader), so syncs and downloads do not happen twice. The leader
// checks its lock connection; when the connection breaks the lock is gone
// and the loop stops, so another instance can take over without overlap.
func (s *Server) background(ctx context.Context, name string, loop func(context.Context), leader bool) {
	key := int64(crc32.ChecksumIEEE([]byte("limdm-loop:" + name)))
	for ctx.Err() == nil {
		func() {
			defer func() {
				if p := recover(); p != nil {
					s.log.Error("background loop panicked", "loop", name, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
				}
			}()
			if !leader {
				loop(ctx)
				return
			}
			// an instance with an outdated audit key cannot write the
			// entries its jobs record: it leaves them to the others
			if stale, err := auditKeyStale(ctx, s.db); err != nil || stale {
				return
			}
			// after a restore scheduled reports go to real recipients: they
			// start once a global admin resumes them (backups check per
			// run, backupPlan)
			if name == "reports" && s.outboundPaused(ctx) {
				return
			}
			conn, err := s.db.Acquire(ctx)
			if err != nil {
				return
			}
			defer conn.Release()
			var got bool
			if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil || !got {
				return // another instance runs it
			}
			s.log.Info("leading background loop", "loop", name, "instance", s.ha.id)
			lctx, cancel := context.WithCancel(ctx)
			watched := make(chan struct{})
			go func() { // the lock lives as long as this session
				defer close(watched)
				t := time.NewTicker(leaderRetry)
				defer t.Stop()
				for {
					select {
					case <-lctx.Done():
						return
					case <-t.C:
						if _, err := conn.Exec(lctx, `SELECT 1`); err != nil && lctx.Err() == nil {
							s.log.Error("lost the background loop lock", "loop", name, "err", err)
							cancel()
							return
						}
						if stale, _ := auditKeyStale(lctx, s.db); stale {
							s.log.Warn("audit key outdated: handing the background loop over", "loop", name)
							cancel()
							return
						}
					}
				}
			}()
			defer func() {
				cancel()
				<-watched // the connection is free again
				if _, err := conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, key); err != nil {
					_ = conn.Conn().Close(context.WithoutCancel(ctx))
				}
			}()
			loop(lctx)
		}()
		select {
		case <-ctx.Done():
		case <-time.After(leaderRetry):
		}
	}
}

// AdminHandler serves the web UI.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	// liveness: the process serves requests; readiness (database, schema,
	// keys, notifications) is /readyz
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /readyz", s.readyz)
	s.scimRoutes(mux)
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("GET /lang/{lang}", s.setLang)
	mux.HandleFunc("GET /datefmt/{format}", s.setDateFormat)
	mux.HandleFunc("GET /branding/logo.png", s.logo)
	mux.HandleFunc("GET /install.sh", s.installScript)
	mux.HandleFunc("GET /login/oidc", s.login)
	mux.HandleFunc("POST /login/local", s.localLogin)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /logout", s.logout)
	mux.Handle("GET /static/", http.FileServerFS(staticFS))
	s.webRoutes(mux)
	s.apiRoutes(mux)
	s.webappRoutes(mux) // console app under /app/ (webapp.go)
	return s.countRequests("console", securityHeaders(s.wgConsoleFilter(s.consoleFilter(mux), mux)))
}

// AgentHandler serves the agent API. Everything except fetching the CA,
// enrolling and checking an enrollment token requires a valid, current client certificate.
func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/ca", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(s.tlsCA().pem)
	})
	mux.HandleFunc("POST /api/v1/enroll", s.enroll)
	mux.HandleFunc("POST /api/v1/enroll/check", s.enrollCheck) // install.sh: token valid before installing
	mux.HandleFunc("POST /api/v1/renew", s.deviceAuth(notWiped(s.renew), true))
	// a device checks in every few minutes and polls every 10 to 30 seconds:
	// the limits stop one runaway agent from taking the check in slots
	mux.HandleFunc("POST /api/v1/checkin", s.deviceAuth(s.deviceLimit(checkinLimit, s.checkin), false))
	mux.HandleFunc("POST /api/v1/poll", s.deviceAuth(s.deviceLimit(pollLimit, s.poll), false))
	mux.HandleFunc("POST /api/v1/logs", s.deviceAuth(s.agentLogs, false)) // logs.go
	mux.HandleFunc("POST /api/v1/network-cert", s.deviceAuth(notWiped(s.deviceLimit(5, s.networkCert)), false))
	mux.HandleFunc("GET /api/v1/agent-packages/{version}/{file}", s.deviceAuth(notWiped(s.agentPackage), false))
	mux.HandleFunc("GET /api/v1/catalog/icons/{id}", s.deviceAuth(notWiped(s.deviceLimitAs("catalog-icons", 300, s.deviceCatalogIcon)), false))
	mux.HandleFunc("GET /api/v1/artifacts/{sha}", s.deviceAuth(notWiped(s.deviceLimit(10, s.agentArtifact)), false)) // packages.go
	mux.HandleFunc("POST /api/v1/catalog/secrets", s.deviceAuth(notWiped(s.deviceLimit(60, s.agentSecrets)), false)) // secrets.go
	mux.HandleFunc("GET /api/v1/catalog/search", s.deviceAuth(notWiped(s.deviceLimit(30, func(w http.ResponseWriter, r *http.Request) { s.flathubSearchJSON(w, r, -1) })), false))
	mux.HandleFunc("GET /api/v1/catalog/flathub-icon", s.deviceAuth(notWiped(s.deviceLimit(300, s.flathubIcon)), false))
	s.shellAgentRoutes(mux)
	// TLS ends here, so no HTTP proxy can have set X-Forwarded-For: rate
	// limits, logs and the WireGuard source check use the connection
	// address (after a PROXY header)
	filtered := s.wgAgentFilter(mux)
	noXFF := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Forwarded-For")
		filtered.ServeHTTP(w, r)
	})
	return s.countRequests("agent", securityHeaders(noXFF))
}

// AgentTLSConfig: TLS 1.3 only, server certificate from the device CA. The
// handshake requests the client certificate and proves possession of its key;
// deviceAuth verifies it against the device CA, so renewal can accept an
// expired certificate.
func (s *Server) AgentTLSConfig() (*tls.Config, error) {
	u, _ := url.Parse(s.cfg.AgentURL)
	names := append([]string{u.Hostname()}, s.cfg.AgentHosts...)
	if s.cfg.WG.on() { // agents inside the tunnel connect to the hub address
		names = append(names, s.cfg.WG.Hub.String())
	}
	cert, err := s.tlsCA().serverCert(names)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// the certificate lives a year; a server running longer issues a new
		// one a month before it expires instead of failing every handshake
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			defer mu.Unlock()
			if time.Until(cert.Leaf.NotAfter) < 30*24*time.Hour {
				if next, err := s.tlsCA().serverCert(names); err == nil {
					cert = next
				} else {
					s.log.Error("renew agent TLS certificate", "err", err)
				}
			}
			c := cert // a copy: handshakes read it after the lock is released
			return &c, nil
		},
		ClientAuth: tls.RequestClientCert,
		ClientCAs:  s.devicePool(),
	}, nil
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// same-origin, not no-referrer: with no-referrer browsers send "Origin: null"
		// on form posts, which the CSRF origin check must reject.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// checkinLimit and pollLimit are the check ins (on average one per 15
// seconds) and polls (one per 5 seconds) a device may send per ten minutes.
const (
	checkinLimit = 40
	pollLimit    = 120
)

// deviceLimit allows a device n requests per ten minutes to an endpoint, so
// one device cannot exhaust it (Flathub calls, check in slots). The agent
// waits for Retry-After before it talks to the server again.
func (s *Server) deviceLimit(n int, next http.HandlerFunc) http.HandlerFunc {
	return s.deviceLimitAs("", n, next)
}

// deviceLimitAs is deviceLimit with one budget for every path of the route
// (name), so a burst over many IDs counts too; "" keys by path.
func (s *Server) deviceLimitAs(name string, n int, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := r.Context().Value(deviceKey).(string)
		key := name
		if key == "" {
			key = r.URL.Path
		}
		if !s.limit.allow("dev:"+key+":"+id, n, 10*time.Minute) {
			slog.Warn("device over its request limit", "device", logSafe(id), "path", logSafe(r.URL.Path))
			w.Header().Set("Retry-After", "60")
			problem(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	// no HTML escaping: declaration payloads travel byte for byte, so the
	// agent's declaration tokens match the server's (scripts with "&&")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		slog.Warn("writing a JSON response failed", "err", err) // the client went away
	}
}

// ---- agent API ----

type ctxKey int

const deviceKey ctxKey = 1

// deviceWipedKey marks a request of a device whose wipe reported ok
// (devices.wiped_at): it may still report results and events, but gets
// nothing new (no certificates, artifacts, packages, catalog, policy).
const deviceWipedKey ctxKey = 3

func deviceWiped(ctx context.Context) bool {
	wiped, _ := ctx.Value(deviceWipedKey).(bool)
	return wiped
}

// notWiped refuses device routes that hand out something new to a wiped
// device.
func notWiped(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deviceWiped(r.Context()) {
			problem(w, http.StatusForbidden, "device wiped")
			return
		}
		next(w, r)
	}
}

// expiredRenewGrace is how long after expiry a device may still renew, so a
// laptop that was offline for a while does not need a new enrollment.
const expiredRenewGrace = 180 * 24 * time.Hour

// verifyDevice checks the client certificate against the device CA. With
// allowExpired, a certificate that expired less than expiredRenewGrace ago is
// verified as of its last valid minute.
func (s *Server) verifyDevice(r *http.Request, allowExpired bool) (*x509.Certificate, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, errors.New("client certificate required")
	}
	leaf := r.TLS.PeerCertificates[0]
	opts := x509.VerifyOptions{Roots: s.devicePool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if now := time.Now(); allowExpired && now.After(leaf.NotAfter) && now.Sub(leaf.NotAfter) < expiredRenewGrace {
		opts.CurrentTime = leaf.NotAfter.Add(-time.Minute)
	}
	if _, err := leaf.Verify(opts); err != nil {
		return nil, err
	}
	return leaf, nil
}

// deviceAuth accepts only the certificate currently registered for the device,
// so retiring a device or renewing its certificate revokes the old one at once.
func (s *Server) deviceAuth(next http.HandlerFunc, allowExpired bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		leaf, err := s.verifyDevice(r, allowExpired)
		if err != nil {
			problem(w, http.StatusUnauthorized, "valid client certificate required")
			return
		}
		id, serial := leaf.Subject.CommonName, leaf.SerialNumber.Text(16)
		var current string
		var pending *string
		var retired, wiped bool
		err = s.db.QueryRow(r.Context(), `SELECT cert_serial, pending_serial, retired, wiped_at IS NOT NULL FROM devices WHERE id=$1`, id).Scan(&current, &pending, &retired, &wiped)
		switch {
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			s.failAPI(w, err) // a database outage is not a revoked certificate
			return
		case err == nil && retired, err != nil && s.deviceDeleted(r.Context(), id):
			// 410: the agent releases its management and stops checking in
			// (agent retire); older agents treat it like the 403 before.
			// A retired device deleted since gets it too: it may have been
			// offline at the retirement
			if p := s.retiredProof(id); p != "" {
				w.Header().Set(api.RetiredHeader, p)
			}
			s.wgRetireDelivered(r.Context(), id) // the tunnel stayed for this answer
			problem(w, http.StatusGone, "certificate revoked")
			return
		case err == nil && serial == current:
		case err == nil && pending != nil && serial == *pending:
			// first use of a renewed certificate: it replaces (and revokes) the previous one
			if err := s.auditAction(r.Context(), "device:"+id, "device.cert_activate", id, serial, func(tx pgx.Tx) error {
				_, err := tx.Exec(r.Context(), `UPDATE devices SET cert_serial=pending_serial, cert_not_after=pending_not_after,
					pending_serial=NULL, pending_not_after=NULL WHERE id=$1 AND pending_serial=$2`, id, serial)
				return err
			}); err != nil {
				s.failAPI(w, err)
				return
			}
		case err == nil && s.restoreRepin(r.Context(), id, leaf):
			// renewed after the restored backup (backup_restore.go)
		default:
			s.log.Warn("rejected device certificate", "device", id, "serial", serial)
			problem(w, http.StatusForbidden, "certificate revoked")
			return
		}
		ctx := context.WithValue(r.Context(), deviceKey, id)
		next(w, r.WithContext(context.WithValue(ctx, deviceWipedKey, wiped)))
	}
}

// enrollAccepts is the condition under which enroll accepts a token
// ($1 its hash); the install script's check uses the same.
const enrollAccepts = `token_hash=$1 AND uses_left > 0 AND expires_at > now()
	AND tenant_id IN (SELECT id FROM tenants WHERE NOT disabled)`

// enrollTokenMAC binds a token row to the session key, which the database
// does not hold: whoever can only write to the database cannot add a token
// enroll accepts, so cannot enroll a device of their own and fetch the
// secret params its catalogs reach (deviceSecrets). A row without a valid
// MAC (written by hand, or by a release without the column) is refused.
func (s *Server) enrollTokenMAC(th []byte) string {
	return s.mac(enrollMACPrefix + hex.EncodeToString(th))
}

func (s *Server) enrollMACOK(th []byte, mac string) bool {
	return s.macOK(enrollMACPrefix+hex.EncodeToString(th), mac)
}

const enrollMACPrefix = "enroll-token:" // ':' keeps it apart from cookie payloads (base64url)

// enrollTokenOK reports whether enroll would accept the token with hash th.
func (s *Server) enrollTokenOK(ctx context.Context, th []byte) (bool, error) {
	var mac string
	err := s.db.QueryRow(ctx, `SELECT mac FROM enroll_tokens WHERE `+enrollAccepts, th).Scan(&mac)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil && s.enrollMACOK(th, mac), err
}

// enrollGate limits unauthenticated token attempts before the database is
// touched, per address and token (20 tries of one wrong token) and per
// address (200 failures): only failures count, so a mass rollout behind one
// office NAT or a load balancer without PROXY protocol is not blocked by a few
// typos. It returns the token hash and reject, which counts a failure and
// answers 403; ok is false when the limit already answered 429.
func (s *Server) enrollGate(w http.ResponseWriter, r *http.Request, token, what string) (th []byte, reject func(), ok bool) {
	th = sha(token)
	src := "enroll:" + rateKey(r)
	tokKey := src + ":" + hex.EncodeToString(th[:8])
	if s.limit.over(tokKey, 20, 5*time.Minute) || s.limit.over(src, 200, 5*time.Minute) {
		w.Header().Set("Retry-After", "300")
		problem(w, http.StatusTooManyRequests, "too many enrollment attempts, try again later")
		return nil, nil, false
	}
	return th, func() {
		s.limit.allow(tokKey, 20, 5*time.Minute) // counts the failure
		s.limit.allow(src, 200, 5*time.Minute)
		s.log.Warn(what+" rejected", "remote", clientIP(r))
		// through a bootstrap slot 401: an installer tries its next slot
		// only on 403 or 409 (a used or busy slot), a bad token fails them all
		status := http.StatusForbidden
		if s.wg != nil {
			if p, ok := s.wg.peer(s.wg.from(r)); ok && p.kind == "bootstrap" {
				status = http.StatusUnauthorized
			}
		}
		problem(w, status, "invalid or expired token")
	}, true
}

// enrollCheck answers 204 when enroll would accept the token now, without
// using it up, and otherwise exactly what enroll answers: /install.sh calls
// it before it installs anything.
func (s *Server) enrollCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "bad request")
		return
	}
	th, reject, ok := s.enrollGate(w, r, req.Token, "enroll check")
	if !ok {
		return
	}
	if s.wgSlotEnding(r) {
		// a used slot with its own token: enroll answers the enrollment
		// made through it again (same keys), the token may be spent by it
		if s.wgSlotMismatch(r, th) {
			slotRefused(w)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	ok, err := s.enrollTokenOK(r.Context(), th)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	if !ok {
		reject()
		return
	}
	if s.wgSlotMismatch(r, th) {
		slotRefused(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "bad request")
		return
	}
	wgKey, err := s.wgDeviceKey(req)
	if err != nil {
		problem(w, http.StatusBadRequest, err.Error())
		return
	}
	th, reject, ok := s.enrollGate(w, r, req.Token, "enroll")
	if !ok {
		return
	}
	ctx := r.Context()
	if again, err := s.wgEnrolledAgain(ctx, req, wgKey, th); err != nil {
		s.failAPI(w, err)
		return
	} else if again != nil {
		s.log.Info("enrollment answered again (same WireGuard and certificate key)", "device", again.DeviceID)
		writeJSON(w, *again)
		return
	}
	if s.wgSlotEnding(r) { // a used slot serves only the enrollment it made
		slotRefused(w)
		return
	}
	// a TPM bound key: evidence checked, then two rounds (tpmattest.go)
	var tpmBound bool
	if ev := req.TPM; ev != nil {
		csr, err := parseCSR(req.CSR)
		if err != nil {
			problem(w, http.StatusBadRequest, "invalid certificate signing request")
			return
		}
		akName, err := verifyTPMEvidence(ev, csr.PublicKey, nil)
		if err != nil {
			problem(w, http.StatusBadRequest, "invalid TPM evidence: "+err.Error())
			return
		}
		if len(ev.Activated) == 0 {
			if ok, err = s.enrollTokenOK(ctx, th); err != nil {
				s.failAPI(w, err)
				return
			}
			if !ok {
				reject()
				return
			}
			if s.wgSlotMismatch(r, th) {
				slotRefused(w)
				return
			}
			ch, err := s.tpmChallenge(th, req.CSR, ev, akName, time.Now())
			if err != nil {
				problem(w, http.StatusBadRequest, "invalid TPM evidence: "+err.Error())
				return
			}
			writeJSON(w, api.EnrollResponse{TPMChallenge: ch})
			return
		}
		if !s.tpmActivated(th, req.CSR, ev, time.Now()) {
			problem(w, http.StatusForbidden, "TPM credential activation failed")
			return
		}
		tpmBound = true
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	defer tx.Rollback(ctx)
	var blueprintID *int64
	var tenantID int64 // the device joins the tenant of its token
	var requireTPM bool
	var usesLeft int
	var note, mac string
	err = tx.QueryRow(ctx, `UPDATE enroll_tokens SET uses_left = uses_left - 1
		WHERE `+enrollAccepts+`
		RETURNING blueprint_id, tenant_id, uses_left, note, (SELECT require_tpm FROM tenants WHERE id=tenant_id), mac`, th).Scan(&blueprintID, &tenantID, &usesLeft, &note, &requireTPM, &mac)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !s.enrollMACOK(th, mac) { // the use above rolls back
		reject()
		return
	}
	if err != nil { // lock or statement timeout, lost connection: not the token's fault
		s.failAPI(w, err)
		return
	}
	if s.wgSlotMismatch(r, th) { // the use above rolls back
		slotRefused(w)
		return
	}
	if (requireTPM || s.settings().Enroll.RequireTPM) && !tpmBound {
		s.log.Warn("enroll rejected: no TPM bound key", "remote", clientIP(r))
		problem(w, http.StatusForbidden, "this enrollment needs a TPM bound key")
		return
	}
	var tpmAK []byte
	var ekSum string
	if tpmBound {
		tpmAK, ekSum = req.TPM.AKPublic, ekFingerprint(req.TPM)
	}
	id := hex.EncodeToString(sha(randToken(32))[:16])
	cert, serial, notAfter, err := s.ca.signCSR(req.CSR, id)
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid certificate signing request")
		return
	}
	if _, err := tx.Exec(ctx, `INSERT INTO devices(id, cert_serial, cert_not_after, hostname, machine_id, blueprint_id, tenant_id, users_sig, tpm_bound, tpm_ak, tpm_ek_sha256)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		id, serial, notAfter, truncate(req.Hostname, 255), truncate(req.MachineID, 64), blueprintID, tenantID, signData(api.UsersSigned(id, nil, 0)), tpmBound, tpmAK, ekSum); err != nil {
		s.failAPI(w, err)
		return
	}
	if err := audit(ctx, tx, "device:"+id, "device.enroll", id, fmt.Sprintf("%s cert %s token %s (%q) uses left %d tpm_bound=%v ek=%.16s",
		truncate(req.Hostname, 255), serial, hex.EncodeToString(th)[:12], note, usesLeft, tpmBound, ekSum)); err != nil {
		s.failAPI(w, err)
		return
	}
	var tunnel *api.WGTunnel
	if s.wg != nil {
		// a slot here is one of this token (wgSlotMismatch above)
		p, viaSlot := s.wg.peer(s.wg.from(r))
		viaSlot = viaSlot && p.kind == "bootstrap"
		_, addrs, err := s.wg.cfg.addPeers(ctx, tx, "device:"+id, []wgNewPeer{{kind: "device", key: wgKey, device: id, tokenHash: th, tenant: tenantID, cert: cert, viaSlot: viaSlot}})
		if err == nil {
			err = s.wgSlotUsed(ctx, tx, r, th)
		}
		var ue *userError
		switch {
		case errors.Is(err, errWGKeyInUse):
			problem(w, http.StatusConflict, err.Error())
			return
		case errors.Is(err, errSlotUsed):
			slotRefused(w)
			return
		case errors.As(err, &ue): // the pool or the tenant's share is full
			problem(w, ue.Status, ue.Msg)
			return
		case err != nil:
			s.failAPI(w, err)
			return
		}
		t := s.wg.cfg.tunnel(s.wg.key, addrs[0])
		tunnel = &t
	}
	// the same machine ID enrolled again (reinstall): reported, not acted on.
	// The ID is readable by every user and cannot prove anything, so retiring
	// the older record stays an admin decision in the console.
	if mid := strings.TrimSpace(req.MachineID); mid != "" {
		rows, err := tx.Query(ctx, `SELECT id FROM devices WHERE machine_id=$1 AND id<>$2 AND NOT retired AND tenant_id=$3`, truncate(mid, 64), id, tenantID)
		if err != nil {
			s.failAPI(w, err)
			return
		}
		old, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			s.failAPI(w, err)
			return
		}
		for _, o := range old {
			if err := audit(ctx, tx, "device:"+id, "device.duplicate", o, "enrolled again as "+id+" with the same machine ID; retire the older record if it is a reinstall"); err != nil {
				s.failAPI(w, err)
				return
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		s.failAPI(w, err)
		return
	}
	s.notifyDevice(id, []notice{{Type: "device.enrolled", Severity: "info", Title: "Device enrolled: " + truncate(req.Hostname, 80),
		Text: "A new device joined the fleet.", Hostname: truncate(req.Hostname, 255)}})
	writeJSON(w, api.EnrollResponse{DeviceID: id, Cert: cert, TPMBound: tpmBound, WG: tunnel})
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request) {
	id := r.Context().Value(deviceKey).(string)
	var req api.RenewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "bad request")
		return
	}
	// a device enrolled with a TPM bound key stays bound when the new key is
	// certified by the attestation key pinned at enrollment
	var pinned []byte
	var requireTPM bool
	if err := s.db.QueryRow(r.Context(), `SELECT d.tpm_ak, t.require_tpm FROM devices d JOIN tenants t ON t.id=d.tenant_id WHERE d.id=$1`, id).Scan(&pinned, &requireTPM); err != nil {
		s.failAPI(w, err)
		return
	}
	bound := false
	if req.TPM != nil && pinned != nil {
		if csr, err := parseCSR(req.CSR); err == nil {
			_, verr := verifyTPMEvidence(req.TPM, csr.PublicKey, pinned)
			if bound = verr == nil; !bound {
				s.log.Warn("renewal: TPM evidence refused", "device", id, "err", verr)
			}
		}
	}
	// a pinned attestation key binds the device for good, whatever
	// require_tpm says: a renewal without valid evidence (a TPM failure, or
	// root on the device asking for a file key) would quietly turn it into a
	// device with an exportable key. The current certificate stays valid.
	if pinned != nil && !bound {
		s.log.Warn("renewal refused: TPM bound device without valid TPM evidence", "device", id, "evidence", req.TPM != nil, "require_tpm", requireTPM || s.settings().Enroll.RequireTPM)
		problem(w, http.StatusForbidden, "this device needs a TPM bound key")
		return
	}
	cert, serial, notAfter, err := s.ca.signCSR(req.CSR, id)
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid certificate signing request")
		return
	}
	err = s.auditAction(r.Context(), "device:"+id, "device.cert_renew", id, fmt.Sprintf("%s tpm_bound=%v", serial, bound), func(tx pgx.Tx) error {
		// the current certificate stays valid until the new one is used once
		_, err := tx.Exec(r.Context(), `UPDATE devices SET pending_serial=$2, pending_not_after=$3, tpm_bound=$4 WHERE id=$1`, id, serial, notAfter, bound)
		return err
	})
	if err != nil {
		s.failAPI(w, err)
		return
	}
	writeJSON(w, api.EnrollResponse{DeviceID: id, Cert: cert, TPMBound: bound})
}

func countFailing(checks []api.CheckResult) int {
	n := 0
	for _, c := range checks {
		if c.Status == "fail" {
			n++
		}
	}
	return n
}

// poll is the agent's cheap minute-by-minute question whether something waits
// for it (commands, a requested update); the agent then checks in at once.
func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	id := r.Context().Value(deviceKey).(string)
	ctx := r.Context()
	var commands bool
	var running, state, version string
	// an app request decided since the last check in counts too: the
	// user learns the answer within a poll, not at the next check in
	if err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM commands WHERE device_id=$1 AND status='pending')
		OR EXISTS (SELECT 1 FROM catalog_requests q WHERE q.device_id=$1 AND q.decided_at > devices.last_seen),
		agent_version, update_state, update_version FROM devices WHERE id=$1`, id).Scan(&commands, &running, &state, &version); err != nil {
		s.failAPI(w, err)
		return
	}
	pending := commands
	if !pending {
		// a desktop user of this device was suspended or deleted in the directory
		// and the last check in did not lock it yet (users_disabled: no
		// timestamps, a directory sync commits long after it wrote), or an
		// admin changed the list since the last check in read it
		// (users_seq_sent): the device applies it at once. A list whose
		// signature is invalid is not delivered (users_sig_bad), so a check
		// in would change nothing
		if err := s.db.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM devices d WHERE d.id=$1 AND d.last_seen IS NOT NULL AND d.users_seq > d.users_seq_sent)
			OR EXISTS (SELECT 1 FROM devices d, jsonb_array_elements(d.users) u
			WHERE d.id=$1 AND d.last_seen IS NOT NULL AND NOT d.users_sig_bad AND NOT (u->>'username' = ANY(d.users_disabled)) AND `+
			inactiveEntrySQL("lower(u->>'email')", "d.users_bind->>lower(u->>'email')")+`)`, id).Scan(&pending); err != nil {
			s.failAPI(w, err)
			return
		}
	}
	if !pending && !deviceWiped(ctx) {
		// agent updates can be security fixes: a due version triggers a check in
		// at once, unless it was handed out already: the agent installs it, or
		// retries a failed attempt at its next check in (a stuck install
		// must not make it check in at every poll)
		rel, clearTarget, err := s.dueUpdate(ctx, s.db, id, running)
		if err != nil {
			s.failAPI(w, err)
			return
		}
		installing := rel != nil && state == "offered" && version == rel.Version
		pending = clearTarget || (rel != nil && !installing)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(api.PollResponse{Pending: pending, WG: s.wgTunnelOf(id)})
}

// checkinSlot bounds the check ins decoded and processed at once, and among
// them those with a big body: memory and database connections stay bounded
// when the fleet comes back at once or a device floods the server. A check in
// that gets no slot within a few seconds is asked to come back later.
func (s *Server) checkinSlot(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	var held []chan struct{}
	release = func() {
		for _, c := range held {
			<-c
		}
	}
	// a big check in takes its big slot first: waiting for it while holding
	// a general slot would starve the small check ins (same order for all)
	sems := []chan struct{}{s.checkins.get()}
	if r.ContentLength < 0 || r.ContentLength > 1<<20 {
		sems = []chan struct{}{s.bigCheckins.get(), s.checkins.get()}
	}
	t := time.NewTimer(checkinWait)
	defer t.Stop()
	for _, c := range sems {
		if c == nil {
			continue
		}
		select {
		case c <- struct{}{}:
			held = append(held, c)
		case <-t.C:
			release()
			retryLater(w, 30+mrand.IntN(90), "too many check ins at once, retry later") //nolint:gosec // jitter, not a secret
			return nil, false
		case <-r.Context().Done():
			release()
			return nil, false
		}
	}
	return release, true
}

// checkinWait is how long a check in waits for a slot (checkinSlot).
var checkinWait = 5 * time.Second

func (s *Server) checkin(w http.ResponseWriter, r *http.Request) {
	id := r.Context().Value(deviceKey).(string)
	release, ok := s.checkinSlot(w, r)
	if !ok {
		return
	}
	defer release()
	var req api.CheckinRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "bad request")
		return
	}
	ctx := r.Context()
	dbTx, err := s.db.Begin(ctx)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	defer dbTx.Rollback(ctx)
	// audit entries (command results, tamper events, escrow, compliance) are
	// appended at the commit, so the global audit lock is held only there
	tx := &auditTx{Tx: dbTx}
	// one check in per device at a time: a retry or a poll triggered check in
	// running in parallel would otherwise overwrite this one's results
	// prevSeen bounds the device times of the events, all queued since then
	var prevSeen time.Time
	if err := tx.QueryRow(ctx, `SELECT COALESCE(last_seen, enrolled_at) FROM devices WHERE id=$1 FOR UPDATE`, id).Scan(&prevSeen); err != nil {
		s.failAPI(w, err)
		return
	}

	var users []byte
	var statusHash, pkgHash, usersSig string
	var usersSeq int64
	var relocate bool
	ip := remoteIP(r)
	if req.Proxied && ip != "" {
		ip += " (proxy)" // the proxy's egress: shown as such, never located
	}
	// a private or proxy address has no location: the place of an earlier public one goes
	err = tx.QueryRow(ctx, `UPDATE devices SET agent_version=$2, last_seen=now(), external_ip=$3, geo=CASE WHEN $4 THEN geo END WHERE id=$1
		RETURNING users, users_sig, users_seq, status_hash, packages_hash, $4 AND geo->>'ip' IS DISTINCT FROM $3 AND (geo_at IS NULL OR geo_at < now() - interval '1 hour')`,
		id, truncate(req.AgentVersion, 32), ip, publicAddr(ip)).Scan(&users, &usersSig, &usersSeq, &statusHash, &pkgHash, &relocate)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	if st := req.Status; st != nil {
		if err := recordCheckChanges(ctx, tx, id, st.Checks, st.CatalogVersion); err != nil {
			s.failAPI(w, err)
			return
		}
		if ev, err := identityChange(ctx, tx, id, st.Inventory); err != nil { // device_identity.go
			s.failAPI(w, err)
			return
		} else if ev != "" {
			req.Events = append([]string{ev}, req.Events...)
		}
		// before the inventory is stored: it redacts Apps[].Error in place
		if err := recordInstallStates(ctx, tx, id, st.Inventory.Apps); err != nil { // catalog.go
			s.failAPI(w, err)
			return
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET hostname=$2, inventory=$3, checks=$4, decl_status=$5, failing=$6, status_hash=$7, catalog_version=$8 WHERE id=$1`,
			id, truncate(st.Inventory.Hostname, 255), jsonb(st.Inventory), jsonb(st.Checks), jsonb(st.Declarations), countFailing(st.Checks), truncate(req.StatusHash, 128),
			truncate(st.CatalogVersion, 32)); err != nil {
			s.failAPI(w, err)
			return
		}
		if err := storeUpdateStatus(ctx, tx, id, st.Updates); err != nil { // app_patch.go
			s.failAPI(w, err)
			return
		}
		if err := storeWorkloads(ctx, tx, id, st.Workloads); err != nil { // app_workloads.go
			s.failAPI(w, err)
			return
		}
		statusHash = req.StatusHash
	}
	if err := recordMetrics(ctx, tx, id, req.Metrics); err != nil {
		s.failAPI(w, err)
		return
	}
	if err := s.escrowKeys(ctx, tx, id, req.RecoveryKeys); errors.Is(err, errInvalidRecoveryKey) {
		s.log.Warn("check in: invalid recovery key", "device", id)
		problem(w, http.StatusBadRequest, "bad request")
		return
	} else if err != nil {
		s.failAPI(w, err)
		return
	}
	if req.Packages != nil {
		if err := savePackages(ctx, tx, id, req.Packages, truncate(req.PackagesHash, 128)); err != nil {
			s.failAPI(w, err)
			return
		}
		pkgHash = req.PackagesHash
	}
	if req.Packages != nil || req.Status != nil { // pending updates name CVEs too (dnf, zypper)
		if err := matchDeviceCVEs(ctx, tx, id); err != nil { // app_patch_cve.go
			s.failAPI(w, err)
			return
		}
	}
	needFirewall, err := storeFirewall(ctx, tx, id, req) // app_firewall.go
	if err != nil {
		s.failAPI(w, err)
		return
	}
	var notices []notice // sent after the commit
	var refused []api.CommandResult
	var wiped bool
	accepted := map[int64]bool{} // results recorded now, not resent ones of finished commands
	// each result is an UPDATE and an audit entry under the global audit
	// lock: a device has never more than a few commands open
	req.Results = req.Results[:min(len(req.Results), 500)]
	for _, res := range req.Results {
		status := "failed"
		if res.OK {
			status = "ok"
		}
		var typ string
		err := tx.QueryRow(ctx, `UPDATE commands SET status=$3, output=$4, updated_at=now(),
			payload=CASE WHEN type = ANY($5) THEN '' ELSE payload END WHERE id=$1 AND device_id=$2 AND status='sent'
			RETURNING type`, res.ID, id, status, truncate(res.Output, 64<<10), secretCommands).Scan(&typ)
		if errors.Is(err, pgx.ErrNoRows) {
			continue // not a sent command of this device: nothing to audit
		}
		if err != nil {
			s.failAPI(w, err)
			return
		}
		accepted[res.ID] = true
		if typ == "shell" && !res.OK {
			refused = append(refused, res) // after the commit: it needs its own connection
		}
		wiped = wiped || typ == "wipe" && res.OK
		if !res.OK && slices.Contains([]string{"lock", "unlock", "lost", "found", "wipe", "script"}, typ) {
			notices = append(notices, notice{Type: "command.failed", Severity: "critical", Title: "Command failed: " + typ,
				Text: truncate(strings.TrimSpace(res.Output), 500)})
		}
		// target is the device like the entry of the enqueue; both name the
		// command ID, so the chain alone links who sent what with its result
		detail := fmt.Sprintf("command %d %s %s", res.ID, typ, status)
		// the reason of a failure only: script output can hold anything, and
		// the chain cannot forget it
		if out := strings.TrimSpace(res.Output); out != "" && !res.OK {
			detail += ": " + truncate(lastLine(out), 200)
		}
		if err := audit(ctx, tx, "device:"+id, "command.result", id, detail); err != nil {
			s.failAPI(w, err)
			return
		}
	}
	// the agent reports a wipe before it erases the disk and powers off:
	// nothing queued for the device can run any more (expired below, at
	// delivery; insertCommand refuses new ones)
	if wiped {
		if _, err := tx.Exec(ctx, `UPDATE devices SET wiped_at=now() WHERE id=$1 AND wiped_at IS NULL`, id); err != nil {
			s.failAPI(w, err)
			return
		}
	}
	// an erased device still reports results and events (the end of the
	// wipe), but gets nothing new from this check in on
	wiped = wiped || deviceWiped(ctx)
	if err := dropReplayed(ctx, tx, id, &req); err != nil {
		s.failAPI(w, err)
		return
	}
	stored := req
	stored.Results = sentResults(req.Results, accepted)
	if err := storeDiagnostics(ctx, tx, id, stored.Results); err != nil {
		s.failAPI(w, err)
		return
	}
	if err := storeScriptResults(ctx, tx, id, stored); err != nil {
		s.failAPI(w, err)
		return
	}
	tamperEvent, err := s.storeEvents(ctx, tx, id, req.Events, prevSeen)
	if err != nil {
		s.failAPI(w, err)
		return
	}

	resp := api.CheckinResponse{ServerTime: time.Now().UTC(),
		NeedStatus: statusHash != req.StatusHash, NeedPackages: pkgHash != req.PackagesHash, NeedFirewall: needFirewall, FallbackDNS: s.settings().FallbackDNS,
		WG: s.wgTunnelOf(id)}
	if err := s.keyCheckin(ctx, tx, id, r, req, &resp); err != nil {
		s.failAPI(w, err)
		return
	}
	res, err := resolveDevice(ctx, tx, id)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	if resp.UpdateGate, err = updateGate(ctx, tx, id, res.Chain); err != nil { // app_patch.go
		s.failAPI(w, err)
		return
	}
	decls := res.Decls
	pol, _ := api.Compose(decls)
	catalog, err := s.deviceCatalog(ctx, tx, id, res.Chain, pol.Extra.SoftwareStore)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	newRequests, err := recordAppRequests(ctx, tx, id, req.AppRequests, catalog)
	if err != nil {
		s.failAPI(w, err)
		return
	}
	if len(req.AppRequests) > 0 { // the device sees its new request states in this answer
		if catalog, err = s.deviceCatalog(ctx, tx, id, res.Chain, pol.Extra.SoftwareStore); err != nil {
			s.failAPI(w, err)
			return
		}
	}
	forAgent(catalog, req.AgentVersion) // user sections only for agents that handle them (catalogs.go)
	if catalog.Hash != req.CatalogHash {
		resp.Catalog = catalog
	}
	resp.DeclarationsToken = api.DeclarationsToken(decls)
	if res.LoginWithheld {
		// a set without the login item would switch SSO off on the device and
		// lift its password locks: the agent keeps the declarations it has
		s.log.Error("login item not deliverable, device keeps its declarations", "device", id)
		resp.DeclarationsToken = ""
	} else if resp.DeclarationsToken != req.DeclarationsToken {
		resp.Declarations = decls
	}
	if !pol.Privacy.NetworkInfo {
		// the public address and its location are network data too
		relocate = false
		if err := forgetPublicAddress(ctx, tx, id); err != nil {
			s.failAPI(w, err)
			return
		}
	}
	event, err := s.enforceCompliance(ctx, tx, id, pol.Compliance, time.Now().UTC())
	if err != nil {
		s.failAPI(w, err)
		return
	}
	if err := json.Unmarshal(users, &resp.Users); err != nil {
		s.failAPI(w, err)
		return
	}
	resp.SignedData = itemKey != nil
	usersOK := dataSigOK(api.UsersSigned(id, resp.Users, usersSeq), usersSig)
	if usersOK {
		resp.SignedUsers = &api.SignedUsers{Users: resp.Users, Signature: usersSig, Seq: usersSeq}
	} else {
		// changed outside the console: agents keep the list they have, older
		// agents get none (fail closed, they lock the listed accounts)
		s.log.Error("device user list signature invalid, list not delivered", "device", id)
		resp.Users = nil
	}
	// what this check in evaluated, for the poll
	if _, err := tx.Exec(ctx, `UPDATE devices SET users_seq_sent=$2, users_sig_bad=$3 WHERE id=$1
		AND (users_seq_sent <> $2 OR users_sig_bad <> $3)`, id, usersSeq, !usersOK); err != nil {
		s.failAPI(w, err)
		return
	}
	// people deactivated in the directory (SCIM, Google) lose their device accounts:
	// the agent locks accounts that are no longer listed
	listed := resp.Users
	if resp.Users, err = activeUsers(ctx, tx, id, resp.Users); err != nil {
		s.failAPI(w, err)
		return
	}
	// notify once per disabled user and device, not at every check in
	var notified, disabled []string
	if err := tx.QueryRow(ctx, `SELECT users_disabled FROM devices WHERE id=$1`, id).Scan(&notified); err != nil {
		s.failAPI(w, err)
		return
	}
	for _, u := range listed {
		if !slices.ContainsFunc(resp.Users, func(k api.User) bool { return k.Username == u.Username }) {
			disabled = append(disabled, u.Username)
			if !slices.Contains(notified, u.Username) {
				notices = append(notices, notice{Type: "directory.user_disabled", Severity: "warning",
					Title: "Device user disabled: " + u.Email, Text: "The account " + u.Username + " is locked on the device and its sessions end."})
			}
		}
	}
	// without a valid list nothing is known about the users: keep the record,
	// or the notices fire again once the list is signed again
	if usersOK && !slices.Equal(notified, disabled) {
		if _, err := tx.Exec(ctx, `UPDATE devices SET users_disabled=$2 WHERE id=$1`, id, append([]string{}, disabled...)); err != nil {
			s.failAPI(w, err)
			return
		}
	}
	if len(newRequests) > 0 { // only requests recorded now, not repeats of open ones
		var apps []string
		for i, ar := range newRequests {
			if i == 5 {
				apps = append(apps, fmt.Sprintf("and %d more", len(newRequests)-5))
				break
			}
			apps = append(apps, truncate(firstNonEmpty(ar.App, ar.Name, ar.Flatpak), 80)+" ("+truncate(ar.User, 64)+")")
		}
		notices = append(notices, notice{Type: "catalog.request", Severity: "info", Title: "App requested",
			Text: strings.Join(apps, ", ") + ". Decide under Software, Requests."})
	}
	if u := req.UpdateResult; u != nil && !u.OK {
		from, to := truncate(u.From, 64), truncate(u.To, 64)
		notices = append(notices, notice{Type: "agent.update_failed", Severity: "warning", Title: "Agent update failed: " + to,
			Text: fmt.Sprintf("%s to %s failed (rolled back: %v). %s", from, to, u.RolledBack, truncate(u.Detail, 300))})
	}
	if b := s.deviceBranding(ctx, tx, id); b.Hash != req.BrandingHash {
		resp.Branding = &b
	}
	if err := s.recordUpdateResult(ctx, tx, id, req.UpdateResult); err != nil {
		s.failAPI(w, err)
		return
	}
	if wiped {
		resp.Declarations, resp.DeclarationsToken, resp.Catalog = nil, "", nil // the agent keeps what it has
		resp.RenewCert, resp.RenewNetworkCert = false, false
	} else if resp.AgentUpdate, err = s.offerUpdate(ctx, tx, id, req.AgentVersion); err != nil {
		s.failAPI(w, err)
		return
	}
	if resp.RecoveryRotate, err = s.rotations(ctx, tx, id); err != nil {
		s.failAPI(w, err)
		return
	}
	if resp.Commands, err = s.deliverCommands(ctx, tx, id); err != nil {
		s.failAPI(w, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.failAPI(w, err)
		return
	}
	for _, res := range refused {
		s.shellRefused(ctx, res.ID, res.Output)
	}
	if relocate {
		go s.locate(id, ip) //nolint:gosec // G118: the lookup outlives the request on purpose
	}
	if slices.ContainsFunc(newRequests, func(ar api.AppRequest) bool { return ar.App == "" && ar.Flatpak != "" }) {
		s.kickRequestMeta() // Flathub's data for requests outside the catalog, never inside the transaction
	}
	s.sendWebhook(event)
	s.sendWebhook(tamperEvent)
	for _, ev := range []*webhookEvent{event, tamperEvent} {
		if ev != nil {
			notices = append(notices, noticeOf(ev))
		}
	}
	s.notifyDevice(id, notices)
	writeJSONGzip(w, r, resp)
}

// gzipMin is the smallest check in answer worth compressing.
const gzipMin = 8 << 10

// writeJSONGzip writes v like writeJSON, gzip compressed when the client
// accepts it and the answer is big (a catalog with user sections). Agents
// send Accept-Encoding: gzip through Go's transport and decompress
// transparently, older ones included.
func writeJSONGzip(w http.ResponseWriter, r *http.Request, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // as writeJSON: declaration payloads travel byte for byte
	if err := enc.Encode(v); err != nil {
		slog.Error("encoding a JSON response failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Add("Vary", "Accept-Encoding")
	if b.Len() < gzipMin || !acceptsGzip(r) {
		_, _ = w.Write(b.Bytes())
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	zw := gzip.NewWriter(w)
	_, _ = zw.Write(b.Bytes())
	if err := zw.Close(); err != nil {
		slog.Warn("writing a JSON response failed", "err", err) // the client went away
	}
}

// acceptsGzip reports whether the request's Accept-Encoding allows gzip.
func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.EqualFold(strings.TrimSpace(name), "gzip") {
			return strings.ReplaceAll(strings.TrimSpace(params), " ", "") != "q=0"
		}
	}
	return false
}

// ---- audit ----

// audit appends a hash chained entry. Each hash covers the previous hash, so
// any later modification of a row breaks verification of every following row;
// the hash is keyed (audit.go), so it cannot be recomputed from the database.
func audit(ctx context.Context, tx pgx.Tx, actor, action, target, detail string) error {
	if d, ok := tx.(*auditTx); ok {
		d.pending = append(d.pending, auditEntry{entryTenant(ctx), actor, action, target, detail})
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7363)`); err != nil {
		return err
	}
	var prev, headHash, headMAC []byte
	var prevID, headID *int64
	var keyID *string
	if err := tx.QueryRow(ctx, `SELECT l.id, l.hash, (SELECT key_id FROM audit_key), h.last_id, h.last_hash, h.mac FROM (SELECT 1) one
		LEFT JOIN LATERAL (SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1) l ON true LEFT JOIN audit_head h ON true`).Scan(&prevID, &prev, &keyID, &headID, &headHash, &headMAC); err != nil {
		return err
	}
	if prev == nil {
		prev, prevID = make([]byte, 32), new(int64)
	}
	// another instance started with a new command key: entries keyed with
	// the old one would break the chain
	if keyID != nil && (auditKey == nil || *keyID != auditKeyCur) {
		return errAuditKeyStale // without the current key an entry breaks the chain
	}
	tenant, err := auditTenant(ctx, tx, actor, target)
	if err != nil {
		return err
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	hash := auditHash(auditKey, prev, at, auditFields(actor, action, target, detail, tenant)...)
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO audit_log(at, actor, action, target, detail, prev, hash, tenant_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		at, actor, action, target, detail, prev, hash, tenant).Scan(&id); err != nil {
		return err
	}
	if auditKey == nil || headID == nil || !hmac.Equal(headMAC, chainMAC(auditKey, "audit-head", *headID, headHash)) {
		return nil // no key, or a missing or forged head: it stays as it is and verification reports it
	}
	// The head moves on only from an entry still in the chain: after the
	// newest entries were deleted it stays at the deleted one, and every
	// verification reports the chain broken. An entry before the end is
	// fine: instances of an older version append without moving the head.
	ok := *headID == *prevID && bytes.Equal(headHash, prev)
	if !ok {
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE id=$1 AND hash=$2)`, *headID, headHash).Scan(&ok); err != nil || !ok {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE audit_head SET last_id=$1, last_hash=$2, mac=$3`, id, hash, chainMAC(auditKey, "audit-head", id, hash))
	return err
}

// auditTx is a transaction whose audit entries are appended at its commit:
// the global audit lock is then held for the append and the commit only, not
// for the rest of a long transaction such as a check in. Entries made inside
// a savepoint (tx.Begin) are written at once.
type auditTx struct {
	pgx.Tx
	pending  []auditEntry
	atCommit []func(context.Context, pgx.Tx) error // run before the audit entries
}

type auditEntry struct {
	tenant                        int64 // of the request (entryTenant)
	actor, action, target, detail string
}

func (t *auditTx) Commit(ctx context.Context) error {
	for _, f := range t.atCommit {
		if err := f(ctx, t.Tx); err != nil {
			return err
		}
	}
	for _, e := range t.pending {
		if err := audit(withTenant(ctx, e.tenant), t.Tx, e.actor, e.action, e.target, e.detail); err != nil {
			return err
		}
	}
	return t.Tx.Commit(ctx)
}

// auditTenant is the tenant of an entry: the tenant the request acts for
// or the one its object belongs to (entryTenant), else the tenant of the
// device it is about, else the tenant of the acting account (sign ins and
// refusals run outside a tenant request), else none (a global entry).
func auditTenant(ctx context.Context, tx pgx.Tx, actor, target string) (*int64, error) {
	if t := entryTenant(ctx); t != 0 {
		return &t, nil
	}
	var t *int64
	if target != "" {
		err := tx.QueryRow(ctx, `SELECT tenant_id FROM devices WHERE id=$1`, target).Scan(&t)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if t != nil {
			return t, nil
		}
	}
	// A group account without tenant that is no longer admin acts in the
	// default tenant (loadTenant); its sign ins and sign outs belong there too.
	err := tx.QueryRow(ctx, `SELECT coalesce((SELECT CASE WHEN tenant_id IS NULL AND from_group AND role <> 'admin'
			AND EXISTS (SELECT 1 FROM tenants WHERE id <> 1) THEN 1 ELSE tenant_id END FROM console_users WHERE email=$1),
		(SELECT tenant_id FROM local_admins WHERE 'local:' || name = $1))`, actor).Scan(&t)
	return t, err
}

// auditAction runs an admin change and its audit entry in one transaction.
func (s *Server) auditAction(ctx context.Context, actor, action, target, detail string, fn func(pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if fn != nil {
		if err := fn(tx); err != nil {
			return err
		}
	}
	if err := audit(ctx, tx, actor, action, target, detail); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// problemCodes are the machine readable error codes of the problem types.
var problemCodes = map[int]string{
	http.StatusBadRequest: "bad_request", http.StatusUnauthorized: "unauthorized", http.StatusForbidden: "forbidden",
	http.StatusNotFound: "not_found", http.StatusMethodNotAllowed: "method_not_allowed", http.StatusConflict: "conflict",
	http.StatusPreconditionFailed: "precondition_failed", http.StatusRequestEntityTooLarge: "too_large",
	http.StatusUnsupportedMediaType: "unsupported_media_type", http.StatusUnprocessableEntity: "invalid",
	http.StatusPreconditionRequired: "precondition_required", http.StatusTooManyRequests: "rate_limited",
	http.StatusInternalServerError: "internal", http.StatusServiceUnavailable: "busy",
}

// problem answers the agent API with RFC 9457 problem details, so clients
// can tell errors apart by status and type instead of parsing text. The type
// is urn:limdm:problem:<code>, the code is also a member of its own.
func problem(w http.ResponseWriter, status int, detail string) { problemField(w, status, "", detail) }

// problemField is a problem; a 422 names the request field it is about in
// errors (empty when it concerns the request as a whole).
func problemField(w http.ResponseWriter, status int, field, detail string) {
	problemCode(w, status, "", field, detail)
}

// problemCode is problemField with a code of its own (empty: the status's).
func problemCode(w http.ResponseWriter, status int, code, field, detail string) {
	if lang := w.Header().Get("Content-Language"); lang != "" && lang != "en" {
		detail = friendlyError(lang, detail).Text // admin API: the caller's language (need)
	}
	if code == "" {
		code = problemCodes[status]
	}
	if code == "" {
		code = strconv.Itoa(status)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := map[string]any{"type": "urn:limdm:problem:" + code, "code": code, "title": http.StatusText(status), "status": status, "detail": detail}
	if status == http.StatusUnprocessableEntity {
		body["errors"] = []map[string]string{{"field": field, "message": detail}}
	}
	_ = json.NewEncoder(w).Encode(body)
}

// retryLater answers 503 with Retry-After: the server is overloaded, not the
// request wrong; agents wait that long before they try again.
func retryLater(w http.ResponseWriter, seconds int, detail string) {
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	problem(w, http.StatusServiceUnavailable, detail)
}

// failAPI logs an internal error and answers with a generic problem; a busy
// database (lock or statement timeout, no free connection) is a 503 the
// agent retries after Retry-After.
func (s *Server) failAPI(w http.ResponseWriter, err error) {
	if overloaded(err) {
		s.log.Warn("agent request: database busy", "err", err, "request_id", requestID(w))
		retryLater(w, 30+mrand.IntN(90), "server busy, retry later") //nolint:gosec // jitter, not a secret
		return
	}
	s.log.Error("agent request failed", "err", err, "request_id", requestID(w))
	problem(w, http.StatusInternalServerError, "internal error")
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if overloaded(err) {
		s.log.Warn("request: database busy", "err", logSafe(err.Error()), "request_id", logSafe(requestID(w)))
		w.Header().Set("Retry-After", "30")
		http.Error(w, "server busy, try again in a moment", http.StatusServiceUnavailable)
		return
	}
	s.log.Error("request failed", "err", logSafe(err.Error()), "request_id", logSafe(requestID(w)))
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// truncate makes text from devices and users storable: PostgreSQL TEXT takes
// neither NUL bytes nor invalid UTF-8. The result is at most n bytes and cut
// on a character boundary.
func truncate(s string, n int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
	if len(s) <= n {
		return s
	}
	suffix := "…"
	if n >= 1000 {
		suffix = "\n[truncated]"
	}
	cut := max(n-len(suffix), 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// jsonb encodes v for a JSONB column: nil slices become [] (not the JSON
// null that jsonb_array_* functions reject) and NUL characters, which JSONB
// refuses, are dropped from every string.
func jsonb(v any) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return "[]"
	}
	if !bytes.Contains(b, []byte(`\u0000`)) {
		return string(b)
	}
	var x any
	if json.Unmarshal(b, &x) != nil {
		return "[]"
	}
	var clean func(any) any
	clean = func(v any) any {
		switch t := v.(type) {
		case string:
			return strings.ReplaceAll(t, "\x00", "")
		case []any:
			for i := range t {
				t[i] = clean(t[i])
			}
		case map[string]any:
			m := make(map[string]any, len(t))
			for k, e := range t {
				m[strings.ReplaceAll(k, "\x00", "")] = clean(e)
			}
			return m
		}
		return v
	}
	b, _ = json.Marshal(clean(x))
	return string(b)
}

// consoleFilter refuses console requests from networks outside the allowed
// list or in the blocked list. Health checks, SCIM (bearer token, the
// identity provider's addresses) and the install script for devices stay
// reachable.
func (s *Server) consoleFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if consoleOpenPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if rt := s.rt.Load(); rt != nil && !consoleAllowed(rt, clientIP(r)) {
			ip := "invalid"
			if a, err := netip.ParseAddr(clientIP(r)); err == nil {
				ip = a.String() // parsed, never the raw header text
			}
			s.log.Warn("console request refused by network list", "ip", ip)
			s.errorPage(w, r, session{}, http.StatusForbidden, "access from this network is not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// consoleOpenPath: health checks, SCIM and the install script, which the
// network lists of the console never block.
func consoleOpenPath(p string) bool {
	return p == "/healthz" || p == "/readyz" || p == "/install.sh" || strings.HasPrefix(p, "/scim/")
}

// storeEvents saves the device's event lines; tamper reports also go to the
// chained audit log and come back as a webhook event. since is the previous
// check in: device times are clamped to it and now (events_clock.go).
func (s *Server) storeEvents(ctx context.Context, tx pgx.Tx, id string, events []string, since time.Time) (*webhookEvent, error) {
	var tamper, evText []string
	var evAt []time.Time
	now := time.Now().UTC()
	for i, ev := range events {
		if i >= 500 {
			break
		}
		at, msg := eventTime(ev, now, since)
		// only the event itself, not text inside it (script output names
		// anything): "<time> tamper: <message>"
		if rest, ok := strings.CutPrefix(msg, "tamper: "); ok { // security relevant: chained audit log
			checked, err := checkReleaseClaim(ctx, tx, id, at, rest)
			if err != nil {
				return nil, err
			}
			tamper = append(tamper, truncate(checked, 500))
			if err := audit(ctx, tx, "device:"+id, "agent.tamper", id, truncate(ev+strings.TrimPrefix(checked, rest), 2000)); err != nil {
				return nil, err
			}
			continue
		}
		if storeLockTamper(msg) { // also an event: the console shows it in the reader's language
			tamper = append(tamper, truncate(msg, 500))
			if err := audit(ctx, tx, "device:"+id, "agent.tamper", id, truncate(ev, 2000)); err != nil {
				return nil, err
			}
		}
		evAt, evText = append(evAt, at), append(evText, truncate(msg, 2000))
	}
	if len(evText) > 0 {
		// one writer at a time from the insert to the commit, as for the audit
		// log: ids then become visible in commit order, and the syslog cursor
		// (id > last sent) cannot skip an event committed late with a smaller id
		insert := func(ctx context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockEvents); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO device_events(device_id, at, detail) SELECT $1, a, d FROM unnest($2::timestamptz[], $3::text[]) AS e(a, d)`,
				id, evAt, evText)
			return err
		}
		if d, ok := tx.(*auditTx); ok {
			d.atCommit = append(d.atCommit, insert) // the lock is then held for the commit only
		} else if err := insert(ctx, tx); err != nil {
			return nil, err
		}
	}
	if len(tamper) == 0 {
		return nil, nil
	}
	var host string
	if err := tx.QueryRow(ctx, `UPDATE devices SET tampered_at=now() WHERE id=$1 RETURNING hostname`, id).Scan(&host); err != nil {
		return nil, err
	}
	return &webhookEvent{Type: "device.tamper", DeviceID: id, Hostname: host, Detail: truncate(strings.Join(tamper, "; "), 2000),
		Console: s.cfg.PublicURL + "/devices/" + id}, nil
}

// storeLockTamper reports the store lock events that count as a tamper
// attempt: a package transaction outside LiMDM (sudo dnf, sudo apt) and a
// removed or changed package manager guard.
func storeLockTamper(msg string) bool {
	if !strings.HasPrefix(msg, "package transaction outside LiMDM by ") && !strings.HasPrefix(msg, "store lock guard ") {
		return false
	}
	k, _ := api.ParseEvent(msg)
	return k == "store_pkg_outside" || k == "store_guard_removed"
}

// deliverCommands hands out pending commands. They are delivered until a
// result arrives (the agent ignores IDs it already ran), so a lost response
// cannot drop them; after 7 days they expire and secrets in them are cleared.
func (s *Server) deliverCommands(ctx context.Context, tx pgx.Tx, id string) ([]api.Command, error) {
	if err := expireCommands(ctx, tx, id); err != nil {
		return nil, err
	}
	// RETURNING has no order; the agent runs commands in the order received,
	// so "install updates" before "restart" must stay in that order
	rows, err := tx.Query(ctx, `WITH sent AS (UPDATE commands SET status='sent', updated_at=now() WHERE device_id=$1 AND status IN ('pending','sent')
		RETURNING id, type, payload, created_at, signature) SELECT * FROM sent ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	cmds, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (api.Command, error) {
		var c api.Command
		return c, row.Scan(&c.ID, &c.Type, &c.Payload, &c.CreatedAt, &c.Signature)
	})
	if err != nil {
		return nil, err
	}
	return cmds, s.attachRecoveryKeys(ctx, tx, id, cmds)
}

// noticeOf turns a compliance or tamper webhook event into a notice.
func noticeOf(ev *webhookEvent) notice {
	n := notice{Type: ev.Type, DeviceID: ev.DeviceID, Hostname: ev.Hostname, URL: ev.Console}
	switch ev.Type {
	case "device.tamper":
		n.Severity, n.Title, n.Text = "critical", "Tamper attempt on "+ev.Hostname, ev.Detail
	default:
		n.Severity, n.Title = "warning", ev.Hostname+" is non-compliant"
		n.Text = fmt.Sprintf("%d checks failing since %s.", ev.Failing, ev.Since.Local().Format("2006-01-02 15:04"))
	}
	return n
}

// notifyDevice completes notices of a device with host name and link and sends them.
func (s *Server) notifyDevice(id string, notices []notice) {
	if len(notices) == 0 {
		return
	}
	var host string
	var tenantID int64
	// without its tenant a notice would go out as a global one (tenant 0):
	// tenant channels would miss it and nothing says which tenant it is
	if err := s.db.QueryRow(context.Background(), `SELECT hostname, tenant_id FROM devices WHERE id=$1`, id).Scan(&host, &tenantID); err != nil {
		s.log.Error("device notice not sent", "device", id, "notices", len(notices), "err", err)
		return
	}
	for _, n := range notices {
		n.DeviceID, n.Hostname, n.Tenant = id, firstNonEmpty(n.Hostname, host), tenantID
		if n.URL == "" {
			n.URL = s.cfg.PublicURL + "/devices/" + id
		}
		if !strings.Contains(n.Title, n.Hostname) {
			n.Title += " (" + n.Hostname + ")"
		}
		s.notify(n)
	}
}

// secretCommands carry a credential in their payload, cleared once the
// device answered or the command expired.
var secretCommands = []string{"user_create", "user_password"}

// expireCommands ends the open commands of a device ("" every device) after
// 7 days, or at once for a retired or wiped one, and clears the secrets in them. It
// runs at check in, on retire and in the hourly prune: a device that never
// checks in again must not keep a password in the database and its backups.
func expireCommands(ctx context.Context, q execer, deviceID string) error {
	_, err := q.Exec(ctx, `UPDATE commands SET status='expired', updated_at=now(),
		payload=CASE WHEN type = ANY($2) THEN '' ELSE payload END
		WHERE ($1 = '' OR device_id=$1) AND status IN ('pending','sent')
		AND (created_at < now() - interval '7 days' OR device_id IN (SELECT id FROM devices WHERE retired OR wiped_at IS NOT NULL))`, deviceID, secretCommands)
	return err
}

// logSafe keeps a value on one log line.
func logSafe(v string) string {
	return strings.ReplaceAll(strings.ReplaceAll(v, "\n", ""), "\r", "")
}
