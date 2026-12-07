package server

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// High availability: several server instances share one PostgreSQL
// database (https://docs.limdm.com/installation/high-availability/). State that must agree between them
// lives in the database; changes reach the other instances with
// LISTEN/NOTIFY (settings, remote shell relay, WireGuard peers). Background jobs run on the
// instance holding their advisory lock (Background), critical sections are
// serialized with clusterLock.

// advisory lock keys besides the audit (7363) and schema (7364) locks
const (
	lockStartup  = 7366 // key material and data initialization at startup
	lockSettings = 7367 // console settings saves
	lockSCIM     = 7368 // SCIM read, modify and write
	lockEvents   = 7369 // device event inserts up to their commit (storeEvents)
	lockBackup   = 7370 // one backup run at a time across instances
	// 7371 is a pair key (packages.go)
	lockBlueprintTree = 7372 // blueprint inheritance changes (checkInheritance)
	lockLogArchive    = 7373 // one log archive run at a time across instances
	lockWGPool        = 7374 // WireGuard address allocation (wghub.go)
	lockWGReconcile   = 7375 // one instance revokes ended WireGuard peers at a time (wgReconcile)
	// 7376 and 7377 are the Flathub refresh and lookup (catalog.go)
)

const (
	instanceBeat  = 10 * time.Second
	instanceAlive = "30 seconds" // an instance not seen for this long is gone
)

// leaderRetry is how often an instance tries to take over a background loop
// another instance runs (and the restart delay after a panic).
var leaderRetry = 15 * time.Second

type cluster struct {
	id        string
	cancel    context.CancelFunc // stops heartbeat and listener (Close)
	listening atomic.Bool        // the notification connection is up
	draining  atomic.Bool        // shutting down: /readyz fails
	stopping  chan struct{}      // closed by Drain
	stopOnce  sync.Once
	// last settings change this instance loaded or saved (updated_at, Unix µs)
	settingsAt atomic.Int64

	mu    sync.Mutex
	boxes map[string]chan relayMsg // remote shell relay mailboxes (shellrelay.go)
}

// startCluster registers this instance and starts its heartbeat and the
// notification listener; Close stops them.
func (s *Server) startCluster() error {
	host, _ := os.Hostname()
	s.ha.id = host + "-" + randToken(6)
	s.ha.stopping = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	s.ha.cancel = cancel
	if err := s.heartbeat(ctx, host); err != nil {
		cancel()
		return fmt.Errorf("register instance: %w", err)
	}
	go func() {
		t := time.NewTicker(instanceBeat)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if err := s.heartbeat(ctx, host); err != nil && ctx.Err() == nil {
				s.log.Warn("instance heartbeat", "err", err)
			}
		}
	}()
	go s.listen(ctx)
	return nil
}

func (s *Server) heartbeat(ctx context.Context, host string) error {
	if _, err := s.db.Exec(ctx, `INSERT INTO server_instances(id, hostname, version, wg_on) VALUES ($1, $2, $3, $4)
		ON CONFLICT (id) DO UPDATE SET seen_at = now()`, s.ha.id, host, Version, s.wg != nil); err != nil {
		return err
	}
	if _, err := s.db.Exec(ctx, `DELETE FROM server_instances WHERE seen_at < now() - interval '1 day'`); err != nil {
		return err
	}
	return s.wgStrayCheck(ctx)
}

// listen keeps one connection listening for notifications, reconnecting
// after failures.
func (s *Server) listen(ctx context.Context) {
	for ctx.Err() == nil {
		err := s.listenOnce(ctx)
		s.ha.listening.Store(false)
		if ctx.Err() != nil {
			return
		}
		s.log.Warn("cluster notifications interrupted, reconnecting", "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (s *Server) listenOnce(ctx context.Context) error {
	pc, err := s.db.Acquire(ctx)
	if err != nil {
		return err
	}
	conn := pc.Hijack() // never back into the pool with LISTEN active
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if _, err := conn.Exec(ctx, `LISTEN limdm_settings; LISTEN limdm_shell; LISTEN limdm_wg`); err != nil {
		return err
	}
	s.ha.listening.Store(true)
	go s.reloadSettings(ctx) // a change saved while the connection was down
	s.wgKick()
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		switch n.Channel {
		case "limdm_settings":
			if n.Payload == "server" {
				go s.reloadSettings(ctx)
			}
		case "limdm_shell":
			s.relayDispatch(n.Payload)
		case "limdm_wg": // a peer added or revoked, or a device, token or account changed
			s.wgKick()
		}
	}
}

// reloadSettings activates settings another instance saved.
func (s *Server) reloadSettings(ctx context.Context) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	was := s.rediscover.Load()
	if err := s.loadSettings(ctx); err != nil {
		s.log.Error("reload settings", "err", err)
		return
	}
	if !was && s.rediscover.Load() {
		go s.rediscoverLoop(ctx)
	}
}

// errLockBusy: another instance held the cluster lock past the wait.
var errLockBusy = errors.New("timed out waiting for another server instance")

// clusterLock serializes a critical section across all server instances
// with a session advisory lock, waiting at most wait for it. unlock
// releases the lock and the connection.
func clusterLock(ctx context.Context, db *pgxpool.Pool, key int64, wait time.Duration) (unlock func(), err error) {
	conn, err := db.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		var ok bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&ok); err != nil {
			conn.Release()
			return nil, err
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			conn.Release()
			return nil, errLockBusy
		}
		select {
		case <-ctx.Done():
			conn.Release()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return func() {
		uctx := context.WithoutCancel(ctx)
		if _, err := conn.Exec(uctx, `SELECT pg_advisory_unlock($1)`, key); err != nil {
			_ = conn.Conn().Close(uctx) // ending the session releases the lock
		}
		conn.Release()
	}, nil
}

// schemaHash identifies the schema this binary applies (readyz).
func schemaHash() string {
	h := sha256.New()
	h.Write([]byte(schema))
	for _, m := range migrations {
		fmt.Fprintf(h, "|%d", m.version)
	}
	for _, ix := range concurrentIndexes {
		h.Write([]byte("|" + ix))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// readyz is the readiness check for load balancers: the database answers,
// holds the schema of this version, keys are loaded, notifications from the
// other instances arrive and the instance is not shutting down.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var problems []string
	if s.ha.draining.Load() {
		problems = append(problems, "shutting down")
	}
	var current bool
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_applied WHERE hash=$1)`, schemaHash()).Scan(&current); err != nil {
		problems = append(problems, "database unreachable")
	} else if !current {
		problems = append(problems, "database schema does not match this version")
	}
	if s.ca == nil || s.netCA == nil || s.cmdKey == nil || auditKey == nil {
		problems = append(problems, "keys not loaded")
	} else if stale, err := auditKeyStale(ctx, s.db); err == nil && stale {
		problems = append(problems, "audit key outdated after a key rotation: restart this instance")
	}
	if !s.ha.listening.Load() {
		problems = append(problems, "not receiving notifications from other instances")
	}
	if len(problems) > 0 {
		http.Error(w, strings.Join(problems, "; "), http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ready"))
}

// Drain starts a graceful shutdown: /readyz fails so load balancers stop
// sending requests; after delay the remote shells this instance holds or
// relays end and are stored. The HTTP servers shut down afterwards.
func (s *Server) Drain(delay time.Duration) {
	s.ha.draining.Store(true)
	time.Sleep(delay)
	s.ha.stopOnce.Do(func() {
		if s.ha.stopping != nil {
			close(s.ha.stopping)
		}
	})
	live := s.shells.all()
	for _, l := range live {
		l.end("the server instance is shutting down")
	}
	deadline := time.After(10 * time.Second)
	for _, l := range live {
		select {
		case <-l.stored:
		case <-deadline:
			return
		}
	}
}

// keyFingerprints names the loaded keys: the active one of each kind and,
// during a rotation, the one being retired ("<kind>_previous").
func (s *Server) keyFingerprints() map[string]string {
	cmd := func(k crypto.Signer) string { return fmt.Sprintf("%x", sha256.Sum256(k.Public().(ed25519.PublicKey))) }
	fp := map[string]string{"device_ca": s.ca.Fingerprint(), "network_ca": s.netCA.Fingerprint(), "command_key": cmd(s.cmdKey)}
	if s.kr.caPrev != nil {
		fp["device_ca_previous"] = s.kr.caPrev.Fingerprint()
	}
	if s.kr.netPrev != nil {
		fp["network_ca_previous"] = s.kr.netPrev.Fingerprint()
	}
	if s.kr.cmdPrev != nil {
		fp["command_key_previous"] = cmd(s.kr.cmdPrev)
	}
	return fp
}

// storeKeyFingerprints records the keys st names after a rotation step
// (keys.go), so instances restarting with the new keys.json pass
// checkSharedKeys.
func (s *Server) storeKeyFingerprints(ctx context.Context, tx pgx.Tx, st map[string]keyState) error {
	disk := &Server{cfg: s.cfg}
	if err := disk.loadKeyStates(st); err != nil {
		return err
	}
	doc, _ := json.Marshal(disk.keyFingerprints())
	_, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES ('key_fingerprints', $1)
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, doc)
	return err
}

// checkSharedKeys makes sure every instance uses the same key material: the
// first instance records the fingerprints, later ones must match them. Two
// instances with separate, freshly created CA directories would otherwise
// each run their own device CA. During a rotation an instance may still
// run the retiring key alone (its directory from before the rotation); after
// finish only the new key passes, and a directory still trusting the
// retired key is refused too.
func (s *Server) checkSharedKeys(ctx context.Context) error {
	fp := s.keyFingerprints()
	doc, _ := json.Marshal(fp)
	var stored map[string]string
	err := s.db.QueryRow(ctx, `INSERT INTO settings(key, value) VALUES ('key_fingerprints', $1) ON CONFLICT (key) DO UPDATE SET key = settings.key
		RETURNING value`, doc).Scan(&stored)
	if err != nil {
		return err
	}
	for _, k := range []string{"device_ca", "network_ca", "command_key"} {
		cur, prev := fp[k], fp[k+"_previous"]
		sCur, sPrev := stored[k], stored[k+"_previous"]
		if (cur == sCur && prev == sPrev) || (sPrev != "" && cur == sPrev && prev == "") {
			continue
		}
		return fmt.Errorf("%s in %s differs from the one the other server instances use: give every instance the same CA directory (https://docs.limdm.com/installation/high-availability/, https://docs.limdm.com/installation/keys/)", k, s.cfg.CADir)
	}
	return nil
}

// checkAuditSwitch refuses to start when the audit chain switched to keyed
// hashes but this instance's CA directory lacks the recorded switch point:
// it would record a second one and break the chain.
func checkAuditSwitch(ctx context.Context, db *pgxpool.Pool, caDir string) error {
	if _, err := ReadAuditKeyedFrom(caDir); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var switched bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action='audit.keyed')`).Scan(&switched); err != nil {
		return err
	}
	if switched {
		return fmt.Errorf("%s/%s is missing although the audit chain already uses keyed hashes: give every instance the same CA directory (https://docs.limdm.com/installation/high-availability/)", caDir, auditKeyedFile)
	}
	return nil
}

// storeAuditVerification records the result of a full audit chain
// verification for all instances and returns the previous result.
// A result whose mac (verificationMAC) does not match counts as unknown:
// prev is then -1, so a break found now is announced.
func (s *Server) storeAuditVerification(ctx context.Context, broken int64) (prev int64, err error) {
	now := time.Now().Truncate(time.Microsecond)
	var old *int64
	var oldAt *time.Time
	var oldMAC []byte
	err = s.db.QueryRow(ctx, `WITH old AS (SELECT `+auditVerificationCols+` FROM settings WHERE key='audit_verification')
		INSERT INTO settings(key, value) VALUES ('audit_verification', jsonb_build_object('broken', $1::bigint, 'at', $2::timestamptz, 'mac', $3::text))
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()
		RETURNING (SELECT b FROM old), (SELECT a FROM old), (SELECT m FROM old)`, broken, now, hex.EncodeToString(verificationMAC(broken, now))).Scan(&old, &oldAt, &oldMAC)
	switch {
	case err != nil || old == nil:
		return 0, err
	case oldAt == nil || !hmac.Equal(oldMAC, verificationMAC(*old, *oldAt)):
		return -1, nil
	}
	return *old, nil
}

const auditVerificationCols = `(value->>'broken')::bigint AS b, (value->>'at')::timestamptz AS a, decode(coalesce(value->>'mac', ''), 'hex') AS m`

// verificationMAC signs a stored verification result with the audit chain
// key, so it cannot be changed in the database to hide a break.
func verificationMAC(broken int64, at time.Time) []byte {
	return chainMAC(auditKey, "audit-verification", broken, binary.BigEndian.AppendUint64(nil, uint64(at.UnixMicro())))
}

// auditVerification is the last full verification: the first broken entry
// (0 = intact) and when it ran (nil = not yet, or a result changed in the
// database).
func (s *Server) auditVerification(ctx context.Context) (broken int64, at *time.Time) {
	var t time.Time
	var mac []byte
	if err := s.db.QueryRow(ctx, `SELECT `+auditVerificationCols+` FROM settings WHERE key='audit_verification'`).Scan(&broken, &t, &mac); err != nil ||
		!hmac.Equal(mac, verificationMAC(broken, t)) {
		return 0, nil
	}
	return broken, &t
}
