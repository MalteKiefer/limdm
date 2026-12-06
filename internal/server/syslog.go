package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Audit entries and device events go to a SIEM as RFC 5424 syslog messages
// when Settings, Operations names a target (udp://host:514, tcp://host:514
// or, with TLS as in RFC 5425, tcp+tls://host:6514; a CA in PEM trusts a
// private CA instead of the system roots; LIMDM_SYSLOG and LIMDM_SYSLOG_CA
// are the initial values). A
// copy outside the database anchors the audit chain externally. Forwarding
// starts with the entries written after the server started and retries
// unsent ones; the loop runs on one instance only.

const syslogSDID = "limdm@32473" // 32473: the IANA example enterprise number (RFC 5612)

// syslogMessage formats one RFC 5424 message (facility 13, log audit).
func syslogMessage(severity int, at time.Time, host, msgid string, params [][2]string, msg string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<%d>1 %s %s limdm-server - %s [%s", 13*8+severity, at.UTC().Format("2006-01-02T15:04:05.000000Z"), syslogToken(host), msgid, syslogSDID)
	for _, p := range params {
		v := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(syslogClean(p[1]))
		fmt.Fprintf(&b, ` %s="%s"`, p[0], v)
	}
	b.WriteString("] ")
	b.WriteString(truncate(syslogClean(msg), 2000))
	return b.String()
}

// syslogClean replaces line breaks and other control characters, which a
// device could put into a detail to forge further messages.
func syslogClean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// syslogToken is a header field: printable ASCII without spaces, or "-".
func syslogToken(s string) string {
	s = strings.Map(func(r rune) rune {
		if r <= 0x20 || r >= 0x7f {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "-"
	}
	return truncate(s, 255)
}

func (s *Server) syslogLoop(ctx context.Context) {
	host, _ := os.Hostname()
	var (
		target, ca           string // the configuration dial belongs to
		scheme               string
		dial                 func(context.Context) (net.Conn, error)
		conn                 net.Conn
		started              bool
		lastAudit, lastEvent int64
	)
	closeConn := func() {
		if conn != nil {
			conn.Close()
			conn = nil
		}
	}
	defer closeConn()
	send := func(m string) error {
		if conn == nil {
			c, err := dial(ctx)
			if err != nil {
				return err
			}
			conn = c
		}
		if scheme != "udp" { // octet counting framing (RFC 6587, RFC 5425)
			m = strconv.Itoa(len(m)) + " " + m
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(m)); err != nil {
			closeConn()
			return err
		}
		return nil
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// target and CA come from Settings, Operations and may change at any time
		if o := s.ops(); o.Syslog != target || o.SyslogCA != ca {
			closeConn()
			target, ca, dial = o.Syslog, o.SyslogCA, nil
			if target != "" {
				u, err := url.Parse(target) // validated by prepare
				if err == nil {
					scheme = u.Scheme
					dial, err = syslogDialer(u, ca)
				}
				if err != nil {
					s.log.Error("syslog", "err", err)
				}
			}
		}
		if dial == nil {
			continue
		}
		// a restored copy or a drill host must not feed the production
		// collector; the cursor stays, forwarding goes on after the resume
		if s.outboundPaused(ctx) {
			closeConn()
			continue
		}
		if !started {
			// continue where the last leader stopped (high availability); the
			// first start begins with new entries
			if err := s.db.QueryRow(ctx, `SELECT coalesce((SELECT last_id FROM syslog_cursor WHERE stream='audit'), (SELECT max(id) FROM audit_log), 0),
				coalesce((SELECT last_id FROM syslog_cursor WHERE stream='events'), (SELECT max(id) FROM device_events), 0)`).Scan(&lastAudit, &lastEvent); err != nil {
				s.log.Error("syslog start", "err", err)
				continue
			}
			started = true
		}
		prevAudit, prevEvent := lastAudit, lastEvent
		if err := s.forwardAudit(ctx, host, &lastAudit, send); err != nil {
			s.log.Warn("syslog forwarding", "err", err)
		} else if err := s.forwardEvents(ctx, host, &lastEvent, send); err != nil {
			s.log.Warn("syslog forwarding", "err", err)
		}
		if lastAudit != prevAudit || lastEvent != prevEvent {
			if _, err := s.db.Exec(ctx, `INSERT INTO syslog_cursor(stream, last_id) VALUES ('audit', $1), ('events', $2)
				ON CONFLICT (stream) DO UPDATE SET last_id = EXCLUDED.last_id`, lastAudit, lastEvent); err != nil {
				s.log.Warn("syslog position", "err", err)
			}
		}
	}
}

// syslogDialer connects to the target of u; tcp+tls verifies the server
// against the system roots or the CA file ca.
func syslogDialer(u *url.URL, ca string) (func(context.Context) (net.Conn, error), error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if u.Scheme != "tcp+tls" {
		return func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, u.Scheme, u.Host) }, nil
	}
	cfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if ca != "" {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("syslog CA: no certificate found")
		}
	}
	td := &tls.Dialer{NetDialer: d, Config: cfg}
	return func(ctx context.Context) (net.Conn, error) { return td.DialContext(ctx, "tcp", u.Host) }, nil
}

// forwardAudit sends audit entries after *last; *last only moves past sent ones.
func (s *Server) forwardAudit(ctx context.Context, host string, last *int64, send func(string) error) error {
	rows, err := s.db.Query(ctx, `SELECT id, at, actor, action, target, detail, encode(hash, 'hex'), coalesce(tenant_id, 0) FROM audit_log WHERE id > $1 ORDER BY id LIMIT 500`, *last)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, tenant int64
		var at time.Time
		var actor, action, target, detail, hash string
		if err := rows.Scan(&id, &at, &actor, &action, &target, &detail, &hash, &tenant); err != nil {
			return err
		}
		params := append(syslogTenant(id, tenant), [][2]string{{"actor", actor}, {"action", action}, {"target", target}, {"hash", hash}}...)
		m := syslogMessage(5, at, host, "audit", params, detail)
		if err := send(m); err != nil {
			return err
		}
		*last = id
	}
	return rows.Err()
}

// syslogTenant are the leading SD params of an entry: its id and the tenant
// it belongs to, so a SIEM can keep tenants apart (none for global entries).
func syslogTenant(id, tenant int64) [][2]string {
	p := [][2]string{{"id", strconv.FormatInt(id, 10)}}
	if tenant != 0 {
		p = append(p, [2]string{"tenant", strconv.FormatInt(tenant, 10)})
	}
	return p
}

// forwardEvents sends device events after *last.
func (s *Server) forwardEvents(ctx context.Context, host string, last *int64, send func(string) error) error {
	rows, err := s.db.Query(ctx, `SELECT id, at, device_id, detail, tenant_id FROM device_events WHERE id > $1 ORDER BY id LIMIT 500`, *last)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, tenant int64
		var at time.Time
		var device, detail string
		if err := rows.Scan(&id, &at, &device, &detail, &tenant); err != nil {
			return err
		}
		if err := send(syslogMessage(6, at, host, "event", append(syslogTenant(id, tenant), [2]string{"device", device}), detail)); err != nil {
			return err
		}
		*last = id
	}
	return rows.Err()
}
