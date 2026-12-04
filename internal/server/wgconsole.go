package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Console side of the WireGuard hub (wghub.go): its state, the console
// access peers of the caller (Settings, Console access) and the tunnel of a
// device. Console access is personal: everybody sees and revokes their own
// peers, a global admin all of them; a tenant admin only their own. Every
// console account may create its own (at most wgMaxAdminPeers); it ends
// with the account, its role, its tenant and its sessions (wgReconcile).

func (s *Server) wgConsoleRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/wireguard", s.need("read", s.apiWG))
	m.HandleFunc("GET /api/v1/wireguard/admin-peers", s.need("read", s.apiWGAdminPeers))
	m.HandleFunc("POST /api/v1/wireguard/admin-peers", s.need("self", s.apiWGAdminPeerCreate))
	m.HandleFunc("DELETE /api/v1/wireguard/admin-peers/{id}", s.need("self", s.apiWGAdminPeerRevoke))
}

// wgDevice reads the hub interface; a variable so tests run without one.
var wgDevice = func(iface string) (*wgtypes.Device, error) {
	cl, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer func() { _ = cl.Close() }()
	return cl.Device(iface)
}

// wgHandshakes are the last handshakes by public key as the last sync read
// them from this instance's interface (wgCheckKernel); with several
// instances a peer's handshake shows only on the one its packets reach,
// elsewhere it is unknown. Empty when the hub is off.
func (s *Server) wgHandshakes() map[string]time.Time {
	if s.wg != nil {
		if m := s.wg.hs.Load(); m != nil {
			return *m
		}
	}
	return map[string]time.Time{}
}

func handshake(m map[string]time.Time, key string) *time.Time {
	if t, ok := m[key]; ok {
		return &t
	}
	return nil
}

// wgAllPeers: a global admin holding the admin scope sees and revokes every
// console access peer.
func wgAllPeers(c apiCaller) bool { return c.adminScope() && c.sess().Super }

type apiWGState struct {
	Enabled      bool           `json:"enabled"`
	Endpoint     string         `json:"endpoint"`
	HubAddress   string         `json:"hub_address"`
	HubPublicKey string         `json:"hub_public_key"`
	Pool         string         `json:"pool"`
	Interface    string         `json:"interface"`
	InterfaceUp  bool           `json:"interface_up"`
	Required     bool           `json:"required"`     // agents only through the tunnel: always with the hub
	ConsoleOnly  bool           `json:"console_only"` // LIMDM_WG_CONSOLE_ONLY
	Peers        map[string]int `json:"peers"`        // live peers by kind; null unless the caller sees the whole fleet
	// devices that are not retired and have no tunnel, without records a
	// newer enrollment of the same machine replaced: they cannot reach the
	// server while the hub runs (enroll them again); null as peers
	Untunneled *int `json:"devices_without_tunnel"`
}

func (s *Server) apiWG(w http.ResponseWriter, r *http.Request, c apiCaller) {
	if s.wg == nil {
		writeJSON(w, apiWGState{})
		return
	}
	cfg := s.wg.cfg
	st := apiWGState{Enabled: true, Endpoint: cfg.Endpoint, HubAddress: cfg.Hub.String(), HubPublicKey: s.wg.key.PublicKey().String(),
		Pool: cfg.Pool.String(), Interface: cfg.Iface, Required: true, ConsoleOnly: cfg.ConsoleOnly}
	if ifc, err := net.InterfaceByName(cfg.Iface); err == nil {
		st.InterfaceUp = ifc.Flags&net.FlagUp != 0
	}
	// fleet wide numbers only for callers who see the whole fleet (as /metrics)
	if sess := c.sess(); sess.Super && !sess.TenantOnly() && !sess.scoped() && c.Role != "helpdesk" && (len(c.Scopes) == 0 || slices.Contains(c.Scopes, "read")) {
		st.Peers = map[string]int{"device": 0, "bootstrap": 0, "admin": 0}
		st.Untunneled = new(int)
		// a record replaced by a newer enrollment of the same machine (the
		// re-enrollment of the rollout) does not count: retire it
		if err := s.db.QueryRow(r.Context(), `SELECT count(*) FROM devices d WHERE NOT d.retired
			AND NOT EXISTS (SELECT 1 FROM wg_peers p WHERE p.kind = 'device' AND p.device_id = d.id AND p.revoked_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM devices n WHERE d.machine_id <> '' AND n.machine_id = d.machine_id AND n.tenant_id = d.tenant_id
				AND n.enrolled_at > d.enrolled_at AND NOT n.retired)`).Scan(st.Untunneled); err != nil {
			s.apiFail(w, err)
			return
		}
		rows, err := s.db.Query(r.Context(), `SELECT kind, count(*)::int FROM wg_peers WHERE revoked_at IS NULL GROUP BY kind`)
		if err != nil {
			s.apiFail(w, err)
			return
		}
		var kind string
		var n int
		if _, err := pgx.ForEachRow(rows, []any{&kind, &n}, func() error { st.Peers[kind] = n; return nil }); err != nil {
			s.apiFail(w, err)
			return
		}
	}
	writeJSON(w, st)
}

type apiWGPeer struct {
	ID        int64      `json:"id"`
	Login     string     `json:"login"`
	Note      string     `json:"note"`
	Address   string     `json:"address"`
	CreatedAt time.Time  `json:"created_at"`
	Handshake *time.Time `json:"last_handshake"`
	Mine      bool       `json:"mine"`
}

func (s *Server) apiWGAdminPeers(w http.ResponseWriter, r *http.Request, c apiCaller) {
	all := wgAllPeers(c)
	rows, err := s.db.Query(r.Context(), `SELECT id, login, note, host(address), created_at, public_key FROM wg_peers
		WHERE kind = 'admin' AND revoked_at IS NULL AND ($1 OR login = $2) ORDER BY id`, all, c.actor())
	if err != nil {
		s.apiFail(w, err)
		return
	}
	hs := s.wgHandshakes()
	items := []apiWGPeer{}
	var p apiWGPeer
	var key string
	_, err = pgx.ForEachRow(rows, []any{&p.ID, &p.Login, &p.Note, &p.Address, &p.CreatedAt, &key}, func() error {
		p.Handshake, p.Mine = handshake(hs, key), p.Login == c.actor()
		items = append(items, p)
		return nil
	})
	if err != nil {
		s.apiFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"items": items, "all": all})
}

// apiWGAdminPeerCreate gives the caller console access; the answer carries
// the only copy of the private key.
func (s *Server) apiWGAdminPeerCreate(w http.ResponseWriter, r *http.Request, c apiCaller) {
	var body struct {
		Note string `json:"note"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if s.wg == nil {
		problem(w, http.StatusConflict, "the WireGuard hub is off")
		return
	}
	if c.Sess == nil { // the peer ends with its console account; a token has none
		problem(w, http.StatusForbidden, "console access is personal: sign in to the console to create it")
		return
	}
	login := c.Sess.Email
	// revoked peers keep their address 10 minutes: churn must not drain the pool
	if !s.limit.allow("wg-access:"+login, 10, 5*time.Minute) {
		problem(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var id int64
	var conf string
	err := pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) (err error) {
		id, conf, err = s.wg.cfg.adminPeer(r.Context(), tx, s.wg.key, login, login, truncate(body.Note, 200), s.cfg.PublicURL)
		return err
	})
	if err != nil {
		s.apiFail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSONStatus(w, http.StatusCreated, map[string]any{"id": id, "login": login, "config": conf})
}

func (s *Server) apiWGAdminPeerRevoke(w http.ResponseWriter, r *http.Request, c apiCaller) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		problem(w, http.StatusNotFound, "not found")
		return
	}
	err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
		// the audit lock before the peer row, in the order of wgReconcile
		if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(7363)`); err != nil {
			return err
		}
		var login string
		err := tx.QueryRow(r.Context(), `SELECT login FROM wg_peers WHERE id = $1 AND kind = 'admin' AND revoked_at IS NULL FOR UPDATE`, id).Scan(&login)
		if err != nil {
			return err
		}
		if login != c.actor() && !wgAllPeers(c) {
			return pgx.ErrNoRows // someone else's peer is not revealed
		}
		return wgRevoke(r.Context(), tx, c.actor(), "revoked in the console", `id = $1`, id)
	})
	if err != nil {
		s.apiActionFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type apiDeviceTunnel struct {
	Address   string     `json:"address"`
	Handshake *time.Time `json:"last_handshake"`
}

// deviceTunnel is the live tunnel of a device, nil without one or without
// the hub.
func (s *Server) deviceTunnel(ctx context.Context, id string) (*apiDeviceTunnel, error) {
	if s.wg == nil {
		return nil, nil
	}
	var t apiDeviceTunnel
	var key string
	err := s.db.QueryRow(ctx, `SELECT host(address), public_key FROM wg_peers WHERE kind = 'device' AND device_id = $1 AND revoked_at IS NULL
		ORDER BY id DESC LIMIT 1`, id).Scan(&t.Address, &key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.Handshake = handshake(s.wgHandshakes(), key)
	return &t, nil
}
