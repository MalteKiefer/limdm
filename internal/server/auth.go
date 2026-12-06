package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/maltekiefer/limdm/internal/api"
)

const (
	sessionCookie = "__Host-limdm_session" // RFC 6265bis: Secure, Path=/, no Domain, so no subdomain can set or override it
	flowCookie    = "__Host-limdm_oidc"    // as the session cookie: no sibling subdomain can plant a flow (login CSRF)
	idleTimeout   = 30 * time.Minute
	maxSession    = 8 * time.Hour
)

type oidcAuth struct {
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
}

func newOIDCAuthFrom(ctx context.Context, issuer, clientID, secret, publicURL string) (*oidcAuth, error) {
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	return &oidcAuth{
		verifier: p.Verifier(&oidc.Config{ClientID: clientID}),
		oauth: oauth2.Config{
			ClientID: clientID, ClientSecret: secret, Endpoint: p.Endpoint(),
			RedirectURL: publicURL + "/auth/callback", Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
		},
	}, nil
}

type session struct {
	Email string    `json:"e"`
	Role  string    `json:"r"` // admin | auditor
	IAT   time.Time `json:"i"`
	Last  time.Time `json:"l"`
	Gen   int64     `json:"g"` // session generation of the account at sign in
	// Tenant the session acts for, 0 for the global view; tenant accounts
	// get theirs from the account on every request, super admins switch.
	Tenant int64 `json:"t,omitempty"`
	Super  bool  `json:"-"` // global account (tenant.go)
	// device scope, loaded from the account on every request (scope.go)
	Tags   []string `json:"-"`
	Groups []string `json:"-"`
	// Scheduled exports cap their device filter at the IDs captured for the run.
	reportDeviceIDs []string
}

type flow struct {
	State, Nonce, Verifier string
	Next                   string // page to return to (safeNext)
	Exp                    time.Time
}

// signed cookies: base64(json).hex(hmac)
func (s *Server) seal(v any) string {
	b, _ := json.Marshal(v)
	p := base64.RawURLEncoding.EncodeToString(b)
	return p + "." + s.mac(p)
}

func (s *Server) unseal(raw string, v any) error {
	p, m, ok := strings.Cut(raw, ".")
	if !ok || !s.macOK(p, m) {
		return errors.New("bad signature")
	}
	b, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (s *Server) mac(p string) string { return macWith(s.cfg.SessionKey, p) }

func macWith(key []byte, p string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(p))
	return hex.EncodeToString(h.Sum(nil))
}

// macOK accepts a MAC by any session key, so a session key rotation does
// not sign everybody out.
func (s *Server) macOK(p, m string) bool {
	for _, k := range append([][]byte{s.cfg.SessionKey}, s.cfg.OldSessionKeys...) {
		if hmac.Equal([]byte(m), []byte(macWith(k, p))) {
			return true
		}
	}
	return false
}

// setCookie sets a cookie for maxAge; maxAge <= 0 deletes it (Max-Age=0 on
// the wire, RFC 6265 5.2.2).
func (s *Server) setCookie(w http.ResponseWriter, name, val string, maxAge time.Duration) {
	age := int(maxAge / time.Second)
	if maxAge <= 0 {
		age, val = -1, ""
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: val, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: true, MaxAge: age,
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	auth := s.oidc()
	if auth == nil {
		http.NotFound(w, r)
		return
	}
	if !s.limit.allow("oidc:"+rateKey(r), 120, 5*time.Minute) { // each start and callback costs the provider a round trip
		s.errorPage(w, r, session{}, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	f := flow{State: randToken(24), Nonce: randToken(24), Verifier: oauth2.GenerateVerifier(), Exp: time.Now().Add(10 * time.Minute),
		Next: safeNext(r.URL.Query().Get("next"))}
	s.setCookie(w, flowCookie, s.seal(f), 10*time.Minute)
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(f.Verifier), oidc.Nonce(f.Nonce)}
	if d := s.settings().AllowedDomain; d != "" {
		opts = append(opts, oauth2.SetAuthURLParam("hd", d)) // Google account chooser hint, enforced below
	}
	if set := s.settings(); set.RequireMFA && len(set.MFAACR) > 0 {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", strings.Join(set.MFAACR, " "))) // a request; the callback checks the result
	}
	http.Redirect(w, r, auth.oauth.AuthCodeURL(f.State, opts...), http.StatusFound)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	auth := s.oidc()
	if auth == nil {
		http.NotFound(w, r)
		return
	}
	if !s.limit.allow("oidc:"+rateKey(r), 120, 5*time.Minute) {
		s.errorPage(w, r, session{}, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	ctx := r.Context()
	var f flow
	c, err := r.Cookie(flowCookie)
	if err != nil || s.unseal(c.Value, &f) != nil || time.Now().After(f.Exp) ||
		!hmac.Equal([]byte(r.URL.Query().Get("state")), []byte(f.State)) {
		s.auditLoginFailure(ctx, r, "state")
		s.errorPage(w, r, session{}, http.StatusBadRequest, "login expired, start again")
		return
	}
	s.setCookie(w, flowCookie, "", -1)
	tok, err := auth.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		s.auditLoginFailure(ctx, r, "code exchange")
		s.errorPage(w, r, session{}, http.StatusUnauthorized, "login failed")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := auth.verifier.Verify(ctx, raw)
	if err != nil || idt.Nonce != f.Nonce {
		s.auditLoginFailure(ctx, r, "id token")
		s.errorPage(w, r, session{}, http.StatusUnauthorized, "login failed")
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		HD            string `json:"hd"`
		// optional; read leniently so a provider's own shape cannot break sign in
		AMR    json.RawMessage `json:"amr"`
		ACR    json.RawMessage `json:"acr"`
		Groups json.RawMessage `json:"groups"`
	}
	if err := idt.Claims(&claims); err != nil {
		s.auditLoginFailure(ctx, r, "claims")
		s.errorPage(w, r, session{}, http.StatusUnauthorized, "login failed")
		return
	}
	email := api.LowerEmail(claims.Email)
	role := s.roleFor(ctx, email, claims.EmailVerified, claims.HD, claimGroups(claims.Groups))
	if role != "" && s.settings().RequireMFA {
		var amr []string
		var acr string
		_ = json.Unmarshal(claims.AMR, &amr)
		_ = json.Unmarshal(claims.ACR, &acr)
		if !mfaSatisfied(s.settings().MFAACR, amr, acr) {
			s.auditLoginDenied(ctx, email, fmt.Sprintf("multi factor authentication required: amr=%q acr=%q", amr, acr))
			s.log.Warn("oidc login failed", "remote", clientIP(r), "reason", "no mfa")
			s.errorPage(w, r, session{}, http.StatusForbidden, "access denied: sign in with multi factor authentication")
			return
		}
	}
	if role == "" {
		s.auditLoginDenied(ctx, email, "not an admin or auditor")
		s.log.Warn("oidc login failed", "remote", clientIP(r), "reason", "not a console user")
		s.errorPage(w, r, session{}, http.StatusForbidden, "access denied")
		return
	}
	now := time.Now()
	if err := s.auditAction(ctx, email, "login", "", role, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE console_users SET last_login=now() WHERE email=$1`, email)
		return err
	}); err != nil {
		s.fail(w, err)
		return
	}
	_, gen := s.account(r.Context(), email)
	s.setCookie(w, sessionCookie, s.seal(session{Email: email, Role: role, IAT: now, Last: now, Gen: gen}), maxSession)
	http.Redirect(w, r, safeNext(f.Next), http.StatusFound)
}

// auditLoginDenied records a refused OIDC sign in within the failure budget
// of auditLoginFailure (any account of the provider can repeat it), keeping
// only addresses that look like one as the actor.
func (s *Server) auditLoginDenied(ctx context.Context, email, why string) {
	if !oidcFailures.take() {
		return
	}
	actor := "oidc"
	if a, err := mail.ParseAddress(email); err == nil && a.Address == email && len(email) <= 254 {
		actor = email
	}
	if err := s.auditAction(context.WithoutCancel(ctx), actor, "login.denied", "", why, nil); err != nil {
		s.log.Error("audit login.denied", "err", err)
	}
}

func (s *Server) roleFor(ctx context.Context, email string, verified bool, hd string, groups []string) string {
	// only a plain address: "local:<name>" would name a local account
	if addr, err := mail.ParseAddress(email); !verified || err != nil || addr.Address != email || strings.HasPrefix(email, localPrefix) {
		return ""
	}
	if set := s.settings(); !api.DomainAllowed(set.OIDCIssuer, email, hd, set.AllowedDomain) {
		return ""
	}
	if err := s.syncGroupUser(ctx, email, groups); err != nil {
		s.log.Error("role from directory group", "err", err)
	}
	return s.oidcRole(ctx, email)
}

// amrFactor maps RFC 8176 amr values to their authentication factor:
// something known, something held, something one is. "user" (presence),
// "mca" (several channels) and unknown values are no factor.
var amrFactor = map[string]string{
	"pwd": "knowledge", "pin": "knowledge", "kba": "knowledge",
	"otp": "possession", "hwk": "possession", "swk": "possession", "sms": "possession", "tel": "possession", "sc": "possession", "pop": "possession",
	"fpt": "inherence", "face": "inherence", "iris": "inherence", "retina": "inherence", "vbm": "inherence",
}

// mfaSatisfied checks the id token: with accepted acr values configured the
// acr must be one of them; otherwise amr must name mfa, or methods of two
// different factors (RFC 8176 2: a password and a one time code, a hardware
// key and a fingerprint). Two possession methods, or one with presence, are
// a single factor.
func mfaSatisfied(acrAllowed, amr []string, acr string) bool {
	if len(acrAllowed) > 0 {
		return acr != "" && slices.Contains(acrAllowed, acr)
	}
	if slices.Contains(amr, "mfa") {
		return true
	}
	factors := map[string]bool{}
	for _, m := range amr {
		if f := amrFactor[m]; f != "" {
			factors[f] = true
		}
	}
	return len(factors) >= 2
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sess, ok := s.session(w, r); ok && s.csrfOK(r, sess) {
		if err := s.revokeSessions(r.Context(), s.db, sess.Email); err != nil { // sign out everywhere
			s.log.Error("revoke sessions", "err", err)
		}
		if err := s.auditAction(r.Context(), sess.Email, "logout", "", "", nil); err != nil {
			s.log.Error("audit logout", "err", err)
		}
	}
	s.setCookie(w, sessionCookie, "", -1)
	http.Redirect(w, r, "/login", http.StatusFound)
}

// session validates the cookie, enforces idle and absolute timeouts and slides
// the idle window.
func (s *Server) session(w http.ResponseWriter, r *http.Request) (session, bool) {
	var sess session
	c, err := r.Cookie(sessionCookie)
	if err != nil || s.unseal(c.Value, &sess) != nil {
		return sess, false
	}
	now := time.Now()
	if !s.refreshSession(r.Context(), &sess, now) {
		return sess, false
	}
	sess.Last = lastActivity(r, sess.Last, now)
	s.setCookie(w, sessionCookie, s.seal(sess), maxSession-now.Sub(sess.IAT))
	return sess, true
}

// refreshSession checks the current authorization without renewing the cookie.
func (s *Server) refreshSession(ctx context.Context, sess *session, now time.Time) bool {
	if now.Sub(sess.Last) > idleTimeout || now.Sub(sess.IAT) > maxSession {
		return false
	}
	// Role is re-evaluated on every request: disabling a user in the console
	// takes effect immediately, removing someone from LIMDM_ADMINS at restart.
	if strings.HasPrefix(sess.Email, localPrefix) && !s.localAllowed() || !strings.HasPrefix(sess.Email, localPrefix) && s.oidc() == nil {
		return false
	}
	role, gen := s.account(ctx, sess.Email)
	if role == "" || gen != sess.Gen { // disabled, removed, or sessions revoked
		return false
	}
	sess.Role = role
	if err := s.loadScope(ctx, sess); err != nil { // fail closed
		s.log.Error("load scope", "err", err)
		return false
	}
	if err := s.loadTenant(ctx, sess); err != nil { // fail closed
		s.log.Warn("load tenant", "login", logSafe(sess.Email), "err", err)
		return false
	}
	return true
}

// idleHeader carries the seconds since the person last used the console
// app; background requests (refetches, live updates) are no activity.
const idleHeader = "X-Idle-Seconds"

// lastActivity is the new start of the idle window: now for a request of
// the person, earlier by the reported idle time for the console app's own
// background requests, unchanged for the live event stream, which
// reconnects every few minutes by itself.
func lastActivity(r *http.Request, last, now time.Time) time.Time {
	if r.URL.Path == "/api/v1/events/stream" {
		return last
	}
	if n, err := strconv.Atoi(r.Header.Get(idleHeader)); err == nil && n > 0 {
		if at := now.Add(-time.Duration(min(n, 86400)) * time.Second); at.After(last) {
			return at
		}
		return last
	}
	return now
}

// csrfInput is what the CSRF token of a session signs: the account, the
// sign in and the tenant view. A tab still holding the token of another
// view (switched in another tab, a disabled tenant) cannot write into the
// view the session has now.
func csrfInput(sess session) string {
	return fmt.Sprintf("csrf|%s|%d|%d", sess.Email, sess.IAT.UnixNano(), sess.Tenant)
}

func (s *Server) csrfToken(sess session) string {
	return s.mac(csrfInput(sess))
}

func (s *Server) csrfOK(r *http.Request, sess session) bool {
	if o := r.Header.Get("Origin"); o != "" && o != s.cfg.PublicURL {
		return false
	}
	return s.macOK(csrfInput(sess), r.FormValue("csrf"))
}
