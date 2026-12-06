// Package agent implements the LiMDM device agent. It receives declarations
// (desired state), converges to them autonomously, also while offline, and
// reports status per declaration plus status items over mTLS.
package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/maltekiefer/limdm/internal/api"
)

// Set at build time: -ldflags "-X github.com/maltekiefer/limdm/internal/agent.Version=1.0.0 -X github.com/maltekiefer/limdm/internal/agent.UpdatePubKey=<hex>"
var (
	Version      = "0.0.0-dev"
	UpdatePubKey = ""
)

// variables, so tests enroll into a temporary directory
var (
	configFile   = configDir + "/agent.json"
	identityFile = configDir + "/device.pem" // private key + client certificate, one file for atomic rotation
	caFile       = configDir + "/ca.crt"     // pinned device CA, the only trust anchor
)

const (
	configDir   = "/etc/limdm"
	stateDir    = "/var/lib/limdm"
	stateFile   = stateDir + "/state.json"
	renewBefore = 30 * 24 * time.Hour
	// commandKeyGrace: how long commands signed with the previous command
	// key are still accepted after a rollover (commands expire after 7 days)
	commandKeyGrace = 14 * 24 * time.Hour
)

type Config struct {
	Server       string `json:"server"`
	DeviceID     string `json:"device_id"`
	AllowScripts bool   `json:"allow_scripts"` // remote scripts are opt in per device
	// AllowRemoteShell lets IT open an interactive support shell (opt in per device).
	AllowRemoteShell bool `json:"allow_remote_shell,omitempty"`
	// NoFallbackDNS turns off asking Cloudflare and Google (DNS over HTTPS)
	// when the system resolver cannot reach the server.
	NoFallbackDNS bool `json:"no_fallback_dns,omitempty"`
	// WG is the management tunnel (wgtunnel.go); the server URL lies inside it.
	WG *api.WGTunnel `json:"wg,omitempty"`
	// WGPublicKey is the public key of wg.key, so a key and a tunnel of
	// different enrollments never run together (loadWGKey).
	WGPublicKey string `json:"wg_public_key,omitempty"`
	// WGPrev is the last tunnel that had a handshake while WG, sent by the
	// server, has had none yet: the agent falls back to it (ensureTunnel).
	WGPrev *api.WGTunnel `json:"wg_prev,omitempty"`
	// WGRefused is a tunnel from the server that got no handshake (at
	// WGRefusedAt): kept across restarts, so a wrong push is not applied
	// again with every start (setTunnel).
	WGRefused   *api.WGTunnel `json:"wg_refused,omitempty"`
	WGRefusedAt time.Time     `json:"wg_refused_at,omitzero"`
	// WGBypass false keeps the management tunnel's UDP on normal routing:
	// never past another VPN (wgcoexist.go). Default (absent) true; read
	// at start, kept by a new enrollment.
	WGBypass *bool `json:"wg_bypass,omitempty"`
}

// State survives restarts. Declarations are kept so enforcement continues offline.
type State struct {
	Declarations  []api.Declaration    `json:"declarations"`
	DeclToken     string               `json:"declarations_token"`
	Users         []api.User           `json:"users"`
	LastUpdateRun time.Time            `json:"last_update_run"`
	RebootSince   time.Time            `json:"reboot_since"`
	RebootPlanned time.Time            `json:"reboot_planned"`     // when a post update reboot was scheduled
	RebootAt      time.Time            `json:"reboot_at,omitzero"` // when it happens, deferrals included (guarded by evMu)
	RebootDefers  int                  `json:"reboot_defers,omitempty"`
	ScriptRuns    map[string]time.Time `json:"script_runs,omitempty"` // last run of recurring scripts
	ScriptSums    map[string]string    `json:"script_sums,omitempty"` // body, parameters and timeout of the last run (run_on_change)
	Results       []api.CommandResult  `json:"results"`               // not yet reported
	Events        []string             `json:"events"`

	PendingKeys         []pendingKey              `json:"pending_keys,omitempty"`     // recovery keys not yet escrowed
	Escrowed            map[string]time.Time      `json:"escrowed,omitempty"`         // LUKS UUID: escrowed at
	CommandKey          string                    `json:"command_key,omitempty"`      // pinned public key commands are signed with
	CommandKeyPrev      string                    `json:"command_key_prev,omitempty"` // key before the last rollover, accepted until CommandKeyPrevUntil
	CommandKeyPrevUntil time.Time                 `json:"command_key_prev_until,omitzero"`
	SignedSeq           map[string]int64          `json:"signed_seq,omitempty"` // highest accepted sequence number per signed entry (api.SignedSeq)
	Enrollment          string                    `json:"enrollment,omitempty"` // server and device ID this state belongs to
	EscrowNotified      time.Time                 `json:"escrow_notified"`
	Company             string                    `json:"company,omitempty"`
	BrandingHash        string                    `json:"branding_hash,omitempty"`
	Catalog             *api.Catalog              `json:"catalog,omitempty"`            // software catalog for the desktop app
	SignedData          bool                      `json:"signed_data,omitempty"`        // the server signs its data: it always sends its remotes (applyRemotes)
	AppRequests         []api.AppRequest          `json:"app_requests,omitempty"`       // requests not yet sent
	ApprovedInstalled   map[string]bool           `json:"approved_installed,omitempty"` // available apps seen installed after an approval with install (applyCatalog), per user apps as app@user; guarded by evMu
	UserInstalled       map[string][]string       `json:"user_installed,omitempty"`     // username -> Flatpak IDs the agent installed for that user (usercatalog.go); guarded by evMu
	LastContact         time.Time                 `json:"last_contact"`
	ClockSeen           time.Time                 `json:"clock_seen,omitzero"`      // latest time seen (enforceOffline): a clock set back offline is detected
	DirRemoved          map[string]bool           `json:"dir_removed,omitempty"`    // accounts locked because the directory removed them; helpdesk unlocks refused
	DoneCommands        map[int64]time.Time       `json:"done_commands,omitempty"`  // executed command IDs: the server redelivers until it has the result
	RemovePending       map[string]bool           `json:"remove_pending,omitempty"` // removed users whose account lock still has to succeed
	UserLocked          map[string]bool           `json:"user_locked,omitempty"`    // accounts IT locked with user_lock; the SSO rules leave them locked
	UpdateResult        *api.UpdateResult         `json:"update_result,omitempty"`  // agent update outcome not yet reported
	OfflineLocked       bool                      `json:"offline_locked,omitempty"`
	Retired             bool                      `json:"retired,omitempty"`      // IT retired the device: management released, the agent idles (retire)
	FallbackDNS         bool                      `json:"fallback_dns,omitempty"` // server allows the DNS over HTTPS fallback
	DNFProxy            string                    `json:"dnf_proxy,omitempty"`    // proxy= value LiMDM wrote to dnf.conf (dnf4)
	SUSEProxy           *sysconfigOwned           `json:"suse_proxy,omitempty"`   // keys LiMDM manages in /etc/sysconfig/proxy
	SUSEDNS             *sysconfigOwned           `json:"suse_dns,omitempty"`     // keys LiMDM manages in /etc/sysconfig/network/config
	Held                []string                  `json:"held,omitempty"`         // packages LiMDM put on apt hold
	DNFExclude          string                    `json:"dnf_exclude,omitempty"`  // excludepkgs= value LiMDM wrote to dnf.conf
	PacmanIgnore        string                    `json:"pacman_ignore,omitempty"`
	SnapRefresh         string                    `json:"snap_refresh,omitempty"`      // "hold" or "timer=..." LiMDM set in snapd
	ScriptResults       []api.ScriptResult        `json:"script_results,omitempty"`    // recurring script runs not yet reported
	ManagedFiles        []string                  `json:"managed_files,omitempty"`     // paths written for com.limdm.files, removed when undeclared
	ManagedFileSums     map[string]string         `json:"managed_file_sums,omitempty"` // path -> SHA-256 of the content written; removal only when it still matches
	FirewallRules       []fwRule                  `json:"firewall_rules,omitempty"`    // rules LiMDM added
	FirewallEgress      string                    `json:"firewall_egress,omitempty"`   // ufw outgoing default LiMDM set: deny or allow
	CATrustStale        bool                      `json:"ca_trust_stale,omitempty"`    // CA anchors changed, the trust store rebuild has not succeeded yet
	LocalUsers          map[string]localUserState `json:"local_users,omitempty"`       // accounts com.limdm.localusers manages
	Hostname            *hostState                `json:"hostname,omitempty"`          // com.limdm.hostname (hostname.go)
	UpdateRuns          map[string]api.UpdateRun  `json:"update_runs,omitempty"`       // last run per update source
	UpdateGate          *api.UpdateGate           `json:"update_gate,omitempty"`       // the device's update ring as the server last sent it
	SecuritySince       time.Time                 `json:"security_since,omitzero"`     // security updates pending since
	SecurityClearSince  time.Time                 `json:"security_clear,omitzero"`     // no security update pending since (securitySince)
	ArtifactFails       map[string]artifactFail   `json:"artifact_fails,omitempty"`    // failed uploaded packages, scripts and files (applyArtifacts)
	ArtifactApplied     map[string]string         `json:"artifact_applied,omitempty"`  // artifactID -> SHA-256 installed last
	ClockSkew           time.Duration             `json:"clock_skew,omitempty"`        // server clock minus device clock at the last check in
	Hooks               *hookState                `json:"hooks,omitempty"`             // custom installs and install hooks (hooks.go); guarded by evMu
}

type Agent struct {
	cfg    Config
	wg     atomic.Pointer[api.WGTunnel] // the tunnel the server sent last (setTunnel), see tunnel()
	client *http.Client
	host   *host
	log    *slog.Logger
	state  State

	// under wgMu: the last working tunnel while a.tunnel() waits for its
	// first handshake, and a tunnel from the server that never got one
	wgPrev, wgRefused *api.WGTunnel
	wgRefusedAt       time.Time
	// egressDirty: the tunnel endpoints changed, outbound deny needs them
	// (syncTunnelEgress); egressWait (under wgMu): until then no tunnel is
	// given up for a missing handshake; wgNftTried: when installing nftables
	// for the tunnel filter was tried last (main loop only)
	egressDirty atomic.Bool
	egressWait  bool
	wgNftTried  time.Time

	pol        api.Policy
	polView    atomic.Pointer[api.Policy] // copy of pol for other goroutines
	desktop    *desktopServer
	evMu       sync.Mutex            // guards state.Events and state.AppRequests: the desktop socket works from its own goroutines
	lastSeen   map[string]time.Time  // event text -> last time it was queued (repeats are dropped, see event)
	drift      map[string]driftCount // repeats of drift events, reported hourly (events_drift.go)
	store      store
	kick       chan struct{}
	quick      chan struct{} // commands wait: a check in without converging first (pollLoop)
	declStatus []api.DeclarationStatus
	users      []api.User
	reasons    map[string][]string // declaration type -> why it is not active
	fwNotes    []string            // what the firewall remove list did this cycle (firewall_inventory.go)

	// requestSince is when a user's app request started waiting for IT
	// (unix seconds, 0 for none): pollLoop then asks every requestPoll
	requestSince atomic.Int64

	sentStatusHash, sentPkgHash string
	sentFwHash                  string    // firewall inventory (firewall_inventory.go)
	failedUpdate                string    // release version whose update already failed, reported once
	busy                        backoff   // the server asked to come back later (503, 429)
	downloadBusy                backoff   // the download limiter asked to come back later: delays the next update download only
	checkinFailures             int       // failed check ins in a row (checkinWait)
	osqueryTried                time.Time // last osquery install attempt
	syncNow                     bool
	wipeSent                    atomic.Bool    // every result, the wipe's too, reached the server (wipeReboot waits for it)
	retired                     atomic.Bool    // state.Retired for pollLoop
	maintaining                 atomic.Bool    // update runs work in the background (startMaintenance)
	renewNow, renewNetNow       bool           // the server asked for new certificates (CA rotation)
	netCertErr                  string         // last network certificate failure, reported once until it changes
	proxySet                    bool           // a proxy declaration set the environment of this process
	wl                          *api.Workloads // last workload inventory and when it was read (workloads.go)
	wlAt                        time.Time
	// for the desktop tray
	lastCheckin  *time.Time
	lastError    string
	lastChecks   []api.CheckResult
	lastStatus   *api.Status      // of the last full cycle, reused by a quick check in
	lastFullAt   time.Time        // when that full cycle ran
	lastFlatpaks []api.FlatpakApp // from the last inventory, for the desktop catalog
	// lastUserFlatpaks are the per user catalog users' own Flatpaks, read
	// as them by applyUserCatalog, for the check in and the desktop catalog
	lastUserFlatpaks map[string]map[string]string
	userFlMu         sync.Mutex    // guards lastUserFlatpaks: applyUserCatalog writes it from its goroutines
	lastSystem       DesktopSystem // from the last inventory, for limdm info
	shell            atomic.Pointer[runningShell]
	consent          consentHub     // remote shell consent dialogs waiting for an answer
	slow             slowRunner     // scripts and updates (slow.go)
	clockSkew        atomic.Int64   // server clock minus device clock at the last check in (serverNow)
	pollNow          chan struct{}  // netWatch: poll at once after a resume or a network change
	upd              updateDownload // agent update downloading in the background (update.go)
	renewTried       time.Time      // last renewal after the server rejected the certificate (renewRejected)
}

// serverNow is the current time on the server's clock, so the age checks of
// commands and shells do not depend on a device clock that runs ahead or behind.
func (a *Agent) serverNow() time.Time {
	return time.Now().Add(time.Duration(a.clockSkew.Load()))
}

func validServerURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("server URL must be https://host:port")
	}
	return nil
}

// pinnedTLS trusts only the device CA, never system roots, and presents the
// device identity when enrolled (server set). New trust anchors from the
// server apply through swapTransport.setRoots without a restart.
func pinnedTLS(caPEM []byte, server string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA certificate")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	if server != "" {
		var last atomic.Pointer[tls.Certificate]
		tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			b, err := os.ReadFile(identityFile)
			if err != nil {
				if c := last.Load(); c != nil && exists(wipedFile) { // the wipe erased the disk: report its end
					return c, nil
				}
				return nil, err
			}
			c, err := loadIdentity(b)
			if err == nil {
				last.Store(&c)
			}
			return &c, err
		}
	}
	return tc, nil
}

// swapTransport sends through the current transport; setRoots replaces it
// with one that trusts a new CA pool (standard verification, no skipping).
type swapTransport struct {
	tc     *tls.Config
	cur    atomic.Pointer[http.Transport]
	direct atomic.Pointer[http.Transport] // without a proxy: the fallback when the proxy fails
	// proxyFailed is when the proxy last failed (unix nanos): for proxyRetry
	// requests go direct first (netwatch.go)
	proxyFailed atomic.Int64
}

func newSwapTransport(tc *tls.Config) *swapTransport {
	st := &swapTransport{tc: tc}
	st.cur.Store(st.transport(tc, agentProxy))
	st.direct.Store(st.transport(tc, nil))
	return st
}

func (st *swapTransport) transport(tc *tls.Config, proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	dial := fallbackDial()
	if proxy != nil {
		dial = proxyDial(dial)
	}
	return &http.Transport{TLSClientConfig: tc, Proxy: proxy, ForceAttemptHTTP2: true, DialContext: dial,
		TLSHandshakeTimeout: 30 * time.Second, // clients without a timeout (downloads, shell) still give up on a stuck handshake
		// every request shares one HTTP/2 connection: after a roam or a lost
		// path it is dead, and without a health check each request would
		// wait for its own timeout until the kernel gives up (minutes)
		HTTP2:                 &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 10 * time.Second},
		ResponseHeaderTimeout: time.Minute,
	}
}

// RoundTrip goes through the proxy, if any, and directly when the proxy
// fails: a wrong declared proxy (a typo, or one reachable only in the
// office) must not cut the device off from the corrected declaration.
//
// A failed proxy is remembered for proxyRetry: requests then go direct
// first and use the proxy only when the direct path fails, so a laptop
// outside the office does not wait for the proxy on every request.
func (st *swapTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if tunnelDirect.Load() { // the server lies inside limdm0
		return st.direct.Load().RoundTrip(r)
	}
	if u, perr := agentProxy(r); perr != nil || u == nil {
		return st.cur.Load().RoundTrip(r)
	}
	first, second := st.cur.Load(), st.direct.Load()
	skip := proxySkipped(st.proxyFailed.Load(), time.Now())
	if skip {
		first, second = second, first
	}
	resp, err := first.RoundTrip(r)
	if err == nil {
		return resp, nil
	}
	if !skip {
		st.proxyFailed.Store(time.Now().UnixNano())
	}
	if r.Context().Err() != nil {
		return resp, err
	}
	r2 := r.Clone(r.Context())
	if r.Body != nil && r.Body != http.NoBody {
		if r.GetBody == nil {
			return resp, err
		}
		b, gerr := r.GetBody()
		if gerr != nil {
			return resp, err
		}
		r2.Body = b
	}
	if resp2, derr := second.RoundTrip(r2); derr == nil {
		if skip {
			st.proxyFailed.Store(0) // the proxy works again
		}
		return resp2, nil
	}
	return resp, err
}

func (st *swapTransport) CloseIdleConnections() {
	st.cur.Load().CloseIdleConnections()
	st.direct.Load().CloseIdleConnections()
}

// setRoots makes new connections verify the server against pool.
func (st *swapTransport) setRoots(pool *x509.CertPool) {
	tc := st.tc.Clone()
	tc.RootCAs = pool
	st.cur.Swap(st.transport(tc, agentProxy)).CloseIdleConnections()
	st.direct.Swap(st.transport(tc, nil)).CloseIdleConnections()
}

func newClient(tc *tls.Config) *http.Client {
	return &http.Client{Timeout: 2 * time.Minute, Transport: newSwapTransport(tc)}
}

// newCSR creates a file key (ECDSA P-256) and a CSR for it.
func newCSR() (keyPEM []byte, csrPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	if csrPEM, err = csrFor(key); err != nil {
		return nil, "", err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), csrPEM, nil
}

func csrFor(key crypto.Signer) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "limdm-device"}}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// newIdentity creates the key of a device identity with its CSR: in the
// TPM when a TPM 2.0 is usable (with evidence, the EK only for enrollment),
// else as a file key. keyPEM goes into device.pem in front of the certificate.
func newIdentity(log *slog.Logger, enroll bool) (keyPEM []byte, csrPEM string, ev *api.TPMEvidence, ts *tpmSigner, err error) {
	if hasTPM2() {
		if keyPEM, ts, err = newTPMKey(); err == nil {
			if csrPEM, err = csrFor(ts); err == nil {
				if ev, err = tpmEvidence(ts, enroll); err != nil {
					log.Warn("TPM key without attestation", "err", err)
					ev = nil
				}
				return keyPEM, csrPEM, ev, ts, nil
			}
		}
		log.Warn("TPM unusable, using a file key", "err", err)
	}
	keyPEM, csrPEM, err = newCSR()
	return keyPEM, csrPEM, nil, nil, err
}

// fetchPinnedCA downloads the CA and accepts it only if its SHA-256 matches
// the fingerprint shown in the admin UI. The insecure connection is used for
// this single request; the fingerprint is what authenticates the server.
func fetchPinnedCA(server, fingerprint string) ([]byte, error) {
	want := strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))
	c := newClient(verifyByFingerprint(want))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/api/v1/ca", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { // a refused bootstrap slot, a server that wants the bundle
		return nil, newEnrollHTTPError(resp)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("server sent no CA certificate")
	}
	sum := sha256.Sum256(blk.Bytes)
	if hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("CA fingerprint mismatch: got %x, refusing to enroll", sum)
	}
	return b, nil
}

// verifyByFingerprint replaces the system trust store for the very first
// connection: the handshake only succeeds if the server presents a CA
// certificate with the pinned SHA-256 fingerprint and a server certificate that
// chains to it for the requested host. Nothing is read from an unauthenticated peer.
func verifyByFingerprint(fingerprint string) *tls.Config {
	tc := &tls.Config{MinVersion: tls.VersionTLS13}
	// Standard verification would consult system roots, which must not be trusted here;
	// VerifyConnection below performs the full chain verification against the pinned CA.
	tc.InsecureSkipVerify = true
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server sent no certificate")
		}
		roots := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			sum := sha256.Sum256(c.Raw)
			if c.IsCA && hex.EncodeToString(sum[:]) == fingerprint {
				roots.AddCert(c)
			}
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: roots, DNSName: cs.ServerName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err != nil {
			return fmt.Errorf("server certificate does not chain to the pinned CA %s: %w", fingerprint, err)
		}
		return nil
	}
	return tc
}

// Enroll registers the device: the key is created locally and never leaves
// the device, the server signs a CSR after checking the one time token.
func Enroll(server, token, fingerprint string, allowScripts, allowShell bool) error {
	return enroll(server, token, fingerprint, allowScripts, allowShell, nil, nil)
}

// enrollKeys is the device key with its CSR (and TPM evidence). EnrollBundle
// makes it once: a retry through another bootstrap slot sends the same CSR
// and WireGuard key, so the server answers a repeated enrollment whose
// answer got lost with the same device instead of a second one.
type enrollKeys struct {
	keyPEM []byte
	csr    string
	ev     *api.TPMEvidence
	ts     *tpmSigner
}

func newEnrollKeys(log *slog.Logger) (*enrollKeys, error) {
	keyPEM, csr, ev, ts, err := newIdentity(log, true)
	if err != nil {
		return nil, err
	}
	return &enrollKeys{keyPEM: keyPEM, csr: csr, ev: ev, ts: ts}, nil
}

// bundleHint: a server with the WireGuard hub answers a plain enrollment
// (no WireGuard key, or from outside the tunnel) with 400 naming
// wg_public_key; the admin needs the bundle then.
func bundleHint(err error) error {
	var he *enrollHTTPError
	if errors.As(err, &he) && he.code == http.StatusBadRequest && strings.Contains(he.msg, "wg_public_key") {
		return fmt.Errorf("the server takes agents only through WireGuard: enroll with the enrollment bundle of the console "+
			"(limdm-agent enroll --bundle FILE, install-agent.sh --bundle FILE or bundle=FILE in enroll.conf): %w", err)
	}
	return err
}

// enroll is Enroll; wgKey, when set, is the device's new WireGuard key
// (EnrollBundle): its public key goes with the request and the tunnel the
// server answers with replaces the bootstrap tunnel. ik nil makes new keys.
func enroll(server, token, fingerprint string, allowScripts, allowShell bool, wgKey *wgtypes.Key, ik *enrollKeys) error {
	server = strings.TrimRight(server, "/")
	if err := validServerURL(server); err != nil {
		return err
	}
	if fingerprint == "" {
		return errors.New("--fingerprint is required (shown on the enrollment page)")
	}
	caPEM, err := fetchPinnedCA(server, fingerprint)
	if err != nil {
		if wgKey == nil {
			return bundleHint(err)
		}
		return err
	}
	tc, err := pinnedTLS(caPEM, "")
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	if ik == nil {
		if ik, err = newEnrollKeys(log); err != nil {
			return err
		}
	}
	keyPEM, csr, ts := ik.keyPEM, ik.csr, ik.ts
	ev := ik.ev
	if ev != nil { // a retry starts without the credential of the last try
		c := *ev
		c.Activated = nil
		ev = &c
	}
	hostname, _ := os.Hostname()
	client := newClient(tc)
	wgPub, wgPending := "", wgKeyFile+".new"
	if wgKey != nil {
		// stored before the request; it replaces the key of an earlier
		// tunnel only when this enrollment succeeds. A failed try leaves it
		// for the next one (bundleKeys), which the server then recognises.
		wgPub = wgKey.PublicKey().String()
		if err := os.MkdirAll(filepath.Dir(wgPending), 0o700); err != nil {
			return err
		}
		if _, err := writeIfChanged(wgPending, wgKey.String()+"\n", 0o600); err != nil {
			return err
		}
	}
	er, err := postEnroll(client, server, api.EnrollRequest{Token: token, CSR: csr, Hostname: hostname, MachineID: readTrim("/etc/machine-id"), TPM: ev, WGPublicKey: wgPub})
	if wgKey == nil {
		err = bundleHint(err)
	}
	if err != nil {
		return err
	}
	// second round of a TPM enrollment: prove that the AK and EK share the TPM
	if er.TPMChallenge != nil && ts != nil {
		activated, aerr := activateCredential(ts, er.TPMChallenge)
		if aerr != nil {
			log.Warn("enrolling without TPM attestation", "err", aerr)
			ev = nil
		} else {
			ev.Activated = activated
		}
		if er, err = postEnroll(client, server, api.EnrollRequest{Token: token, CSR: csr, Hostname: hostname, MachineID: readTrim("/etc/machine-id"), TPM: ev, WGPublicKey: wgPub}); err != nil {
			return err
		}
	}
	if er.Cert == "" {
		return errors.New("enroll failed: the server sent no certificate")
	}
	if wgKey != nil {
		if er.WG == nil {
			return errors.New("enroll failed: the server sent no WireGuard tunnel for the bundle enrollment")
		}
		if _, err := wgConfig(*er.WG, *wgKey); err != nil {
			return fmt.Errorf("enroll failed: %w", err)
		}
		if err := tunnelServer(server, *er.WG); err != nil {
			return fmt.Errorf("enroll failed: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(identityFile), 0o700); err != nil {
		return err
	}
	if _, err := writeIfChanged(caFile, string(caPEM), 0o644); err != nil {
		return err
	}
	// device.pem and wg.key replace the old ones only after agent.json: a
	// crash in between leaves them as .new, which the agent takes up when
	// they belong to agent.json (takeUpIdentity, loadWGKey). So a new
	// certificate never runs with the old device ID or tunnel.
	idPending := identityFile + ".new"
	if _, err := writeIfChanged(idPending, string(keyPEM)+er.Cert, 0o600); err != nil {
		return err
	}
	c := Config{Server: server, DeviceID: er.DeviceID, AllowScripts: allowScripts, AllowRemoteShell: allowShell}
	var prev Config
	if b, err := os.ReadFile(configFile); err == nil && json.Unmarshal(b, &prev) == nil {
		c.WGBypass = prev.WGBypass // a local decision of IT, not of the enrollment
	}
	if wgKey != nil {
		c.WG, c.WGPublicKey = er.WG, wgPub
	} else if err := removeTunnel(); err != nil { // the tunnel of an earlier enrollment
		log.Warn("removing the earlier WireGuard tunnel", "err", err)
	}
	cfg, _ := json.MarshalIndent(c, "", "  ")
	if _, err = writeIfChanged(configFile, string(cfg)+"\n", 0o600); err != nil {
		return err
	}
	// enrolled from here on: the server has the device, the token is used.
	// What fails now is a warning; the agent completes it on start
	// (takeUpIdentity, loadWGKey, New forgets the old state by its
	// enrollment), a failure would only take the tunnel down and refuse
	// the retry.
	if err := os.Rename(idPending, identityFile); err != nil {
		log.Warn("device certificate stays in "+idPending+", the agent takes it up on start", "err", err)
	}
	if wgKey != nil {
		if err := os.Rename(wgPending, wgKeyFile); err != nil {
			log.Warn("WireGuard key stays in "+wgPending+", the agent takes it up on start", "err", err)
		}
		// the bootstrap tunnel gives way to the device's own; should this
		// fail, the agent sets it up on start (ensureTunnel)
		wgMu.Lock()
		err := tunnelUp(*er.WG, *wgKey)
		wgMu.Unlock()
		if err != nil {
			log.Warn("WireGuard tunnel", "err", err)
		}
	}
	if err := forgetServerState(); err != nil {
		log.Warn("state of the previous enrollment", "err", err)
	}
	return nil
}

// takeUpIdentity completes an enrollment that stopped between agent.json
// and the rename of device.pem.new: the pending certificate belongs to
// agent.json when it names its device ID. Another one stays where it is,
// an enrollment may be writing it right now.
func takeUpIdentity(deviceID string) error {
	p := identityFile + ".new"
	b, err := os.ReadFile(p)
	if err != nil {
		return nil //nolint:nilerr // nothing pending
	}
	if c := pemLeaf(b); c != nil && deviceID != "" && c.Subject.CommonName == deviceID {
		return os.Rename(p, identityFile)
	}
	return nil
}

// TakeUpIdentity is takeUpIdentity for the device ID of agent.json, for
// "run" before it asks Enrolled(): a first enrollment from enroll.conf that
// stopped before device.pem was renamed is complete, not a reason to enroll
// again (CheckReenroll would refuse that). It reports whether it took one up.
func TakeUpIdentity() bool {
	var c Config
	b, err := os.ReadFile(configFile)
	if Enrolled() || err != nil || json.Unmarshal(b, &c) != nil {
		return false
	}
	return takeUpIdentity(c.DeviceID) == nil && Enrolled()
}

// postEnroll sends one enrollment request.
func postEnroll(c *http.Client, server string, er api.EnrollRequest) (api.EnrollResponse, error) {
	var out api.EnrollResponse
	body, _ := json.Marshal(er)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server+"/api/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, newEnrollHTTPError(resp)
	}
	err = json.NewDecoder(resp.Body).Decode(&out)
	return out, err
}

// enrollmentKeys are the state entries of one enrollment: command IDs are
// per server database, so old ones would mark new commands as done, the
// pinned key of another server would refuse every command, the escrowed
// recovery keys belong to the old device record, and the old user list and
// sequence numbers would keep the previous users (sudo included) and refuse
// the new record's data signed at lower sequence numbers. Update ring waves
// count per tenant: an old wave number would block the new ring's waves.
// The declarations of the old tenant (Wi-Fi keys, OIDC secret) go too: the
// device starts from the default declarations until the new ones arrive.
var enrollmentKeys = []string{"command_key", "command_key_prev", "command_key_prev_until", "done_commands",
	"escrowed", "escrow_notified", "signed_seq", "users", "catalog", "signed_data", "update_runs", "update_gate", "retired",
	"declarations", "declarations_token"}

// resetEnrollment is forgetServerState for the state in memory; unsent
// results go too.
func (s *State) resetEnrollment() {
	s.CommandKey, s.CommandKeyPrev, s.CommandKeyPrevUntil, s.DoneCommands, s.Results = "", "", time.Time{}, nil, nil
	s.Escrowed, s.EscrowNotified, s.SignedSeq, s.Users = nil, time.Time{}, nil, nil
	s.Catalog, s.SignedData = nil, false
	s.UpdateRuns, s.UpdateGate = nil, nil
	s.Retired = false
	s.Declarations, s.DeclToken = nil, ""
}

// forgetServerState drops what belonged to the previous enrollment (enrollmentKeys).
func forgetServerState() error {
	b, err := os.ReadFile(stateFile)
	if err != nil {
		return nil // first enrollment
	}
	var st map[string]json.RawMessage
	if json.Unmarshal(b, &st) != nil {
		_ = os.Remove(stateBackup)
		return os.Remove(stateFile)
	}
	for _, k := range enrollmentKeys {
		delete(st, k)
	}
	out, _ := json.Marshal(st)
	_, err = writeIfChanged(stateFile, string(out), 0o600)
	_ = os.Remove(retiredMarker) // managed again
	return err
}

func New(log *slog.Logger) (*Agent, error) {
	if _, err := os.Stat(configFile); err != nil {
		return nil, fmt.Errorf("not enrolled (%w); run: limdm-agent enroll --server URL --fingerprint FP --token-file -", err)
	}
	cfg, tc, cfgErr := loadConfigBackup(log, configFile, caFile)
	if cfg == nil {
		return nil, cfgErr
	}
	h, err := detectHost()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	tunnelDirect.Store(cfg.WG != nil)
	wgFromConfig(cfg)
	a := &Agent{cfg: *cfg, client: newClient(tc), host: h, log: log, kick: make(chan struct{}, 1), quick: make(chan struct{}, 1),
		pollNow: make(chan struct{}, 1), wgPrev: cfg.WGPrev, wgRefused: cfg.WGRefused, wgRefusedAt: cfg.WGRefusedAt}
	a.state = loadState(log, stateFile, stateBackup)
	if cfgErr != nil {
		a.event("agent configuration unusable, running from its backup: %v", cfgErr)
	}
	if err := takeUpIdentity(cfg.DeviceID); err != nil {
		log.Error("device certificate of the last enrollment", "err", err)
	}
	if restored, err := syncIdentityBackup(identityFile, identityBackup); restored { // boot_snapshot.go
		a.event("device certificate restored from %s: /etc/limdm was rolled back (snapshot)", identityBackup)
	} else if err != nil {
		log.Error("identity backup", "err", err)
	}
	a.clockSkew.Store(int64(a.state.ClockSkew)) // command age checks right after a restart
	// enrolled again (other server, new device ID): the previous server's
	// command key, command IDs and unsent results do not apply any more.
	// Checked here as well, since a running agent writes its state back
	// after "enroll" cleaned the file.
	if enr := cfg.Server + " " + cfg.DeviceID; a.state.Enrollment != enr {
		if a.state.Enrollment != "" {
			log.Info("new enrollment: forgetting the previous server's command key, command IDs, escrowed keys and users")
			a.state.resetEnrollment()
		}
		a.state.Enrollment = enr
	}
	if a.state.DeclToken == "" { // never synced: start from the built in baseline
		a.state.Declarations = api.DefaultDeclarations()
	}
	fallbackDNS.Store(a.state.FallbackDNS && !cfg.NoFallbackDNS)
	a.retired.Store(a.state.Retired)
	a.checkRetiredMarker()
	resetShellLeftovers() // a session the previous agent process left open
	a.compose()
	_ = os.Remove(stateDir + "/wiped") // the persistent marker of 0.25: it outlived the restart
	// the agent restarted before the erase ran: start it again
	if _, m := readWiped(); m != "" && m != wipeLUKS {
		info, plan := planWipe()
		out, _, _ := strings.Cut(a.startWipe(info, plan), "\n") // the ATA passwords stay those the server has
		a.event("wipe resumed after an agent restart: %s", out)
	} else if exists(wipedFile) { // wiped, but the restart did not happen yet
		go a.wipeReboot()
	}
	return a, nil
}

// stateBackup is the last state written before the current one: a state
// file that does not parse (an edit by hand, a damaged file system) must
// not drop the pinned command key, the sequence numbers and the executed
// command IDs, which would open the pin to trust on first use again.
const stateBackup = stateFile + ".bak"

// loadState reads the first file that parses (the state file, then its
// backup); a file that does not parse is kept beside it for inspection.
func loadState(log *slog.Logger, files ...string) State {
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var st State
		if err := json.Unmarshal(b, &st); err != nil {
			log.Error("state file unreadable", "file", p, "err", err)
			_ = os.WriteFile(p+".broken", b, 0o600) //nolint:gosec // p is one of the fixed state paths
			continue
		}
		if p == stateBackup {
			log.Warn("state restored from the backup", "file", p)
		}
		return st
	}
	return State{}
}

// compose rebuilds the effective policy from the stored declarations.
func (a *Agent) compose() {
	a.pol, a.declStatus = api.Compose(a.state.Declarations)
	a.users = a.state.Users
	p := a.pol
	a.polView.Store(&p) // for maintainLoop, which runs beside the check in
}

// policy is the composed policy for code outside the check in goroutine.
func (a *Agent) policy() *api.Policy {
	if p := a.polView.Load(); p != nil {
		return p
	}
	return &api.Policy{}
}

// problem records an event and marks the declaration of typ as not achieved.
func (a *Agent) problem(typ, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	a.event("%s", msg)
	if a.reasons != nil {
		a.reasons[typ] = append(a.reasons[typ], msg)
	}
}

// eventRepeat: the same event text is reported once in this window. The
// server gets state changes, not a heartbeat of an unchanged state (a
// remediation failing every cycle, a file rewritten every cycle).
const eventRepeat = 6 * time.Hour

func (a *Agent) event(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	// event texts carry device and server text (rule texts, file paths):
	// one line each, so no forged log lines
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.ReplaceAll(msg, "\r", " ")
	a.log.Info(msg)
	now := time.Now()
	a.evMu.Lock()
	if a.lastSeen == nil {
		a.lastSeen = map[string]time.Time{}
	}
	last, seen := a.lastSeen[msg]
	repeat := seen && now.Sub(last) < eventRepeat && !strings.HasPrefix(msg, "tamper: ")
	if !repeat {
		a.lastSeen[msg] = now
		if len(a.lastSeen) > 2000 { // bounded: forget the window rather than grow
			clear(a.lastSeen)
		}
	} else if driftEvent(msg) {
		a.countDriftLocked(msg, now)
	}
	a.evMu.Unlock()
	if repeat {
		return
	}
	a.addEvent(a.serverNow().UTC().Format(time.RFC3339) + " " + msg) // the server keys retention and order on it
}

// addEvent queues one line for the next check in (bounded while offline).
func (a *Agent) addEvent(line string) {
	a.evMu.Lock()
	defer a.evMu.Unlock()
	a.addEventLocked(line)
}

func (a *Agent) addEventLocked(line string) {
	if len(a.state.Events) >= 500 {
		// full while offline: drop the oldest routine line, never a tamper report
		i := slices.IndexFunc(a.state.Events, func(e string) bool { return !strings.Contains(e, " tamper: ") })
		if i < 0 {
			i = 0
		}
		a.state.Events = slices.Delete(a.state.Events, i, i+1)
	}
	a.state.Events = append(a.state.Events, line)
}

// pendingEvents copies the queued events.
func (a *Agent) pendingEvents() []string {
	a.evMu.Lock()
	defer a.evMu.Unlock()
	a.flushDriftLocked(time.Now())
	return slices.Clone(a.state.Events)
}

func (a *Agent) saveState() {
	if err := a.saveStateErr(); err != nil {
		a.log.Error("save state", "err", err)
	}
}

func (a *Agent) saveStateErr() error {
	a.evMu.Lock()
	b, err := json.Marshal(a.state)
	a.evMu.Unlock()
	if err != nil {
		return err
	}
	// the previous state becomes the backup: a write that leaves an
	// unreadable file behind still finds the state before it
	if prev, rerr := os.ReadFile(stateFile); rerr == nil && json.Valid(prev) && string(prev) != string(b) {
		if err := linkBackup(stateFile, stateBackup); err != nil {
			a.log.Error("state backup", "err", err)
		}
	}
	_, err = writeIfChanged(stateFile, string(b), 0o600)
	return err
}

// linkBackup makes the current file the backup by a hard link: the new
// state is then renamed over file, and the link keeps the previous one
// without writing and syncing it a second time. Renamed into place, so a
// backup always exists.
func linkBackup(file, backup string) error {
	tmp := backup + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Link(file, tmp); err != nil {
		return err
	}
	err := os.Rename(tmp, backup)
	_ = os.Remove(tmp) // left when backup already was this file (rename of one inode onto itself)
	return err
}

// Run loops until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	a.log.Info("agent started", "version", Version, "server", a.cfg.Server, "device", a.cfg.DeviceID, "os", a.host.Name)
	wake := make(chan os.Signal, 1)
	signal.Notify(wake, syscall.SIGUSR1) // "recovery-key" asks for an immediate check in
	defer signal.Stop(wake)
	a.desktop = &desktopServer{a: a, queued: map[string]bool{}, inflight: map[string]bool{}}
	a.store.jobs = map[string]*appJob{}
	// the stored declarations (never synced: the baseline) say which disks
	// need a recovery key: the desktop asks for it now, not after the first
	// cycle, which takes minutes on a new device
	a.publishDesktop()
	go a.serveDesktop(ctx)
	go a.pollLoop(ctx)
	a.startSlow(ctx)
	go a.logLoop(ctx)       // logs.go, idle without com.limdm.logging
	go a.markAlive(ctx)     // update.go, the watchdog's rollback check
	go heartbeat(ctx)       // heartbeat.go, systemd restarts a frozen or hung agent
	go a.netWatch(ctx)      // netwatch.go, resume and network changes
	a.enforceOffline(false) // before anything else: the device may have been off for a long time
	adoptPkgRun(ctx)        // pkgguard.go: the previous process's package run token
	sweepHooks()            // hooks.go: work and output dirs of hook runs a restart left behind
	quick := false
	for {
		if a.retired.Load() {
			if !a.retiredWait(ctx) {
				a.saveState()
				return nil
			}
			continue
		}
		_ = a.survive("cycle", func() { a.cycle(ctx, quick) })
		// a quick check in that ran commands reports their results at once
		if quick && a.checkinFailures == 0 && len(a.state.Results) > 0 {
			continue
		}
		quick = false
		interval := a.checkinInterval()
		// jitter spreads the fleet: after a blueprint change every device would
		// otherwise check in at the same moment
		wait := checkinWait(interval, a.checkinFailures)
		// syncNow stays set until a full cycle converges (cycle clears it): a
		// quick cycle in between (commands, wake) must not swallow it. While
		// updates run, their end starts the full cycle
		if a.syncNow && !a.maintaining.Load() {
			wait = 5*time.Second + time.Duration(mrand.Int64N(int64(55*time.Second))) //nolint:gosec // scheduling jitter
		}
		wait = a.busy.wait(wait)
		qc := a.quick
		if a.checkinFailures > 0 { // the server is unreachable: quick check ins wait for the backoff too
			qc = nil
		}
		select {
		case <-ctx.Done():
			a.saveState()
			return nil
		case <-time.After(wait):
		case <-wake: // queued tamper events or recovery keys: send them now
			quick = true
		case <-a.kick:
		case <-qc:
			quick = true
		}
	}
}

// quickAllowed: a quick check in reuses the last full status, which must
// exist and be younger than the check in interval. Pending commands every
// few seconds would otherwise starve the full cycle (converging, inventory,
// certificate renewal).
//
// While update runs work in the background every check in is quick: a full
// cycle would wait for the package manager (installs, pending updates)
// and with it the lock, lost mode and wipe commands; the end of the runs
// starts the full cycle.
func (a *Agent) quickAllowed() bool {
	return a.lastStatus != nil && (time.Since(a.lastFullAt) < a.checkinInterval() || a.maintaining.Load())
}

// checkinInterval is the declared time between full check ins.
func (a *Agent) checkinInterval() time.Duration {
	if d := time.Duration(a.pol.CheckinSeconds) * time.Second; d > 0 {
		return d
	}
	return 5 * time.Minute
}

// checkToDecl links compliance checks to the declaration whose goal they verify.
var checkToDecl = map[string]string{
	"disk.recovery": api.TypeDiskEncryption, "disk.tpm": api.TypeDiskEncryption, "boot.password": api.TypeBootloader,
	"desktop.screenlock": api.TypeScreenLock, "firewall.active": api.TypeFirewall, "os.supported": api.TypeOSVersion,
	"updates.auto": api.TypeUpdates, "updates.security": api.TypeUpdates, "updates.reboot": api.TypeUpdates, "auth.sso": api.TypeLogin,
	"agent.osquery": api.TypeAgent,
}

// converge enforces every declaration and verifies the result.
func (a *Agent) converge() []api.CheckResult {
	a.reasons = map[string][]string{}
	a.enforce()
	checks := a.evaluate()
	for _, c := range checks {
		if c.Status != fail {
			continue
		}
		typ, ok := checkToDecl[c.ID]
		if !ok {
			typ = api.TypeCompliance
		}
		a.reasons[typ] = append(a.reasons[typ], c.ID+": "+c.Detail)
	}
	return checks
}

func (a *Agent) declarationStatus() []api.DeclarationStatus {
	out := slices.Clone(a.declStatus)
	for i := range out {
		if r := a.reasons[out[i].Type]; out[i].Valid && len(r) > 0 {
			out[i].Active, out[i].Reasons = false, r
		}
		if out[i].Type == api.TypeHostname {
			out[i].Info = a.hostnameNotes()
		}
		if out[i].Type == api.TypeFirewall {
			out[i].Info = a.fwNotes
		}
	}
	return out
}

// collectStatus converges and reads the inventory for a full check in.
func (a *Agent) collectStatus(ctx context.Context) api.Status {
	a.renewIdentity(ctx)
	a.ensureNetworkCert(ctx)
	a.checkUpdateOutcome()
	a.guardWatchdog()
	checks := a.converge()
	a.lastChecks = checks
	a.collectAuthEvents()

	inv := a.host.inventory(a.pol.Privacy)
	for i := range inv.Accounts {
		inv.Accounts[i].Removed = a.state.DirRemoved[inv.Accounts[i].Name]
	}
	inv.Certificates = a.certInfo()
	inv.WireGuardKeys = wireguardKeys(a.pol.Extra.Network)
	inv.HostnameInfo = a.hostnameInfo(a.pol.Privacy)
	a.applyCatalog(inv.Flatpaks)
	a.scanPkgHistory() // package transactions outside the agent (store lock, pkghistory.go)
	inv.Apps = append(a.catalogStates(inv.Flatpaks), a.userCatalogStates(inv.Flatpaks)...)
	a.lastFlatpaks = inv.Flatpaks
	a.lastSystem = DesktopSystem{OS: osLabel(inv.OSName, inv.OSVersion), Kernel: inv.Kernel, Arch: inv.Arch,
		Inventory: inv.Source, Vendor: inv.Vendor, Model: inv.Model, Serial: inv.Serial}
	return api.Status{Inventory: inv, Checks: checks, Declarations: a.declarationStatus(), CatalogVersion: CatalogVersion, Updates: a.updateStatus(),
		Workloads: a.workloads()}
}

// cycle converges, collects the inventory and checks in. A quick cycle
// (commands wait, see pollLoop) skips converging and the inventory and sends
// the hashes of the last full cycle: the commands arrive in one round trip
// instead of after minutes of package and inventory queries.
func (a *Agent) cycle(ctx context.Context, quick bool) {
	defer a.trackCycle()()
	a.ensureTunnel()     // the agent's only way to the server, when it has one
	a.syncTunnelEgress() // a new tunnel endpoint needs its outbound rule now
	if a.maintaining.Load() && a.lastStatus != nil {
		quick = true
	}
	quick = quick && a.quickAllowed()
	if !quick {
		a.ensureNft()
		a.syncNow = false // this cycle converges; the check in below may ask again
		// after the check in and its commands, also when the server is
		// unreachable: updates install offline too
		defer a.startMaintenance(time.Now())
	}
	defer a.saveState()
	defer a.publishDesktop()
	a.takeSlowResults()
	// quick cycles too: the wake signal (tamper-report, recovery-key) asks
	// for one, and the package scripts stop the agent right after
	a.takeEscrowRequests()
	a.collectTamper()
	var status api.Status
	if quick {
		status = *a.lastStatus
	} else {
		a.clampFutureTimes(time.Now())
		status = a.collectStatus(ctx)
		a.lastStatus, a.lastFullAt = &status, time.Now()
	}
	statusHash := statusHashOf(status)
	req := api.CheckinRequest{AgentVersion: Version, Arch: runtime.GOARCH, DeclarationsToken: a.state.DeclToken,
		StatusHash: statusHash, Results: a.state.Results, Events: a.pendingEvents(), Metrics: metrics(), BrandingHash: a.state.BrandingHash,
		UpdateResult: a.state.UpdateResult, ScriptResults: a.state.ScriptResults, CommandKey: a.state.CommandKey, Proxied: !tunnelDirect.Load() && proxiedTo(a.cfg.Server)}
	req.Results = resultsBatch(req.Results)
	if b, err := os.ReadFile(caFile); err == nil {
		sum := sha256.Sum256(b)
		req.CAHash = hex.EncodeToString(sum[:])
	}
	if c := netCert(); c != nil {
		req.NetCertSerial = c.SerialNumber.Text(16) // the server revokes the certificates it replaced
	}
	if a.state.Catalog != nil {
		req.CatalogHash = a.state.Catalog.Hash
	}
	a.evMu.Lock()
	req.AppRequests = slices.Clone(a.state.AppRequests)
	a.evMu.Unlock()
	// an invalid key would make the server reject every check in
	a.state.PendingKeys = slices.DeleteFunc(a.state.PendingKeys, func(k pendingKey) bool { return !k.Valid() })
	sentKeys := slices.Clone(a.state.PendingKeys[:min(len(a.state.PendingKeys), maxSentKeys)])
	for _, k := range sentKeys {
		req.RecoveryKeys = append(req.RecoveryKeys, k.RecoveryKey)
	}
	if statusHash != a.sentStatusHash {
		req.Status = &status
	}
	pkgHash := a.sentPkgHash
	if quick {
		req.PackagesHash, req.FirewallHash = a.sentPkgHash, a.sentFwHash
	} else {
		var pkgs []api.Package
		var err error
		pkgs, pkgHash, err = a.host.installedPackages()
		if err != nil {
			a.log.Error("packages", "err", err)
		}
		req.PackagesHash = pkgHash
		if pkgHash != a.sentPkgHash {
			req.Packages = pkgs
		}
		fw := a.collectFirewall()
		req.FirewallHash = firewallHash(fw)
		if req.FirewallHash != a.sentFwHash {
			req.Firewall = &fw
		}
	}

	var resp api.CheckinResponse
	if err := a.post(ctx, "/api/v1/checkin", req, &resp); errors.Is(err, errRetired) {
		a.retire(err)
		return
	} else if err == nil {
		a.setTunnel(resp.WG)
	} else {
		a.checkinFailures++
		if errors.Is(err, errRejected) {
			a.renewRejected(ctx)
		}
		if errors.Is(err, errMalformed) {
			a.quarantineCheckin(req, err)
		}
		a.log.Error("checkin failed, enforcing stored declarations", "err", err)
		a.lastError = err.Error()
		a.enforceOffline(false)
		return
	}
	if !resp.ServerTime.IsZero() {
		a.clockSkew.Store(int64(time.Until(resp.ServerTime)))
		a.state.ClockSkew = time.Until(resp.ServerTime).Round(time.Second)
	}
	now := time.Now()
	a.checkinFailures = 0
	a.lastCheckin, a.lastError = &now, ""
	a.enforceOffline(true)
	a.publishDesktop() // contact and offline lock state, before commands and updates run
	a.dropSent(req)
	if len(a.state.Results) == 0 && exists(wipedFile) {
		a.wipeSent.Store(true)
	}
	if len(sentKeys) > 0 {
		a.escrowConfirmed(sentKeys)
	}
	if req.UpdateResult != nil {
		a.state.UpdateResult = nil // reported
		a.confirmUpdate(req.UpdateResult)
	}
	// pinned first: what follows is checked against it
	a.pinCommandKey(resp.CommandKey, resp.CommandKeyRollover)
	a.applyBranding(resp.Branding)
	a.state.FallbackDNS = resp.FallbackDNS
	a.state.SignedData = resp.SignedData
	fallbackDNS.Store(resp.FallbackDNS && !a.cfg.NoFallbackDNS)
	if users, err := a.verifyUsers(resp); err != nil {
		a.refused("device user list (the previous one stays)", err)
	} else if !slices.Equal(users, a.state.Users) {
		a.state.Users = users
		a.syncNow = true
	}
	if resp.Catalog != nil {
		a.verifyCatalog(resp.SignedData, resp.Catalog) // user sections against the list above
		old := a.state.Catalog
		a.state.Catalog = resp.Catalog
		if a.announceDecisions(old, resp.Catalog) { // store.go
			a.applyCatalog(a.lastFlatpaks) // install now, not at the next check in
		}
	}
	a.trackRequests()
	if len(resp.RecoveryRotate) > 0 {
		a.rotateRecovery(resp.RecoveryRotate)
	}
	if req.Status != nil {
		a.sentStatusHash = statusHash
	}
	if req.Packages != nil {
		a.sentPkgHash = pkgHash
	}
	if resp.NeedStatus {
		a.sentStatusHash, a.syncNow = "", true
	}
	if resp.NeedPackages {
		a.sentPkgHash = ""
	}
	if req.Firewall != nil {
		a.sentFwHash = req.FirewallHash
	}
	if resp.NeedFirewall {
		a.sentFwHash = ""
	}
	// The server omits unchanged declarations; a new token with none means "nothing declared".
	if resp.DeclarationsToken != "" && resp.DeclarationsToken != a.state.DeclToken {
		a.state.Declarations, a.state.DeclToken = resp.Declarations, resp.DeclarationsToken
		a.event("declarations updated (token %s)", resp.DeclarationsToken)
		a.syncNow = true // converge and report right away
	}
	a.state.UpdateGate = resp.UpdateGate
	a.compose()
	if resp.DeviceCAs != "" {
		a.updateTrustAnchors(resp.DeviceCAs)
	}
	a.renewNow, a.renewNetNow = a.renewNow || resp.RenewCert, a.renewNetNow || resp.RenewNetworkCert
	a.runCommands(resp.Commands)
	// full download slots say nothing about check ins: the poll and the
	// check in (lock, wipe) keep their pace, only the download waits
	if u := resp.AgentUpdate; u != nil && u.Version != a.failedUpdate && a.downloadBusy.wait(0) <= 0 {
		var busy busyError
		if err := a.installUpdate(ctx, *u); errors.As(err, &busy) {
			a.downloadBusy.note(err) // the server limits parallel downloads: offered again later
			a.log.Info("agent update deferred", "version", u.Version, "err", err)
		} else if err != nil {
			a.event("agent update to %s failed: %v", u.Version, err)
			// only a fault of the release itself counts against it on the
			// server (rollbackLimit blocks it for every device); download,
			// disk and network errors are retried at the next check in
			if errors.As(err, new(releaseError)) {
				a.failedUpdate = u.Version
				a.state.UpdateResult = &api.UpdateResult{From: Version, To: u.Version, Detail: err.Error()}
			}
		}
	}
}

// enforce applies the declarations that are not covered by compliance checks.
func (a *Agent) enforce() {
	p := a.pol
	var missing []string
	for _, n := range p.Packages.Install {
		// a name in both lists is removed, as when blueprints merge: else it
		// would be installed and removed again every cycle
		if !slices.Contains(p.Packages.Remove, n) && !a.host.isInstalled(n) {
			missing = append(missing, n)
		}
	}
	if err := a.host.install(missing...); err != nil {
		a.problem(api.TypePackages, "install %v failed: %v", missing, err)
	} else if len(missing) > 0 {
		a.event("installed %v", missing)
	}
	var present []string
	for _, n := range p.Packages.Remove {
		if a.host.isInstalled(n) {
			present = append(present, n)
		}
	}
	if err := a.host.remove(present...); err != nil {
		a.problem(api.TypePackages, "remove %v failed: %v", present, err)
	} else if len(present) > 0 {
		a.event("removed %v", present)
	}
	a.applyFiles(p.Files)
	for _, s := range p.Services.Enable {
		// enabled for boot and running; a oneshot unit is not started again every cycle
		if st := unitStatus(s); st.file == "disabled" || !st.active && !st.oneshot {
			if err := svc("enable-now", s); err != nil {
				a.problem(api.TypeServices, "enable %s: %v", s, err)
			} else {
				a.event("enabled %s", s)
			}
		}
	}
	for _, s := range p.Services.Disable {
		if st := unitStatus(s); st.active || st.file == "enabled" {
			if err := svc("disable-now", s); err != nil {
				a.problem(api.TypeServices, "disable %s: %v", s, err)
			} else {
				a.event("disabled %s", s)
			}
		}
	}
	if p.Firewall.Enforce {
		var err error
		if st, _ := runFirewall(a); st != pass {
			err = a.applyFirewall()
		} else {
			err = a.syncFirewallRules() // active: keep its rules in line with the declaration
		}
		if err != nil {
			a.problem(api.TypeFirewall, "firewall: %v", err)
		}
	}
	a.fwNotes = nil
	if len(p.Firewall.Remove) > 0 {
		a.enforceFirewallRemove(p.Firewall)
	}
	if err := a.applyUsers(); err != nil {
		a.problem(api.TypeLogin, "users: %v", err)
	}
	if err := a.applyLocalUsers(p.Extra.LocalUsers); err != nil {
		a.problem(api.TypeLocalUsers, "local users: %v", err)
	}
	if err := a.applyHolds(p.Updates.Hold); err != nil {
		a.problem(api.TypeUpdates, "hold: %v", err)
	}
	if err := a.applySnapRefresh(p.Updates); err != nil {
		a.problem(api.TypeUpdates, "snap refresh: %v", err)
	}
	if err := a.applyDistroAutoUpgrade(p.Updates); err != nil {
		a.problem(api.TypeUpdates, "unattended upgrades: %v", err)
	}
	a.applyExtra()
	// osquery is mandatory as inventory source; retry hourly, not every cycle.
	// Arch, Alpine and Void have no osquery package: the native inventory is used.
	if !a.host.noOsquery() && !hasOsquery() && time.Since(a.osqueryTried) > time.Hour {
		a.osqueryTried = time.Now()
		if err := a.host.ensureOsquery(); err != nil {
			a.problem(api.TypeAgent, "osquery install: %v", err)
		} else {
			a.event("installed osquery %s", osqueryVersion())
		}
	}
	// update runs (maintenance) start at the end of the cycle, see startMaintenance
}

// inWindow reports whether now falls into "HH:MM-HH:MM" (may wrap midnight).
func inWindow(now time.Time, window string) bool {
	from, to, ok := strings.Cut(window, "-")
	if !ok {
		return false
	}
	parse := func(s string) int {
		t, err := time.Parse("15:04", s)
		if err != nil {
			return -1
		}
		return t.Hour()*60 + t.Minute()
	}
	f, t, m := parse(from), parse(to), now.Hour()*60+now.Minute()
	if f < 0 || t < 0 {
		return false
	}
	if f <= t {
		return m >= f && m < t
	}
	return m >= f || m < t
}

func (a *Agent) execute(c api.Command) api.CommandResult {
	r := api.CommandResult{ID: c.ID}
	var out string
	var err error
	switch c.Type {
	case "sync":
		out = "ok"
	case "update":
		if a.maintaining.Load() {
			// it would wait for the package manager and hold up every command after it
			err = errors.New("update runs are installing in the background; the next window or command runs again")
			break
		}
		out, err = a.host.upgrade(false)
		if fo, ferr := flatpakUpgrade(); ferr != nil {
			out += "\nflatpak: " + ferr.Error()
		} else if fo != "" {
			out += "\n" + lastLines(fo, 10)
		}
		if so, serr := snapRefresh(); serr != nil {
			out += "\nsnap: " + serr.Error()
		} else if so != "" {
			out += "\n" + lastLines(so, 10)
		}
		out = cleanUpgradeOutput(out) // LastUpdateRun: recordResult
	case "package_hold":
		out, err = a.packageHold(c.Payload)
	case "package_downgrade":
		out, err = a.packageDowngrade(c.Payload)
	case "firewall_remove_rule":
		out, err = a.firewallRemoveRule(c.Payload)
	case "reboot", "shutdown":
		out, err = a.powerAction(c.Type, c.Payload, c.CreatedAt)
	case "lock":
		a.notifyUsers(urgent, "Device locked", "%s locked this device. Sessions end and new sign ins are blocked until IT unlocks it.", a.company())
		out, err = a.lockDevice()
		a.syncPasswordLocks()
	case "unlock":
		out, err = a.unlockDevice()
		a.syncPasswordLocks()
	case "lost":
		out, err = a.lostMode(c.Payload, c.Keys)
	case "found":
		out, err = a.foundMode()
	case "wipe":
		out, err = a.wipe()
	case "allow_uninstall":
		if out, err = allowUninstall(c); err == nil {
			a.applyPkgGuard(false) // the removal must not wait for the next cycle
		}
	case "message":
		out, err = a.showMessage(c.Payload)
	case "software_remove":
		out, err = a.removeSoftware(c.Payload)
	case "diagnostics":
		r.Diagnostics = a.collectDiagnostics()
		out = fmt.Sprintf("diagnostics collected (%d bytes)", len(r.Diagnostics))
	case "user_create", "user_admin", "user_lock", "user_unlock", "user_password", "user_delete":
		out, err = a.userCommand(c.Type, c.Payload)
	case "app_install", "app_remove":
		out, err = a.appCommand(strings.TrimPrefix(c.Type, "app_"), c.Payload)
	case "shell":
		out, err = a.startShell(c)
	case "workload_action":
		out, err = a.workloadAction(c)
	case "script":
		if !a.cfg.AllowScripts {
			err = errors.New("remote scripts are disabled on this device (allow_scripts)")
			break
		}
		var sc api.ScriptCommand
		if sc, err = parseScriptCommand(c.Payload); err != nil {
			break
		}
		var res api.ScriptResult
		res, err = runScript(sc.Body, sc.Params, sc.TimeoutMinutes)
		res.CommandID = c.ID
		r.Script, out = &res, scriptOutput(res)
	default:
		err = fmt.Errorf("unknown command %q", c.Type)
	}
	a.event("command %d (%s) executed, error=%v", c.ID, c.Type, err)
	r.OK = err == nil
	r.Output = lastLines(out, 200)
	if r.Script != nil {
		r.Output = out
	}
	if err != nil {
		r.Output += "\n" + err.Error()
	}
	return r
}

// nologinFile makes pam_nologin refuse every login except root's.
const (
	nologinFile = "/etc/nologin"
	nologinText = "This device is locked by IT (LiMDM). Contact your administrator.\n"
)

// scriptInterpreter reads the shebang ("#!/usr/bin/env python3",
// "#!/bin/bash -e"); the file itself is never executed, so a noexec
// /var/lib (CIS hardening) does not matter.
func scriptInterpreter(body string) []string {
	first, _, _ := strings.Cut(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	if f := strings.Fields(strings.TrimPrefix(first, "#!")); strings.HasPrefix(first, "#!") && len(f) > 0 {
		return f
	}
	return []string{"/bin/sh"}
}

// collectAuthEvents ships desktop login events written by pam-auth.
func (a *Agent) collectAuthEvents() {
	// Rename first: pam-auth appends to a fresh file meanwhile, nothing is lost.
	sending := authEvents + ".sending"
	if err := os.Rename(authEvents, sending); err != nil && !os.IsNotExist(err) {
		a.log.Error("rotate auth events", "err", err)
	}
	b, err := os.ReadFile(sending)
	if err != nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line = oneLine(line); line != "" {
			a.addEvent(line)
		}
	}
	if err := os.Remove(sending); err != nil {
		a.log.Error("remove auth events", "err", err)
	}
}

func (a *Agent) post(ctx context.Context, path string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Server+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if err := busyOf(path, resp); err != nil {
			a.busy.note(err)
			return err
		}
		if resp.StatusCode == http.StatusGone {
			return fmt.Errorf("%w: %w", retiredError{resp.Header.Get(api.RetiredHeader)}, apiError(path, resp))
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("%w: %w", errRejected, apiError(path, resp))
		}
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge {
			return fmt.Errorf("%w: %w", errMalformed, apiError(path, resp))
		}
		return apiError(path, resp)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

// pollLoop asks the server every pollEvery whether commands wait, so a reboot,
// lock or wipe does not wait for the next full check in: a pending answer
// starts a quick check in (cycle) that fetches the commands without
// converging first. For fastPollFor after such an answer it asks every
// requestPoll, so follow ups (an unlock after a lock) arrive within seconds.
// It runs on its own clock: desktop upkeep runs in maintainLoop and can
// never delay it. A random offset spreads devices; after failures it waits
// longer (up to 5 minutes) and returns to pollEvery with the first answer.
// A retired device (errRetired) does not poll.
func (a *Agent) pollLoop(ctx context.Context) {
	go a.maintainLoop(ctx)
	wait, failures := pollJitter(), 0
	var fastUntil time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-a.pollNow:
		}
		if a.retired.Load() {
			wait = retiredProbe // Run probes the server for a retired device
			continue
		}
		resp, err := a.pollOnce(ctx)
		if err != nil {
			failures++
			if failures == 3 {
				a.log.Warn("poll failing", "err", err)
			}
		} else {
			failures = 0
		}
		if err == nil && resp.Pending {
			fastUntil = time.Now().Add(fastPollFor)
			select { // buffered: a cycle already running is followed by a quick one
			case a.quick <- struct{}{}:
			default:
			}
		}
		w := tunnelPollWait(pollWait(failures))
		if failures == 0 && (time.Now().Before(fastUntil) || requestPolling(a.requestSince.Load(), time.Now())) {
			w = requestPoll + pollJitter()/5
		}
		wait = a.busy.wait(w)
	}
}

// pollOnce is one poll: through the tunnel, built first when it is down,
// and a tunnel in the answer replaces it (setTunnel).
func (a *Agent) pollOnce(ctx context.Context) (api.PollResponse, error) {
	a.ensureTunnel()
	var resp api.PollResponse
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	err := a.post(pctx, "/api/v1/poll", struct{}{}, &resp)
	if err == nil {
		a.setTunnel(resp.WG)
	}
	return resp, err
}

// pollWait is pollEvery, doubling per failure (three times, at most five minutes), plus
// jitter; after failures up to half of the wait, so the fleet does not
// return in the same ten seconds when the server is back.
func pollWait(failures int) time.Duration {
	d := min(pollEvery<<min(failures, 3), 5*time.Minute)
	if failures > 0 {
		d += time.Duration(mrand.Int64N(int64(d / 2))) //nolint:gosec // jitter, not a secret
	}
	return d + pollJitter()
}

// pollEvery is the normal poll interval; fastPollFor how long the agent
// polls every requestPoll after the server reported waiting commands.
var (
	pollEvery   = 30 * time.Second
	fastPollFor = 5 * time.Minute
)

// requestPoll is the poll interval while a user's app request waits for
// IT, so the answer arrives within seconds; requestPollMax bounds it: a
// request IT does not answer within the hour is answered at the normal
// poll interval, not at three times the fleet's poll load for a day.
const (
	requestPoll    = 10 * time.Second
	requestPollMax = time.Hour
)

// requestPolling reports whether a request open since since (unix seconds)
// still makes the agent poll every requestPoll.
func requestPolling(since int64, now time.Time) bool {
	return since > 0 && now.Sub(time.Unix(since, 0)) < requestPollMax
}

var pollJitter = func() time.Duration { return time.Duration(mrand.Int64N(int64(10 * time.Second))) } //nolint:gosec // jitter, not a secret

// maintainLoop keeps desktop helpers, idle locks and a device lock in place
// every minute, independent of the server, and wakes a full cycle when an
// update window opens: a window shorter than the check in interval would
// otherwise fall between two cycles (maintenance runs in the cycle).
func (a *Agent) maintainLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	prev := time.Now()
	for {
		var now time.Time
		select {
		case <-ctx.Done():
			return
		case now = <-t.C:
		}
		if !a.retired.Load() { // a retired device enforces no policy, an IT lock stays
			a.ensureHelpers()   // within a minute of a desktop login
			a.ensureIdleLocks() // compositors without a locker of their own
			a.guardScheduledReboot(now)
		}
		a.enforceDeviceLock() // a locked device stays locked
		if p := a.polView.Load(); p != nil && windowOpened(p.Updates, prev, now) {
			a.kickCheckin()
		}
		prev = now
	}
}

// windowOpened reports whether the window of an installing update rule
// opened after prev, up to now.
func windowOpened(u api.Updates, prev, now time.Time) bool {
	for _, r := range u.EffectiveRules() {
		if r.Mode == "install" && inWindow(now, r.Window) && !inWindow(prev, r.Window) {
			return true
		}
	}
	return false
}

// renewIdentity rotates key and certificate 30 days before expiry. Key and
// certificate live in one file, so the swap is a single atomic rename.
func (a *Agent) renewIdentity(ctx context.Context) {
	b, err := os.ReadFile(identityFile)
	if err != nil {
		a.log.Error("identity", "err", err)
		return
	}
	c, err := loadIdentity(b)
	// the server's clock decides validity: a device clock far behind
	// would otherwise miss the window while the server rejects the certificate
	now := a.serverNow()
	if err != nil || c.Leaf == nil || (c.Leaf.NotAfter.Sub(now) > renewBefore && !a.renewNow) {
		return
	}
	expired := now.After(c.Leaf.NotAfter)
	keyPEM, csr, ev, ts, err := newIdentity(a.log, false)
	if err == nil {
		err = keepsTPM(c, ts)
	}
	if err != nil {
		a.event("certificate renewal failed: %v", err)
		return
	}
	var resp api.EnrollResponse
	if err := a.post(ctx, "/api/v1/renew", api.RenewRequest{CSR: csr, TPM: ev}, &resp); err != nil {
		a.event("certificate renewal failed: %v", err)
		if expired {
			// the server accepts expired certificates for renewal only within a grace period
			a.log.Error("client certificate expired and renewal failed; re-enroll with: limdm-agent enroll --server URL --fingerprint FP --token-file -",
				"expired", c.Leaf.NotAfter)
		}
		return
	}
	// a broken answer must not replace a working identity
	if nc, err := loadIdentity([]byte(string(keyPEM) + resp.Cert)); err != nil || !samePublicKey(nc) {
		a.event("renewed certificate unusable, keeping the current one: %v", err)
		return
	}
	if _, err := writeIfChanged(identityFile, string(keyPEM)+resp.Cert, 0o600); err != nil {
		a.event("storing renewed certificate failed: %v", err)
		return
	}
	if _, err := syncIdentityBackup(identityFile, identityBackup); err != nil {
		a.log.Error("identity backup", "err", err)
	}
	a.client.CloseIdleConnections()
	a.renewNow = false
	a.event("client certificate renewed")
}

// keepsTPM refuses to renew a TPM bound identity with a file key: a
// passing TPM error (or anyone asking for a renewal) would otherwise move
// the device key into an exportable file. The current certificate stays,
// the next cycle tries again.
func keepsTPM(cur tls.Certificate, next *tpmSigner) error {
	if _, tpm := cur.PrivateKey.(*tpmSigner); tpm && next == nil {
		return errors.New("the device key is in the TPM, which is not usable now; keeping the current certificate")
	}
	return nil
}

// samePublicKey: the certificate belongs to the key next to it. tls.X509KeyPair
// checks that for file keys; a TPM key is only known by its public half.
func samePublicKey(c tls.Certificate) bool {
	s, ok := c.PrivateKey.(crypto.Signer)
	if !ok || c.Leaf == nil {
		return false
	}
	pub, ok := s.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(c.Leaf.PublicKey)
}

// Report runs all checks locally without remediation and without contacting the server.
func Report(w io.Writer, level int) error {
	h, err := detectHost()
	if err != nil {
		return err
	}
	a := &Agent{host: h, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if b, err := os.ReadFile(stateFile); err == nil {
		if err := json.Unmarshal(b, &a.state); err != nil {
			return fmt.Errorf("state file: %w", err)
		}
	}
	if a.state.DeclToken == "" {
		a.state.Declarations = api.DefaultDeclarations()
	}
	a.compose()
	a.pol.Compliance.Remediate = false
	if level > 0 {
		a.pol.Compliance.Level = level
	}
	// a fresh process has no pending update list: wait for it, or the
	// patch checks only say it is being collected
	_, _ = h.pendingList()
	for _, r := range a.evaluate() {
		fmt.Fprintf(w, "%-9s L%d %-26s %s  %s\n", strings.ToUpper(r.Status), r.Level, r.ID, r.Title, r.Detail)
	}
	return nil
}

// EnrollConfig is the file mass deployments drop before installing the package.
const EnrollConfig = configDir + "/enroll.conf"

// Enrolled reports whether the device has an identity.
func Enrolled() bool {
	_, err := os.Stat(identityFile)
	return err == nil
}

// EnrollFromConfig enrolls with a key = value file (server, fingerprint, token,
// allow_scripts, allow_remote_shell) and removes it afterwards: the token must
// not stay on disk. An enrolled device needs the release or force
// (CheckReenroll, checkBundleReenroll for bundle=).
func EnrollFromConfig(path string, force bool) error {
	if err := secureEnrollFile(path, enrollOwner); err != nil {
		return err
	}
	kv, err := enrollConfigValues(path)
	if err != nil {
		return err
	}
	scripts, shell := kv["allow_scripts"] == "true", kv["allow_remote_shell"] == "true"
	// bundle=FILE: enroll through its WireGuard bootstrap tunnel; the bundle
	// holds the token and the bootstrap keys and goes with this file
	if b := kv["bundle"]; b != "" {
		if b == "-" { // no standard input here: the service enrolls with this file
			return fmt.Errorf("%s: bundle=- is not possible, name the bundle file", path)
		}
		if err := EnrollBundle(b, nil, scripts, shell, false, force); err != nil {
			return err
		}
		return os.Remove(path)
	}
	for _, k := range []string{"server", "fingerprint", "token"} {
		if kv[k] == "" {
			return fmt.Errorf("%s: %s is missing", path, k)
		}
	}
	if err := CheckReenroll(force); err != nil {
		return err
	}
	if err := Enroll(kv["server"], kv["token"], kv["fingerprint"], scripts, shell); err != nil {
		return err
	}
	return os.Remove(path)
}

// enrollConfigValues reads the key = value lines of an enrollment file.
func enrollConfigValues(path string) (map[string]string, error) {
	b, err := readEnrollConfig(path)
	if err != nil {
		return nil, err
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s: invalid line %q", path, line)
		}
		kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return kv, nil
}

// RemoveEnrollConfig removes enroll.conf (path) after "run" took up the
// identity of an enrollment from it (TakeUpIdentity): its token is used. The
// bundle it names goes too, it holds the token and the bootstrap keys; only
// when enroll.conf is root's, so no one else can name a file to delete.
func RemoveEnrollConfig(path string) {
	if secureEnrollFile(path, enrollOwner) == nil {
		if kv, err := enrollConfigValues(path); err == nil && kv["bundle"] != "" && kv["bundle"] != "-" {
			_ = os.Remove(kv["bundle"])
		}
	}
	_ = os.Remove(path)
}

// enrollOwner owns the enrollment file: root (tests use their own user).
var enrollOwner uint32

// secureEnrollFile refuses an enrollment file that is not a regular file
// owned by uid (root): anyone else could point the device at their own
// server. A file readable by others (mass deployment tooling, a 0755
// /etc/limdm made before the package) is tightened to 0600, its directory
// /etc/limdm to 0700, so the token is not readable while enrollment waits.
func secureEnrollFile(path string, uid uint32) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || !ok || sys.Uid != uid {
		return fmt.Errorf("%s: refused, it must be a regular file owned by root", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return err
		}
	}
	if dir := filepath.Dir(path); dir == configDir {
		if dst, err := os.Stat(dir); err == nil && dst.Mode().Perm()&0o077 != 0 {
			return os.Chmod(dir, 0o700) //nolint:gosec // a directory, owner only
		}
	}
	return nil
}

// readEnrollConfig reads the enrollment file. It carries a token that
// enrolls devices into a tenant: a file another user owns or may write is
// refused (someone else chose the server), one others may read is limited
// to its owner before use.
func readEnrollConfig(path string) ([]byte, error) {
	return readRootFile(path, uint32(os.Geteuid()), 64<<10) //nolint:gosec // a uid fits in uint32
}

// readRootFile reads a file root must own and only root may write, checked
// on the open descriptor that is then read: a check by path followed by a
// read by path lets a user swap the file in between (a directory they own).
func readRootFile(path string, owner uint32, limit int64) ([]byte, error) {
	// no symlinks: a link to another root file would get that file's mode
	// tightened below and its content parsed
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != owner || fi.Mode().Perm()&0o022 != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a file owned by root and writable only by root", path)
	}
	if fi.Mode().Perm()&0o044 != 0 {
		if err := f.Chmod(0o600); err != nil {
			return nil, err
		}
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// powerDelay is the remaining delay in minutes: the admin's delay counts from
// when the command was sent, not from the check in that delivered it. A
// requested delay keeps at least one minute so users get the warning.
func powerDelay(m int, sent, now time.Time) int {
	if m == 0 || sent.IsZero() {
		return m
	}
	left := int(math.Round((time.Duration(m)*time.Minute - now.Sub(sent)).Minutes()))
	return min(max(left, 1), m) // never later than requested, whatever the clocks say
}

// powerAction reboots or shuts down after payload minutes (0 = now, empty = 1 for
// commands queued by older servers) and tells logged in users when.
func (a *Agent) powerAction(typ, payload string, sent time.Time) (string, error) {
	m := 1
	if payload != "" {
		var err error
		if m, err = strconv.Atoi(payload); err != nil || m < 0 || m > 1440 {
			return "", errors.New("delay must be 0..1440 minutes")
		}
	}
	m = powerDelay(m, sent, a.serverNow())
	flag, word := "-r", "reboot"
	if typ == "shutdown" {
		flag, word = "-h", "shutdown"
	}
	when, text := "now", "LiMDM: "+word+" requested by administrator now"
	at := time.Now()
	if m > 0 {
		at = at.Add(time.Duration(m) * time.Minute)
		when, text = "+"+strconv.Itoa(m), fmt.Sprintf("LiMDM: %s requested by administrator in %d minutes", word, m)
	}
	if typ == "shutdown" {
		a.notifyUsers(urgent, "Shutdown scheduled", "%s requested a shutdown at %s. Save your work.", a.company(), at.Format("15:04"))
	} else {
		a.notifyUsers(urgent, "Restart scheduled", "%s requested a restart at %s. Save your work.", a.company(), at.Format("15:04"))
	}
	if isRunit() {
		// a delay: the agent keeps the time (reboot_runit.go); now:
		// runitShutdown detaches it, or the timeout of sh would kill it
		if m > 0 {
			if err := scheduleRunitPower(flag, "LiMDM: "+word+" requested by administrator now", time.Now(), at); err != nil {
				return "", err
			}
			return word + " scheduled in " + strconv.Itoa(m) + " minutes", nil
		}
		if err := runitShutdown(flag, when, text); err != nil {
			return "", err
		}
		return "", nil
	}
	return sh("shutdown", flag, when, text)
}

// runCommands executes each command once. The server repeats commands until it
// received their result, so IDs already executed are skipped.
func (a *Agent) runCommands(cmds []api.Command) {
	if a.state.DoneCommands == nil {
		a.state.DoneCommands = map[int64]time.Time{}
	}
	for id, at := range a.state.DoneCommands {
		if a.serverNow().Sub(at) > 30*24*time.Hour { // created (or run) more than 30 days ago
			delete(a.state.DoneCommands, id)
		}
	}
	a.slow.pruneStarted(func(id int64) bool { _, ok := a.state.DoneCommands[id]; return ok })
	if a.maintaining.Load() {
		cmds = lockFirst(cmds)
	}
	for _, c := range cmds {
		if a.slow.busy(c.ID) { // the server repeats it until the worker's result arrives
			continue
		}
		if at, done := a.state.DoneCommands[c.ID]; done && (at.Equal(c.CreatedAt) || at.After(c.CreatedAt) && at.Sub(c.CreatedAt) < 8*24*time.Hour) &&
			(!slowCommand(c.Type) || !a.slowRepeat(c)) {
			// recorded with its creation time (older states: the run time),
			// so a reused ID after a database restore is a new command
			// started before, but its result never arrived
			if !slowCommand(c.Type) && !slices.ContainsFunc(a.state.Results, func(r api.CommandResult) bool { return r.ID == c.ID }) {
				a.state.Results = append(a.state.Results, interruptedResult(c))
			}
			continue
		}
		// before running: a reboot must not repeat after restart
		a.state.DoneCommands[c.ID] = c.CreatedAt
		if c.CreatedAt.IsZero() {
			a.state.DoneCommands[c.ID] = time.Now()
		}
		if err := saveMarker(a); err != nil {
			a.log.Error("save state", "err", err)
			if replayUnsafe(c.Type) {
				// the marker lives only in memory: after a restart the
				// command would run again (a reboot loop on a read-only /var)
				a.event("command %d (%s) refused: %v", c.ID, c.Type, fmt.Errorf("state not saved: %w", err))
				a.state.Results = append(a.state.Results, api.CommandResult{ID: c.ID, Output: "not executed: state not persisted (disk full or read-only): " + err.Error()})
				continue
			}
		}
		if err := a.verifyCommand(c); err != nil {
			a.event("command %d (%s) refused: %v", c.ID, c.Type, err)
			a.state.Results = append(a.state.Results, api.CommandResult{ID: c.ID, Output: "not executed: " + err.Error()})
			continue
		}
		if slowCommand(c.Type) && a.slow.enqueue(c) {
			continue // the worker reports it (takeSlowResults)
		}
		run := a.execute
		if slowCommand(c.Type) {
			run = a.runSlow // no worker or a full queue
		}
		a.recordResult(c.Type, a.runSafe(run, c), time.Now().Round(0))
		a.saveState() // a result in the state means it finished (interruptedResult)
		a.syncNow = true
		a.publishDesktop() // lock, unlock, lost, message: the tray shows it now, not at the end of the cycle
		if c.Type == "workload_action" {
			// the console waits for the new state: report the result and
			// the inventory now, not after the jitter of syncNow
			a.kickCheckin()
		}
	}
}

// lockFirst moves lock, unlock, lost mode and found ahead of the other
// commands, each group in its own order: while update runs work in the
// background a package command waits for the package manager, and a lock
// for a stolen device must not wait behind it. A wipe keeps its place: a
// script sent before it may still be meant to run first.
func lockFirst(cmds []api.Command) []api.Command {
	lock := func(c api.Command) int {
		if slices.Contains([]string{"lock", "unlock", "lost", "found"}, c.Type) {
			return 0
		}
		return 1
	}
	out := slices.Clone(cmds)
	slices.SortStableFunc(out, func(x, y api.Command) int { return lock(x) - lock(y) })
	return out
}

// getBytes fetches a small file from the server over mTLS.
func (a *Agent) getBytes(path string, limit int64, out *[]byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.Server+path, nil)
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return apiError(path, resp)
	}
	*out, err = io.ReadAll(io.LimitReader(resp.Body, limit))
	return err
}

// pinCommandKey keeps the first command key the server sends (over the
// pinned CA and mTLS). A different key later is adopted only with a
// rollover record signed by the pinned key; the old key stays accepted for
// commandKeyGrace. Any other different key is refused.
func (a *Agent) pinCommandKey(hexKey string, ro *api.KeyRollover) {
	switch {
	case hexKey == "" || hexKey == a.state.CommandKey:
	case a.state.CommandKey == "":
		if b, err := hex.DecodeString(hexKey); err == nil && len(b) == ed25519.PublicKeySize {
			a.state.CommandKey = hexKey
			a.event("command signing key pinned; unsigned commands are refused from now on")
		}
	case ro != nil && ro.Key == hexKey:
		pinned, err := hex.DecodeString(a.state.CommandKey)
		if err == nil {
			err = api.VerifyRollover(ed25519.PublicKey(pinned), *ro)
		}
		if err != nil {
			a.event("refused a command key rollover: %v; keeping the pinned key", err)
			return
		}
		a.state.CommandKeyPrev, a.state.CommandKeyPrevUntil = a.state.CommandKey, time.Now().Add(commandKeyGrace)
		a.state.CommandKey = hexKey
		a.event("command signing key rolled over to the key announced by the pinned one")
	default:
		a.event("the server sent a different command signing key; keeping the pinned one")
	}
}

// verifyCommand checks a command's signature once a key is pinned. Before
// that (servers without signing) commands run as before.
func (a *Agent) verifyCommand(c api.Command) error {
	if a.state.CommandKey == "" {
		return nil
	}
	pub, err := hex.DecodeString(a.state.CommandKey)
	if err != nil {
		return err
	}
	if err := api.VerifyCommand(ed25519.PublicKey(pub), a.cfg.DeviceID, c); err != nil {
		prev, perr := hex.DecodeString(a.state.CommandKeyPrev)
		if a.state.CommandKeyPrev == "" || perr != nil || time.Now().After(a.state.CommandKeyPrevUntil) ||
			api.VerifyCommand(ed25519.PublicKey(prev), a.cfg.DeviceID, c) != nil {
			return err
		}
	}
	// the server expires commands after 7 days: an older one, signed or not,
	// is a replay (a row set back to pending in the database)
	if a.serverNow().Sub(c.CreatedAt) > 8*24*time.Hour {
		return errors.New("command older than 8 days")
	}
	return nil
}

// updateTrustAnchors stores the device CAs the server sent over the pinned
// channel. The new set must share a CA with the current one, so a broken
// answer cannot cut the agent off; ca.crt and the running client change.
func (a *Agent) updateTrustAnchors(bundle string) {
	cur, err := os.ReadFile(caFile)
	if err != nil {
		a.log.Error("trust anchors", "err", err)
		return
	}
	certs, err := parseCAs([]byte(bundle))
	if err != nil {
		a.event("refused new device CAs from the server: %v", err)
		return
	}
	old, _ := parseCAs(cur)
	if !slices.ContainsFunc(certs, func(c *x509.Certificate) bool {
		return slices.ContainsFunc(old, func(o *x509.Certificate) bool { return o.Equal(c) })
	}) {
		a.event("refused new device CAs from the server: none of them is trusted now")
		return
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	if _, err := writeIfChanged(caFile, bundle, 0o644); err != nil {
		a.event("storing the device CAs failed: %v", err)
		return
	}
	if st, ok := a.client.Transport.(*swapTransport); ok {
		st.setRoots(pool)
	}
	a.event("trusted device CAs updated (%d)", len(certs))
}

// parseCAs reads PEM CA certificates; every block must be one.
func parseCAs(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || blk.Type != "CERTIFICATE" || !c.IsCA {
			return nil, errors.New("not a CA certificate")
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate")
	}
	return out, nil
}

// apiError reads the server's RFC 9457 problem details, if any.
func apiError(path string, resp *http.Response) error {
	var p struct {
		Detail string `json:"detail"`
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") &&
		json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&p) == nil && p.Detail != "" {
		return fmt.Errorf("%s: %s: %s", path, resp.Status, p.Detail)
	}
	return fmt.Errorf("%s: %s", path, resp.Status)
}
