package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// The desktop helper (limdm-desktop) runs in the user's session and talks to
// the agent over a local socket. The agent identifies the caller by its peer
// credentials and only answers users with an active local session. The only
// secret that crosses the socket is the LUKS passphrase of the user's own
// device, used once for cryptsetup and never stored.

const (
	desktopSocket = "/run/limdm/agent.sock"
	brandingDir   = "/var/cache/limdm"
	brandingLogo  = brandingDir + "/logo.png"
)

type desktopInfo struct {
	Company  string
	Logo     string
	Need     []luksVolume
	Status   DesktopStatus
	Profiles []DesktopProfile
	Certs    []api.CertInfo
	Apps     []DesktopApp            // catalog snapshot of the last cycle
	UserApps map[string][]DesktopApp // username -> Apps with that user's own section laid over
	Store    *StoreInfo
	Requests []api.RequestState // requests for apps outside the catalog
}

// DesktopCheck is one compliance check as the desktop app lists it.
type DesktopCheck struct {
	ID     string `json:"id,omitempty"`
	Level  int    `json:"level,omitempty"`
	Title  string `json:"title"`
	Status string `json:"status"` // pass | fail | na | excepted
	Detail string `json:"detail,omitempty"`
}

// DesktopStatus is what the tray shows about the device and the agent.
type DesktopStatus struct {
	Hostname    string         `json:"hostname"`
	DeviceID    string         `json:"device_id"`
	Server      string         `json:"server"`
	Version     string         `json:"version"`
	LastCheckin *time.Time     `json:"last_checkin,omitempty"`
	LastError   string         `json:"last_error,omitempty"`
	Checks      int            `json:"checks"`
	Failing     []string       `json:"failing,omitempty"` // titles of failing checks
	CheckList   []DesktopCheck `json:"check_list,omitempty"`
	Escrowed    int            `json:"escrowed"`
	Locked      bool           `json:"locked,omitempty"`
	Wiped       bool           `json:"wiped,omitempty"` // IT erased the disk; the device restarts

	// for limdm info
	System        DesktopSystem `json:"system"`
	LostMode      bool          `json:"lost_mode,omitempty"`
	OfflineLocked bool          `json:"offline_locked,omitempty"`
	CheckinEvery  int           `json:"checkin_seconds,omitempty"`
	OfflineLockH  int           `json:"offline_lock_hours,omitempty"`
	Updates       string        `json:"updates,omitempty"`       // mode: security, all
	UpdateWindow  string        `json:"update_window,omitempty"` // HH:MM-HH:MM
	LastUpdateRun *time.Time    `json:"last_update_run,omitempty"`
	Declarations  int           `json:"declarations"`
	DeclToken     string        `json:"declarations_token,omitempty"`
	ScriptsAllow  bool          `json:"scripts_allowed"`
	DesktopLogin  string        `json:"desktop_login,omitempty"` // off | session | login
	QueuedEvents  int           `json:"queued_events"`
	QueuedResults int           `json:"queued_results"`
	RemoteShell   string        `json:"remote_shell,omitempty"` // running support session: who, user, since
	// Stale: no check in for three intervals although no error was recorded
	// (a hung cycle, a dead connection); CycleSince: start of the running cycle
	Stale      bool       `json:"stale,omitempty"`
	CycleSince *time.Time `json:"cycle_since,omitempty"`
	// Privacy: what the device reports and what IT may do (limdm privacy)
	Privacy DesktopPrivacy `json:"privacy"`
	Tunnel  *DesktopTunnel `json:"tunnel,omitempty"` // the management tunnel, when the device has one
}

// DesktopSystem is the device as the last inventory saw it.
type DesktopSystem struct {
	OS        string `json:"os,omitempty"`
	Kernel    string `json:"kernel,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
	Model     string `json:"model,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Inventory string `json:"inventory,omitempty"` // osquery or native
}

// DesktopRequest and DesktopResponse are the socket protocol (one JSON line each).
type DesktopRequest struct {
	Op         string `json:"op"` // status | info | sync | escrow | escrow-unknown | catalog | session-start | app-install | app-remove | app-request | search | app-request-new | reboot-defer | shell-end | shell-consent | sso-status | sso-confirm | pam-auth
	App        string `json:"app,omitempty"`
	Query      string `json:"query,omitempty"`   // search
	Flatpak    string `json:"flatpak,omitempty"` // app-request-new
	Remote     string `json:"remote,omitempty"`
	Name       string `json:"name,omitempty"`
	Note       string `json:"note,omitempty"`
	UUID       string `json:"uuid,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	Logs       bool   `json:"logs,omitempty"`     // info: attach the journal lines (two journalctl runs, so only on request)
	Messages   bool   `json:"messages,omitempty"` // info: attach the latest messages from IT (a file read, so only on request)
	// Also (app-remove) are the additional packages the user confirmed
	// after a refusal listed them.
	Also []string `json:"also,omitempty"`
	// Token and Allow answer a remote shell consent dialog (shell-consent).
	Token string `json:"token,omitempty"`
	Allow bool   `json:"allow,omitempty"`

	remote bool // set by the socket handler: the peer runs in a remote (SSH) session
}

type DesktopVolume struct {
	Device string `json:"device"`
	UUID   string `json:"uuid"`
}

type DesktopResponse struct {
	Company  string             `json:"company,omitempty"`
	Logo     string             `json:"logo,omitempty"`
	Need     []DesktopVolume    `json:"need,omitempty"`
	OK       bool               `json:"ok,omitempty"`
	Error    string             `json:"error,omitempty"`
	Status   *DesktopStatus     `json:"status,omitempty"`    // info
	Log      []string           `json:"log,omitempty"`       // info: recent warnings and errors of the agent
	LogLines []DesktopLogLine   `json:"log_lines,omitempty"` // info: latest journal entries, every level
	Profiles []DesktopProfile   `json:"profiles,omitempty"`  // info: declarations in force
	Certs    []api.CertInfo     `json:"certificates,omitempty"`
	Apps     []DesktopApp       `json:"apps,omitempty"` // catalog
	Store    *StoreInfo         `json:"store,omitempty"`
	Requests []api.RequestState `json:"requests,omitempty"`  // catalog: requests for apps outside it
	Hits     []DesktopHit       `json:"hits,omitempty"`      // search
	SSO      *SSOStatus         `json:"sso,omitempty"`       // sso-status, sso-confirm
	RebootAt string             `json:"reboot_at,omitempty"` // reboot-defer: the new restart time
	// Also (app-remove) refuses a removal that would take these packages
	// too; asking again with them in DesktopRequest.Also removes them.
	Also []string `json:"also,omitempty"`
	// LogsWithheld (info with Logs): the journal lines were left out for a
	// peer in a remote session
	LogsWithheld bool `json:"logs_withheld,omitempty"`
	// Messages (info): the latest messages from IT, newest first
	Messages []DesktopMessage `json:"messages,omitempty"`
	// Remote (status, info): the peer runs in a remote session, where the
	// agent refuses escrow; limdm recovery-key stops before the prompt
	Remote bool `json:"remote,omitempty"`
}

// SSOStatus tells the desktop app whether the user's company account needs a
// confirmation in the session, and the running confirmation.
type SSOStatus struct {
	Managed   bool       `json:"managed"`
	Email     string     `json:"email,omitempty"`
	Confirmed *time.Time `json:"confirmed,omitempty"`
	Due       bool       `json:"due"`
	Deadline  *time.Time `json:"deadline,omitempty"` // the local password locks after this (when online)
	URI       string     `json:"uri,omitempty"`      // running confirmation
	Code      string     `json:"code,omitempty"`
	Running   bool       `json:"running,omitempty"`
	Error     string     `json:"error,omitempty"` // of the last confirmation
	Flow      string     `json:"flow,omitempty"`  // the last confirmation's id
}

// ssoStatusDue: the desktop app offers a confirmation in the session.
// Session mode: never confirmed or older than reverify_hours. Login mode:
// only with a local password, when the next login would need SSO; without
// one every login runs SSO anyway.
func ssoStatusDue(p pamPolicy, last time.Time, confirmed, offline bool, now time.Time) bool {
	if p.Session() {
		return !confirmed || sessionDue(p, last, now)
	}
	return p.LocalPassword && ssoDueAt(p, last, confirmed, offline, now)
}

// StoreInfo tells the desktop app about the store policy.
type StoreInfo struct {
	RestrictFlathub bool `json:"restrict_flathub"`
	ReadOnly        bool `json:"read_only"`
}

// addKeyFn and removeKeyFn are cryptsetup luksAddKey and luksRemoveKey;
// tests replace them.
var (
	addKeyFn    = luksAddKey
	removeKeyFn = luksRemoveKey
)

type desktopServer struct {
	a        *Agent
	info     atomic.Pointer[desktopInfo]
	mu       sync.Mutex
	queued   map[string]bool        // uuids handed to the agent, not yet escrowed
	inflight map[string]bool        // uuids with a cryptsetup run in progress
	failures map[string][]time.Time // wrong passphrases per uid (escrowTriesFile); nil: not loaded
	lastSync time.Time              // last check in requested from the desktop
	searches []time.Time            // recent searches, for the rate limit
	flows    map[string]*ssoFlow    // confirmations in the session, per user
	conns    map[uint32]int         // open socket connections per uid (connLimit)
	unknown  map[string]time.Time   // last escrow-unknown event per uid and volume
}

// unknownOnce reports whether uid's escrow-unknown for volume uuid is the
// first in an hour: a local user must not make the root agent write a
// journal line per request (journald then drops the agent's own lines).
func (d *desktopServer) unknownOnce(uid uint32, uuid string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := itoa(uid) + " " + uuid
	if t, ok := d.unknown[key]; ok && now.Sub(t) < time.Hour {
		return false
	}
	if d.unknown == nil || len(d.unknown) > 1000 { // bounded: forget rather than grow
		d.unknown = map[string]time.Time{}
	}
	d.unknown[key] = now
	return true
}

// Limits of the desktop socket, which every local uid may connect to.
const (
	desktopMaxConns    = 32 // open connections in all
	desktopMaxUIDConns = 8  // open connections of one uid
)

// connLimit counts a connection of uid; false when that uid holds too many.
// done releases it.
func (d *desktopServer) connLimit(uid uint32) (ok bool, done func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conns == nil {
		d.conns = map[uint32]int{}
	}
	if d.conns[uid] >= desktopMaxUIDConns {
		return false, nil
	}
	d.conns[uid]++
	return true, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.conns[uid]--; d.conns[uid] <= 0 {
			delete(d.conns, uid)
		}
	}
}

type ssoFlow struct {
	id        string // binds the result to the request that started the flow
	uri, code string
	running   bool
	pam       bool // a screen locker's flow: nobody else may use it
	err       string
	started   time.Time
	ready     chan struct{} // closed once the identity provider answered the start (URI and code, or err)
}

// taken: a new request may not join the running flow f. A screen
// locker's flow is its own, and a locker never joins another flow.
func (f *ssoFlow) taken(pam bool) bool { return f != nil && f.running && (pam || f.pam) }

// agentLog returns the latest warnings and errors of the agent and its
// watchdog from the journal (the user cannot read the system journal).
func agentLog() []string {
	if runit() {
		return svlogdWarnings(runitLogs(1 << 30))
	}
	out, err := run(10*time.Second, "journalctl", "-u", agentUnit, "-u", "limdm-watchdog.service", "-p", "warning",
		"-n", "30", "-o", "short-iso", "--no-pager", "-q")
	if err != nil {
		return nil
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if len(l) > 400 {
				l = l[:400]
			}
			lines = append(lines, l)
		}
	}
	return lines
}

// applyBranding stores name and logo for the desktop helper.
func (a *Agent) applyBranding(b *api.Branding) {
	if b == nil {
		return
	}
	var err error
	if len(b.Logo) > 0 && len(b.Logo) <= 256<<10 && bytes.HasPrefix(b.Logo, []byte("\x89PNG\r\n\x1a\n")) {
		if err = errors.Join(os.MkdirAll(brandingDir, 0o755), os.Chmod(brandingDir, 0o755)); err == nil { //nolint:gosec // logo must be readable by the user's session
			_, err = writeIfChanged(brandingLogo, string(b.Logo), 0o644)
		}
	} else {
		_, err = writeOrRemove(brandingLogo, "", 0o644)
	}
	if err != nil {
		a.event("branding: %v", err)
		return
	}
	a.state.Company, a.state.BrandingHash = strings.TrimSpace(b.Name), b.Hash
}

// publishDesktop refreshes what the socket reports; called after each cycle.
func (a *Agent) publishDesktop() {
	if a.desktop == nil {
		return
	}
	info := &desktopInfo{Company: a.state.Company, Status: DesktopStatus{DeviceID: a.cfg.DeviceID, Server: a.cfg.Server,
		Version: Version, LastCheckin: a.lastCheckin, LastError: a.lastError, Checks: len(a.lastChecks), Escrowed: len(a.state.Escrowed)}}
	info.Status.Hostname, _ = os.Hostname()
	info.Profiles = a.desktopProfiles()
	info.Apps = a.desktopCatalog(a.lastFlatpaks)
	info.UserApps = a.desktopUserCatalogs(info.Apps, a.lastFlatpaks) // usercatalog.go
	if c := a.state.Catalog; c != nil {
		info.Store = &StoreInfo{RestrictFlathub: c.RestrictFlathub, ReadOnly: c.StoresReadOnly}
		info.Requests = slices.Clone(c.Requests)
	}
	// the users see what IT installed; local anchors go to the inventory only
	info.Certs = slices.DeleteFunc(a.certInfo(), func(c api.CertInfo) bool { return c.Status == "unmanaged" })
	for _, c := range a.lastChecks {
		if c.Status == "fail" {
			info.Status.Failing = append(info.Status.Failing, c.Title)
		}
		info.Status.CheckList = append(info.Status.CheckList, DesktopCheck{ID: c.ID, Level: c.Level, Title: c.Title, Status: c.Status, Detail: c.Detail})
	}
	info.Status.Locked, info.Status.Wiped = exists(nologinFile), exists(wipedFile)
	st := &info.Status
	st.System, st.LostMode, st.OfflineLocked = a.lastSystem, inLostMode(), a.state.OfflineLocked
	st.CheckinEvery, st.OfflineLockH = a.pol.CheckinSeconds, a.pol.OfflineLockHours
	if u := a.pol.Updates; u.Mode != "" && u.Mode != "off" {
		st.Updates, st.UpdateWindow = u.Mode, u.Window // the clients translate the mode
	}
	st.Declarations, st.DeclToken, st.ScriptsAllow = len(a.state.Declarations), a.state.DeclToken, a.cfg.AllowScripts
	st.Privacy = desktopPrivacy(&a.pol, a.cfg)
	st.DesktopLogin = "off"
	if a.pol.Login.Enabled {
		st.DesktopLogin = a.pol.Login.Mode
	}
	a.evMu.Lock()
	st.QueuedEvents, st.QueuedResults = len(a.state.Events), len(a.state.Results)
	if t := a.state.LastUpdateRun; !t.IsZero() { // written by the background update runs
		st.LastUpdateRun = &t
	}
	a.evMu.Unlock()
	if _, err := os.Stat(brandingLogo); err == nil {
		info.Logo = brandingLogo
	}
	if de := a.pol.Extra.DiskEncryption; de != nil && de.Escrow {
		info.Need = a.missingEscrow()
	}
	a.desktop.mu.Lock()
	for u := range a.desktop.queued {
		if _, ok := a.state.Escrowed[u]; ok {
			delete(a.desktop.queued, u)
		}
	}
	a.desktop.mu.Unlock()
	a.desktop.info.Store(info)
}

func (a *Agent) serveDesktop(ctx context.Context) {
	// explicit chmod: the service runs with UMask=0077
	if err := errors.Join(os.MkdirAll(filepath.Dir(desktopSocket), 0o755), os.Chmod(filepath.Dir(desktopSocket), 0o755)); err != nil { //nolint:gosec // socket directory must be reachable by users
		a.log.Error("desktop socket", "err", err)
		return
	}
	os.Remove(desktopSocket)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", desktopSocket)
	if err != nil {
		a.log.Error("desktop socket", "err", err)
		return
	}
	// everyone may connect; authorization happens per connection by peer credentials
	if err := os.Chmod(desktopSocket, 0o666); err != nil { //nolint:gosec // see above
		a.log.Error("desktop socket", "err", err)
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	slots := make(chan struct{}, desktopMaxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				a.log.Error("desktop socket", "err", err)
			}
			return
		}
		select {
		case slots <- struct{}{}:
		default: // flooded: the real clients retry
			c.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			_ = a.survive("desktop request", func() { a.desktop.handle(c.(*net.UnixConn)) })
		}()
	}
}

// desktopChangingOps change state on the device or at the server; a peer in
// a remote session (SSH) is refused them. shell-end is among them: a remote
// support session is ended by the person at the device, not by anyone who
// can log in over SSH as that user.
var desktopChangingOps = []string{"session-start", "app-install", "app-remove", "app-request", "app-request-new", "escrow", "escrow-unknown", "sso-confirm", "pam-auth", "reboot-defer", "shell-end", "shell-consent"}

// desktopSignInOps keep the strict rule for peers outside a session scope:
// any remote or seatless session of the user makes them remote. Escrowing a
// disk key is among them: an unlocked seat session does not prove somebody
// is at the keyboard (the user's own session sets LockedHint), so an SSH
// login of the same user must not reach it. shell-end stays relaxed: while a
// support shell runs as the user, that shell is the other session, and the
// person at the device must still be able to end it.
// The consent to a remote shell is not: it guards the account against IT,
// not against the user, and an SSH login of the user already has the
// account. Under the strict rule any SSH session of the user (an admin's
// own login) would block the answer of the person at the screen; the
// changing op rule still refuses an answer sent from an SSH session.
var desktopSignInOps = []string{"sso-confirm", "pam-auth", "escrow"}

func (d *desktopServer) handle(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second)) // for the request; extended below
	uid, pid, err := peerCred(c)
	if err != nil {
		json.NewEncoder(c).Encode(DesktopResponse{Error: "not allowed"})
		return
	}
	// the cgroup is read first, before the peer can exit and its pid be
	// reused; unreadable counts as remote
	cgroup := procSessionText(strconv.Itoa(int(pid)))
	viaBus := busActivated("/proc", strconv.Itoa(int(pid))) // sign in ops refuse it
	ok, done := d.connLimit(uid)
	if !ok {
		json.NewEncoder(c).Encode(DesktopResponse{Error: "too many connections, try again"})
		return
	}
	defer done()
	// the request first: an idle connection costs no loginctl calls
	line, err := bufio.NewReader(&limitedReader{c, 8 << 10}).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	c.SetDeadline(time.Now().Add(2 * time.Minute)) // cryptsetup with argon2 takes a few seconds
	var req DesktopRequest
	reqErr := json.Unmarshal(line, &req)
	// reading ops (the tray polls info every 15 seconds) may use an older
	// look at the sessions; ops that change something or read the journal
	// look again
	maxAge := readSessionAge
	if reqErr != nil || req.Logs || slices.Contains(desktopChangingOps, req.Op) {
		maxAge = 2 * time.Second
	}
	local, other, present := userSessions(uid, maxAge)
	if !local {
		json.NewEncoder(c).Encode(DesktopResponse{Error: "not allowed"})
		return
	}
	if reqErr != nil {
		json.NewEncoder(c).Encode(DesktopResponse{Error: "bad request"})
		return
	}
	// the active local session is checked per uid; a process of the same
	// user in an SSH session may read status but not change anything and
	// gets no journal lines
	req.remote = remoteRequest(cgroup, req.Op, other, present) || viaBus && slices.Contains(desktopSignInOps, req.Op)
	if slices.Contains(desktopChangingOps, req.Op) && req.remote {
		json.NewEncoder(c).Encode(DesktopResponse{Error: "not allowed from a remote session, use the device itself"})
		return
	}
	resp := d.serve(uid, req)
	if req.Op == "status" || req.Op == "info" {
		resp.Remote = remoteRequest(cgroup, "escrow", other, present) || viaBus
	}
	req.Passphrase = ""
	json.NewEncoder(c).Encode(resp)
}

func (d *desktopServer) serve(uid uint32, req DesktopRequest) DesktopResponse {
	info := d.info.Load()
	if info == nil {
		// nothing published yet (Run does it before serving): an empty
		// volume list would read as "every disk has a key"
		switch req.Op {
		case "status", "info", "escrow":
			return DesktopResponse{Error: "the agent is starting, try again in a minute"}
		}
		info = &desktopInfo{}
	}
	wiped := exists(wipedFile) // the key slots are erased on purpose: no escrow prompt
	d.mu.Lock()
	var need []DesktopVolume
	for _, v := range info.Need {
		if !d.queued[v.UUID] && !wiped {
			need = append(need, DesktopVolume{Device: v.Path, UUID: v.UUID})
		}
	}
	d.mu.Unlock()
	switch req.Op {
	case "status":
		return DesktopResponse{Company: info.Company, Logo: info.Logo, Need: need}
	case "info":
		st := info.Status
		st.RemoteShell = d.a.shellInfo() // live, not from the last cycle
		st.Tunnel = d.a.tunnelStatus()
		st.Locked, st.LostMode, st.Wiped = exists(nologinFile), inLostMode(), wiped
		st.Stale = staleStatus(st.LastCheckin, st.CheckinEvery, time.Now())
		if c := cycleStart.Load(); c != nil {
			since := *c
			st.CycleSince = &since
		}
		if uid != 0 && !slices.Contains(userGroups(uid), "shadow") {
			st.CheckList = withoutAccountDetails(st.CheckList)
		}
		resp := DesktopResponse{Company: info.Company, Logo: info.Logo, Need: need, Status: &st, Profiles: info.Profiles, Certs: info.Certs}
		if req.Messages {
			resp.Messages = messageHistoryList()
		}
		// the journal names users, hosts and errors: only at the device
		// itself, and for those journald lets read it anyway (root, adm,
		// systemd-journal, wheel)
		if req.Logs && (uid == 0 || !req.remote && journalReader(uid, userGroups)) {
			resp.Log, resp.LogLines = agentLog(), agentJournal(200)
		} else if req.Logs {
			resp.LogsWithheld = true
		}
		return resp
	case "catalog":
		// a user sees the device's apps and their own section, and only
		// their own requests; root the device's
		name := uidName(uid)
		apps := info.Apps
		if l, ok := info.UserApps[name]; ok && name != "" {
			apps = l
		}
		apps = slices.Clone(apps)
		for i := range apps { // installs and removals run between cycles
			apps[i].Busy, apps[i].Error = "", ""
			key := apps[i].ID
			if apps[i].Scope == "user" {
				key = userKey(key, name)
			}
			if j := d.a.store.job(key); j != nil {
				if j.Err == "" {
					apps[i].Busy = j.Action
				} else {
					apps[i].Error = j.Err
				}
			}
		}
		who := peerName(uid) // the name the store ops file requests under (root too)
		reqs := slices.DeleteFunc(slices.Clone(info.Requests), func(r api.RequestState) bool { return r.User != "" && r.User != who })
		return DesktopResponse{Company: info.Company, OK: true, Apps: apps, Store: info.Store, Requests: d.a.withQueued(reqs, who)}
	case "session-start": // the tray at login: the user's own apps now, not at the next cycle
		d.a.startUserCatalog(uidName(uid))
		return DesktopResponse{OK: true}
	case "search":
		d.mu.Lock()
		d.searches = slices.DeleteFunc(d.searches, func(t time.Time) bool { return time.Since(t) > time.Minute })
		limited := len(d.searches) >= 20
		if !limited {
			d.searches = append(d.searches, time.Now())
		}
		d.mu.Unlock()
		if limited {
			return DesktopResponse{Error: "too many searches, wait a minute"}
		}
		return d.a.searchApps(req.Query)
	case "reboot-defer":
		name := itoa(uid)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
		at, err := d.a.deferReboot(name, time.Now())
		if err != nil {
			return DesktopResponse{Error: err.Error()}
		}
		return DesktopResponse{OK: true, RebootAt: at.Format("15:04")}
	case "sso-status", "sso-confirm":
		name := itoa(uid)
		u, err := user.LookupId(name)
		if err != nil {
			return DesktopResponse{Error: "unknown user"}
		}
		return d.ssoOp(u.Username, req.Op == "sso-confirm", "", false)
	case "pam-auth": // the PAM hook of a screen locker running as the user
		u, err := user.LookupId(itoa(uid))
		if err != nil {
			return DesktopResponse{Error: "unknown user"}
		}
		return d.pamAuth(u.Username, req.Passphrase)
	case "pam-account": // the account phase gate of a screen locker running as the user
		u, err := user.LookupId(itoa(uid))
		if err != nil {
			return DesktopResponse{Error: "unknown user"}
		}
		if key := accountRefusal(u.Username, true, time.Now()); key != "" {
			return DesktopResponse{Error: key}
		}
		return DesktopResponse{OK: true}
	case "app-request-new":
		return d.a.requestNewApp(api.AppRequest{Flatpak: req.Flatpak, Remote: req.Remote, Name: req.Name, User: peerName(uid), Note: req.Note})
	case "app-install", "app-remove", "app-request":
		return d.a.storeAction(strings.TrimPrefix(req.Op, "app-"), req.App, peerName(uid), req.Note, req.Also)
	case "shell-consent":
		if !d.a.consent.answer(req.Token, itoa(uid), req.Allow) {
			return DesktopResponse{Error: "the request is no longer open"}
		}
		return DesktopResponse{OK: true}
	case "shell-end":
		if !d.a.endShell("ended on the device by uid " + itoa(uid)) {
			return DesktopResponse{Error: "no remote support session is running"}
		}
		return DesktopResponse{OK: true}
	case "sync":
		d.mu.Lock()
		recent := time.Since(d.lastSync) < 30*time.Second
		if !recent {
			d.lastSync = time.Now()
		}
		d.mu.Unlock()
		if !recent {
			// a quick check in: commands and new declarations arrive at once (new
			// declarations start a full cycle on their own), while any local user
			// cannot make the root agent converge every 30 seconds; a full cycle
			// still runs once the last one is older than the check in interval
			select {
			case d.a.quick <- struct{}{}:
			default: // a check in is already pending
			}
		}
		// a pending check in is what the caller asked for, also when another
		// user asked for it; but not behind a cycle that runs for minutes
		if c := cycleStart.Load(); c != nil && time.Since(*c) > 2*time.Minute {
			return DesktopResponse{Error: "the agent is still busy with a running task, the sync follows when it ends"}
		}
		return DesktopResponse{OK: true}
	case "escrow-unknown":
		// the user cannot create the key: IT has to, the event tells it
		i := slices.IndexFunc(need, func(v DesktopVolume) bool { return v.UUID == req.UUID })
		if i < 0 {
			return DesktopResponse{Error: "no recovery key needed for this volume"}
		}
		name := itoa(uid)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
		if d.unknownOnce(uid, req.UUID, time.Now()) {
			d.a.event("%s does not know the disk passphrase of %s", name, need[i].Device)
		}
		return DesktopResponse{OK: true}
	case "escrow":
		var vol *DesktopVolume
		for i := range need {
			if need[i].UUID == req.UUID {
				vol = &need[i]
			}
		}
		if vol == nil {
			return DesktopResponse{Error: "no recovery key needed for this volume"}
		}
		if len(req.Passphrase) == 0 || len(req.Passphrase) > 1024 {
			return DesktopResponse{Error: "passphrase not accepted"}
		}
		// Check and reserve in one step: parallel connections must not run more
		// guesses than the limit, nor add two key slots for one volume. The
		// attempt counts as a failure until it succeeded.
		d.mu.Lock()
		if d.inflight[vol.UUID] {
			d.mu.Unlock()
			return DesktopResponse{Error: "a recovery key is being created for this volume"}
		}
		who := strconv.FormatUint(uint64(uid), 10)
		if !d.allowLocked(who) {
			d.mu.Unlock()
			return DesktopResponse{Error: "too many attempts, try again later"}
		}
		d.failures[who] = append(d.failures[who], time.Now())
		d.saveFailuresLocked()
		d.inflight[vol.UUID] = true
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			delete(d.inflight, vol.UUID)
			d.mu.Unlock()
		}()
		key := api.NewRecoveryKey()
		if err := addKeyFn(vol.Device, req.Passphrase, key); err != nil {
			if errors.Is(err, errPassphraseRejected) {
				return DesktopResponse{Error: "passphrase not accepted"}
			}
			// keyslots full, no memory for argon2, device busy: retyping
			// the passphrase does not help, IT needs the reason
			d.a.event("recovery key for %s from the desktop failed: %v", vol.Device, err)
			return DesktopResponse{Error: "could not create the recovery key, IT was informed"}
		}
		d.mu.Lock()
		if f := d.failures[who]; len(f) > 0 {
			d.failures[who] = f[:len(f)-1] // succeeded: not a failure
			d.saveFailuresLocked()
		}
		d.mu.Unlock()
		if err := queueEscrow(pendingKey{RecoveryKey: api.RecoveryKey{UUID: vol.UUID, Device: vol.Device, Key: key}}); err != nil {
			// a key slot nobody holds the key of helps nobody: remove it
			if rerr := removeKeyFn(vol.Device, key); rerr != nil {
				err = errors.Join(err, rerr)
			}
			d.a.event("recovery key for %s from the desktop not stored: %v", vol.Device, err)
			return DesktopResponse{Error: "could not store the key, contact IT"}
		}
		d.mu.Lock()
		d.queued[vol.UUID] = true
		d.mu.Unlock()
		d.a.event("recovery key created for %s from the desktop (uid %d)", vol.Device, uid)
		select {
		case d.a.kick <- struct{}{}:
		default:
		}
		return DesktopResponse{OK: true}
	}
	return DesktopResponse{Error: "unknown operation"}
}

// withoutAccountDetails blanks the details of the accounts.* checks: they
// name other users' accounts from /etc/shadow and sudoers, which only root
// and the shadow group may read. The server keeps the full details.
func withoutAccountDetails(list []DesktopCheck) []DesktopCheck {
	list = slices.Clone(list) // shared with the published info
	for i := range list {
		if strings.HasPrefix(list[i].ID, "accounts.") {
			list[i].Detail = ""
		}
	}
	return list
}

// escrowTriesFile keeps the wrong passphrases (per uid) across agent
// restarts: a restart must not reset the brake. Replaced in tests.
var escrowTriesFile = stateDir + "/escrow-attempts.json"

// allowAttempt limits wrong passphrases to 5 per 15 minutes and user
// (who: the uid), over all volumes: one user's guesses never lock out
// another user.
func (d *desktopServer) allowAttempt(who string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.allowLocked(who)
}

// allowLocked is allowAttempt for callers holding d.mu; it loads the
// attempts on first use and prunes old entries.
func (d *desktopServer) allowLocked(who string) bool {
	if d.failures == nil {
		d.failures = map[string][]time.Time{}
		if b, err := os.ReadFile(escrowTriesFile); err == nil {
			_ = json.Unmarshal(b, &d.failures) // only root writes it
		}
	}
	for k, ts := range d.failures {
		d.failures[k] = slices.DeleteFunc(ts, func(t time.Time) bool { return time.Since(t) >= 15*time.Minute })
		if len(d.failures[k]) == 0 {
			delete(d.failures, k)
		}
	}
	return len(d.failures[who]) < 5
}

// saveFailuresLocked writes the attempts; callers hold d.mu.
func (d *desktopServer) saveFailuresLocked() {
	if len(d.failures) == 0 {
		_ = os.Remove(escrowTriesFile)
		return
	}
	if b, err := json.Marshal(d.failures); err == nil {
		_, _ = writeIfChanged(escrowTriesFile, string(b), 0o600) // unwritable: the brake still holds until a restart
	}
}

func (d *desktopServer) recordFailure(who string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.allowLocked(who) // loads and prunes
	d.failures[who] = append(d.failures[who], time.Now())
	d.saveFailuresLocked()
}

// queueEscrow appends to the request file the agent reads each cycle.
func queueEscrow(k pendingKey) error {
	return withEscrowRequests(func(ks []pendingKey) ([]pendingKey, error) { return append(ks, k), nil })
}

// userSessions reports whether uid has an active local session at a seat
// (local), and whether it has a remote session or one without a seat other
// than its systemd user manager (other: SSH, cron). logind reports every
// seatless session as active, so the seat is what proves a person at the
// device. present: one of those seat sessions is not locked.
func userSessions(uid uint32, maxAge time.Duration) (local, other, present bool) {
	if uid == 0 {
		return true, false, false
	}
	sessCache.Lock()
	defer sessCache.Unlock()
	if e, ok := sessCache.m[uid]; ok && time.Since(e.at) < maxAge {
		return e.local, e.other, e.present
	}
	local, other, present = readUserSessions(uid)
	if sessCache.m == nil {
		sessCache.m = map[uint32]sessEntry{}
	}
	for u, e := range sessCache.m { // bounded by the uids that connected recently
		if time.Since(e.at) >= readSessionAge {
			delete(sessCache.m, u)
		}
	}
	sessCache.m[uid] = sessEntry{local, other, present, time.Now()}
	return local, other, present
}

type sessEntry struct {
	local, other, present bool
	at                    time.Time
}

// readSessionAge: how long reading ops reuse userSessions. Longer than the
// tray's refresh, so an idle tray costs one round of loginctl calls every
// other refresh.
const readSessionAge = 40 * time.Second

// sessCache keeps userSessions (2 seconds for changing ops, readSessionAge
// for the others): a burst of socket requests costs one round of loginctl
// calls per uid, not one per request. The lock also runs the rounds of all
// uids one at a time.
var sessCache struct {
	sync.Mutex
	m map[uint32]sessEntry
}

func readUserSessions(uid uint32) (local, other, present bool) {
	if !hasCmd("loginctl") {
		// no logind (OpenRC without elogind): the user must run something on
		// a virtual console, which only someone at the device can. A process
		// environment (DISPLAY) proves nothing: ssh -X or any user sets it.
		return onVirtualConsole(uid), false, false
	}
	out, err := sh("loginctl", "list-sessions", "--no-legend")
	if err != nil {
		return false, false, false
	}
	var ids []string
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[1] == itoa(uid) && sessionIDRe.MatchString(f[0]) {
			ids = append(ids, f[0])
		}
	}
	if len(ids) == 0 {
		return false, false, false
	}
	// all sessions in one call; a session that closed meanwhile fails it,
	// then one call each
	props := []string{"-p", "Active", "-p", "Remote", "-p", "Seat", "-p", "Class", "-p", "Service", "-p", "LockedHint"}
	var blocks []string
	if all, err := sh("loginctl", append(append([]string{"show-session"}, ids...), props...)...); err == nil {
		blocks = strings.Split(strings.TrimSpace(all), "\n\n")
	} else {
		for _, id := range ids {
			if one, err := sh("loginctl", append([]string{"show-session", id}, props...)...); err == nil {
				blocks = append(blocks, one)
			}
		}
	}
	for _, b := range blocks {
		l, o := sessionKind(b)
		local, other = local || l, other || o
		present = present || l && !strings.Contains(b, "LockedHint=yes")
	}
	return local, other, present
}

// sessionKind classifies loginctl show-session output (Active, Remote,
// Seat, Class, Service): an active local user session at a seat, or a
// remote or seatless one that is not the user manager. Sessions runuser
// opened (Service runuser or runuser-l) do not count as other: only root
// can open them, which is the agent itself (the support shell as this
// user, notifications) or an administrator. They would otherwise make the
// person at the device a remote peer and refuse "limdm support end" while
// a support shell runs as that user.
func sessionKind(props string) (local, other bool) {
	p := map[string]string{}
	for _, kv := range strings.Split(props, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
			p[k] = v
		}
	}
	if p["Remote"] != "no" || p["Seat"] == "" {
		rootOpened := p["Remote"] == "no" && (p["Service"] == "runuser" || p["Service"] == "runuser-l")
		return false, !strings.HasPrefix(p["Class"], "manager") && !rootOpened
	}
	return p["Active"] == "yes" && strings.HasPrefix(p["Class"], "user"), false
}

// onVirtualConsole reports whether a process of uid has a virtual console
// (/dev/ttyN, not a pseudo terminal) as its standard input.
func onVirtualConsole(uid uint32) bool {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		var st syscall.Stat_t
		if syscall.Stat(d, &st) != nil || st.Uid != uid {
			continue
		}
		if t, err := os.Readlink(d + "/fd/0"); err == nil && vtRe.MatchString(t) {
			return true
		}
	}
	return false
}

var vtRe = regexp.MustCompile(`^/dev/tty[0-9]+$`)

var sessionIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

func itoa(u uint32) string { return strconv.FormatUint(uint64(u), 10) }

// peerName is the name requests and store actions of a socket peer carry:
// its username ("root" for uid 0), the uid when it has none. Tests replace it.
var peerName = func(uid uint32) string {
	if u, err := user.LookupId(itoa(uid)); err == nil {
		return u.Username
	}
	return itoa(uid)
}

// uidName is the username of a socket peer, "" for root or an unknown uid.
// Tests replace it.
var uidName = func(uid uint32) string {
	if uid == 0 {
		return ""
	}
	u, err := user.LookupId(itoa(uid))
	if err != nil {
		return ""
	}
	return u.Username
}

type limitedReader struct {
	c *net.UnixConn
	n int
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("request too large")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.c.Read(p)
	l.n -= n
	return n, err
}

// ssoOp reports the company account state of a user and, with start, begins
// a confirmation: the app shows URI and code, the agent waits for the
// identity provider and records the confirmation.
// pamAuth makes the hook's checks for a screen locker running as the user
// and starts the device flow; on success the typed password becomes the
// local password (local_password mode). Without a running flow in the
// answer the hook leaves the decision to pam_unix.
func (d *desktopServer) pamAuth(name, pw string) DesktopResponse {
	cfg, _, key, arg, flow := pamCheck(name, pw, time.Now())
	if key != "" {
		if ssoRequired(key, flow) {
			lockForSSO(name)
		}
		return DesktopResponse{Error: key, SSO: &SSOStatus{Error: arg}}
	}
	if !flow {
		return DesktopResponse{OK: true}
	}
	if !cfg.LocalPassword {
		pw = ""
	}
	resp := d.ssoOp(name, true, pw, true)
	if resp.Error != "" {
		lockForSSO(name)
		return DesktopResponse{Error: "Login failed: %v", SSO: &SSOStatus{Error: resp.Error}}
	}
	return resp
}

// ssoOp reports and, with start, runs the SSO confirmation of name; a
// non-empty localPW is set as the local password once it succeeds. pam
// marks a flow of a screen locker: it belongs to that request alone.
func (d *desktopServer) ssoOp(name string, start bool, localPW string, pam bool) DesktopResponse {
	email, managed := readUsers()[name]
	cfg, ok := readPAMPolicy()
	if !managed || !ok || !cfg.Enabled {
		return DesktopResponse{OK: true, SSO: &SSOStatus{}}
	}
	st := &SSOStatus{Managed: true, Email: email}
	now := time.Now()
	t, confirmed := readSSO()[name]
	st.Due = ssoStatusDue(cfg, t, confirmed, serverOffline(cfg, now), now)
	if confirmed {
		st.Confirmed = &t
		if cfg.Session() {
			dl := t.Add(time.Duration(cfg.ReverifyHours+cfg.GraceHours) * time.Hour)
			st.Deadline = &dl
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.flows == nil {
		d.flows = map[string]*ssoFlow{}
	}
	f := d.flows[name]
	if start && f.taken(pam) {
		// the password a locker sent and the unlock it waits for must not
		// ride on a confirmation started elsewhere (tray, CLI, another
		// process of the user), nor the other way round
		return DesktopResponse{Error: "a confirmation is already running", SSO: st}
	}
	if start && (f == nil || !f.running) {
		// reserve the flow, then talk to the identity provider without the
		// lock: the agent's main loop and every socket request share it
		f = &ssoFlow{running: true, started: now, pam: pam, id: rand.Text(), ready: make(chan struct{})}
		d.flows[name] = f
		d.mu.Unlock()
		wait := 10 * time.Minute
		if pam {
			wait = 5 * time.Minute // as long as the locker's hook waits
		}
		ctx, cancel := context.WithTimeout(idpContext(context.Background(), agentProxy), wait)
		startCtx, stop := context.WithTimeout(ctx, 30*time.Second)
		flow, err := startDeviceFlow(startCtx, cfg.Login)
		stop()
		d.mu.Lock()
		close(f.ready)
		if err != nil {
			cancel()
			f.running, f.err = false, err.Error()
			return DesktopResponse{Error: err.Error(), SSO: st}
		}
		f.uri, f.code = flow.URI, flow.Code
		go func() {
			defer cancel()
			err := flow.finish(ctx, cfg.Login, email)
			if err == nil && localPW != "" {
				err = setLocalPassword(name, localPW)
			}
			if err == nil {
				err = recordSSO(name, email, time.Now())
			}
			d.mu.Lock()
			f.running = false
			if err != nil {
				f.err = err.Error()
			}
			d.mu.Unlock()
			recordAuthEvent(name, email, err)
			if err == nil {
				d.a.event("company account of %s confirmed in the session", name)
			} else if pam {
				lockForSSO(name) // pam_unix decides next: not with the old password
			}
		}()
	}
	if f != nil && f.ready != nil {
		// another caller is still starting the flow: wait for URI and code
		// (bounded by startDeviceFlow's 30 s) instead of answering an empty code
		ready := f.ready
		d.mu.Unlock()
		<-ready
		d.mu.Lock()
	}
	if f != nil {
		st.Flow, st.Running, st.Error = f.id, f.running, f.err
		if f.running && (!f.pam || pam) { // a locker's code only in the answer to the locker
			st.URI, st.Code = f.uri, f.code
		}
	}
	return DesktopResponse{OK: true, SSO: st}
}
