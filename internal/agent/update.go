package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Agent updates with rollback.
//
// The server offers the newest release with the release's SHA256SUMS. The
// agent checks the signature when it was built with a release key, downloads
// the package for its distribution and architecture over mTLS, verifies the
// checksum, keeps a copy of the running binary and writes a marker. The
// package is installed in a transient unit outside the agent's cgroup (the
// package scripts restart the agent). The new agent writes update-alive once
// it has run for two minutes and confirms the update to the server with its
// first successful check in. The watchdog script restores the copies only
// when the new agent did not stay up (update-alive missing on two runs 15
// minutes after the install), never because the server was unreachable
// (packaging/limdm-watchdog.sh).

const (
	updateMarker = stateDir + "/update-pending.json"
	updateAlive  = stateDir + "/update-alive"       // the version that stayed up, read by the watchdog script
	updateResult = stateDir + "/update-result.json" // written by the watchdog script after a rollback
	rollbackDir  = stateDir + "/rollback"
	updateDir    = stateDir + "/updates"
	// output of the detached package install outside systemd (OpenRC, runit)
	updateInstallLog = stateDir + "/update-install.log"
)

// installFailure adds the last lines of the detached install's output
// (updateInstallLog) to the detail of a failed install, so the console
// shows why it failed.
func installFailure(detail, output string) string {
	if out := lastLines(output, 3); out != "" {
		detail += ": " + out
	}
	if len(detail) > 600 {
		detail = strings.ToValidUTF8(detail[:600], "")
	}
	return detail
}

// releaseError is an update failure caused by the release itself (signature,
// checksum entry, checksum). Only these are reported as a failed update:
// the server blocks a release after rollbackLimit of them, so a download
// timeout or a full disk on a few devices must not block it for all.
type releaseError struct{ error }

func (e releaseError) Unwrap() error { return e.error }

type pendingUpdate struct {
	From string    `json:"from"`
	To   string    `json:"to"`
	At   time.Time `json:"at"`
}

// checkUpdateOutcome reports an update to the running version (confirmed
// after the check in that carries it, confirmUpdate), or picks up a rollback
// the watchdog performed.
func (a *Agent) checkUpdateOutcome() {
	if b, err := os.ReadFile(updateResult); err == nil {
		var res api.UpdateResult
		if json.Unmarshal(b, &res) == nil {
			if res.Detail == "package installation did not complete" { // the watchdog cannot tell why
				res.Detail = installFailure(res.Detail, readTail(updateInstallLog, 16<<10))
			}
			a.state.UpdateResult = &res
			if res.RolledBack {
				a.event("agent update to %s rolled back to %s", res.To, res.From)
			} else {
				a.event("agent update to %s failed: %v", res.To, res.Detail)
			}
		}
		os.Remove(updateResult)
	}
	b, err := os.ReadFile(updateMarker)
	if err != nil {
		return
	}
	var m pendingUpdate
	if json.Unmarshal(b, &m) != nil {
		os.Remove(updateMarker)
		return
	}
	if m.To == Version {
		// the marker stays until a check in succeeds: a release that crashes
		// or cannot check in is still rolled back by the watchdog
		a.state.UpdateResult = &api.UpdateResult{From: m.From, To: m.To, OK: true}
		return
	}
	// still the old version an hour later: the detached package install failed
	// (OpenRC has no watchdog to clean up); without this the marker would
	// block every later update
	if st, err := os.Stat(updateMarker); err == nil && time.Since(st.ModTime()) > time.Hour {
		a.state.UpdateResult = &api.UpdateResult{From: m.From, To: m.To, Detail: installFailure("the package install did not complete", readTail(updateInstallLog, 16<<10))}
		os.Remove(updateMarker)
		a.event("agent update to %s did not complete; it will be offered again", m.To)
	}
}

// confirmUpdate ends the watchdog's watch once the check in that reported
// the update succeeded.
func (a *Agent) confirmUpdate(sent *api.UpdateResult) {
	if sent == nil || !sent.OK || sent.To != Version || !exists(updateMarker) {
		return
	}
	os.Remove(updateMarker)
	a.event("agent updated from %s to %s", sent.From, sent.To)
}

// rollbackCompanions are the other binaries of the agent package that the
// watchdog script restores next to /usr/bin/limdm-agent.
var rollbackCompanions = []string{"/usr/bin/limdm", "/usr/bin/limdm-desktop"}

// markAlive tells the watchdog script that this version stays up: written
// after two minutes, so a release that crashes at start or soon after never
// marks itself alive and is rolled back. A failed write (a full disk) is
// tried again every minute: a healthy agent must not be rolled back.
func (a *Agent) markAlive(ctx context.Context) {
	wait := 2 * time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		err := os.WriteFile(updateAlive, []byte(Version), 0o600)
		if err == nil && readFile(updateAlive) == Version {
			return
		}
		a.log.Error("update alive marker", "err", err)
		wait = time.Minute
	}
}

func packageFormat(family string) string {
	switch family {
	case "debian":
		return "deb"
	case "arch":
		return "pkg.tar.zst"
	case "alpine":
		return "apk"
	case "void":
		return "xbps"
	}
	return "rpm"
}

// packageArch is the architecture of the host's agent package: the Go
// architecture, with "-musl" for Void Linux on musl (separate xbps
// packages; Alpine's apk is musl only).
func (h *host) packageArch() string {
	if h.family == "void" && strings.HasSuffix(h.xbpsArch(), "-musl") {
		return runtime.GOARCH + "-musl"
	}
	return runtime.GOARCH
}

// xbpsPkgver is the xbps pkgver of an agent release package
// (limdm-agent_0.36.0-rc.1_linux_amd64-musl.xbps: limdm-agent-0.36.0.rc.1_1)
// as scripts/build-xbps.sh builds it: xbps versions contain no dash. ""
// for another file name.
func xbpsPkgver(file string) string {
	m := api.PackageRe.FindStringSubmatch(filepath.Base(file))
	if m == nil || !strings.HasSuffix(file, ".xbps") {
		return ""
	}
	return "limdm-agent-" + strings.ReplaceAll(m[1], "-", ".") + "_1"
}

// xbpsLocalInstall installs the package file $1 with the pkgver $2 and the
// xbps architecture $3 (the host's when empty, noarch for an upload). xbps
// installs only from repositories, so a temporary local one holds it under
// the canonical name xbps looks up (<pkgver>.<arch>.xbps). Local
// repositories need no signature: the caller checked the file against the
// signed release sums. The exact pkgver keeps the configured sources from
// supplying another version, -f reinstalls the same one (the watchdog's
// rollback restores only the binaries). No sync, but xbps refuses every
// install while the synced index (pending check, a user's xbps-install -S)
// lists a newer xbps: xbps is updated from that index first, a no op when
// current.
const xbpsLocalInstall = `[ -n "$2" ] || { echo "not an agent package: $1" >&2; exit 1; }
umask 022
xbps-install -yu xbps >/dev/null 2>&1
d=$(mktemp -d) || exit 1
f="$d/$2.${3:-$(xbps-uhelper arch)}.xbps"
cp "$1" "$f" && xbps-rindex -a "$f" >/dev/null && xbps-install -y -f -R "$d" "$2"
rc=$?
rm -rf "$d"
exit $rc`

func (a *Agent) installUpdate(ctx context.Context, u api.AgentUpdate) error {
	if !api.NewerVersion(u.Version, Version) {
		return nil // never downgrade
	}
	if exists(updateMarker) {
		return nil // an update is in progress
	}
	// without units a restart kills the running hooks (hooks.go): the
	// update waits for them and is offered again on the next check in
	if n := hooksRunning.Load(); n > 0 && !hookUnits() {
		a.log.Info("agent update waits for running install scripts", "version", u.Version, "scripts", n)
		return nil
	}
	// fail closed: without a compiled in release key the checksums would only
	// be as trustworthy as the server, so a self update is refused
	if UpdatePubKey == "" {
		return errors.New("this agent was built without a release signing key (UpdatePubKey); self updates are refused, update the package by hand")
	}
	pub, err := hex.DecodeString(UpdatePubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid compiled in release signing key")
	}
	if err := api.VerifySums(ed25519.PublicKey(pub), u.Sums, u.SumsSig); err != nil {
		return releaseError{err}
	}
	if ostreeBooted() {
		a.failedUpdate = u.Version // reported once per version, not every check in
		return errOstree
	}
	file := api.PackageName(u.Version, a.host.packageArch(), packageFormat(a.host.family))
	if !api.PackageRe.MatchString(file) {
		return releaseError{errors.New("invalid package name")}
	}
	want, err := api.SumsEntry(u.Sums, file)
	if err != nil {
		return releaseError{err}
	}
	pkg := filepath.Join(updateDir, file)
	if ready, err := a.fetchUpdate(ctx, u.Version, file, pkg, want); !ready {
		return err // downloading in the background, or its failure
	}
	// fresh package lists: a release with a new or newer dependency fails on
	// stale ones. A failed refresh still tries the install with the old lists.
	a.host.pkgMu.Lock()
	if err := a.host.aptUpdate(); err != nil {
		a.log.Warn("apt-get update before the agent update", "err", err)
	}
	a.host.pkgMu.Unlock()
	// keep the running binary for the watchdog's rollback
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if err := os.MkdirAll(rollbackDir, 0o700); err != nil {
		return err
	}
	if err := copyFile(exe, filepath.Join(rollbackDir, "limdm-agent"), 0o755); err != nil {
		return err
	}
	// the CLI and desktop helper of the same package go back with the agent:
	// a rollback must not leave a new client talking to an old agent
	for _, bin := range rollbackCompanions {
		dst := filepath.Join(rollbackDir, filepath.Base(bin))
		if err := copyFile(bin, dst, 0o755); err != nil {
			_ = os.Remove(dst) // not installed (older packages): nothing to restore
		}
	}
	_ = os.Remove(updateAlive)
	b, _ := json.Marshal(pendingUpdate{From: Version, To: u.Version, At: time.Now().UTC()})
	if err := os.WriteFile(updateMarker, b, 0o600); err != nil {
		return err
	}
	install := localInstall(a.host.family, pkg)
	// the installation outlives this call (and the agent): the token stays
	// for an hour, the guards run before the package's scripts restart the
	// agent; the new agent keeps it while the update unit runs (adoptPkgRun)
	tok, endRun := beginPkgRun()
	noted := notePkgRun()
	time.AfterFunc(time.Hour, func() { endRun(); noted() })
	if !systemd() { // OpenRC, runit: a detached process outlives the agent's restart
		// its output goes to updateInstallLog, attached to a failure report
		logf, err := os.OpenFile(updateInstallLog, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			os.Remove(updateMarker)
			return fmt.Errorf("start installation: %w", err)
		}
		defer logf.Close() // the child keeps its own descriptor
		cmd := exec.CommandContext(context.WithoutCancel(ctx), install[0], install[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Env = append(os.Environ(), pkgRunEnv+"="+tok)
		cmd.Stdout, cmd.Stderr = logf, logf
		if err := cmd.Start(); err != nil {
			os.Remove(updateMarker)
			return fmt.Errorf("start installation: %w", err)
		}
		go func() { _ = cmd.Wait() }() // reaped, no zombie until the agent restarts
		a.event("installing agent %s", u.Version)
		return nil
	}
	args := append([]string{"--unit=limdm-agent-update-" + strconv.FormatInt(time.Now().Unix(), 10), "--collect", "--quiet",
		"--setenv=DEBIAN_FRONTEND=noninteractive", "--property=EnvironmentFile=" + pkgRunEnvPath}, install...)
	if out, err := sh("systemd-run", args...); err != nil {
		os.Remove(updateMarker)
		return fmt.Errorf("start installation: %s", lastLines(out, 2))
	}
	a.event("installing agent %s", u.Version)
	return nil
}

// localInstall is the command that installs a local package file with the
// family's package manager; dependencies come from the configured sources.
// The callers checked the file's SHA-256 against signed data, so apk and
// zypper may accept it unsigned. The version may be registered already (the
// watchdog's rollback restores only the binaries): apt, zypper and dnf then
// reinstall instead of doing nothing; pacman -U always does.
//
// pacman never falls back to a full system upgrade: that would upgrade the
// whole rolling release outside the update window and policy. A package that
// needs newer dependencies fails, is reported as an incomplete install and
// is offered again after the regular patch run synced the system.
func localInstall(family, pkg string) []string {
	switch family {
	case "debian":
		// wait for unattended-upgrades instead of failing at once on the dpkg lock
		// no Recommends: a new one would change system policy (PAM, firewall)
		// on every device outside the update window; the agent installs what
		// it needs itself (deps.go, installFor)
		return []string{"apt-get", "install", "--reinstall", "-y", "-q", "--no-install-recommends", "-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confold", "--allow-downgrades", pkg}
	case "arch":
		return []string{"pacman", "-U", "--noconfirm", pkg}
	case "alpine":
		return []string{"apk", "add", "--allow-untrusted", "--no-interactive", pkg}
	case "suse": // zypper refuses unsigned local rpms otherwise; no Recommends as with apt
		return []string{"zypper", "--non-interactive", "install", "--force", "--allow-unsigned-rpm", "--no-recommends", pkg}
	case "void":
		return []string{"sh", "-c", xbpsLocalInstall, "sh", pkg, xbpsPkgver(pkg)}
	}
	// dnf reinstall refuses a version that is not installed, install one
	// older than the installed (an artifact rolled back). No weak
	// dependencies, as with apt and zypper
	return []string{"sh", "-c", `o=--setopt=install_weak_deps=False; dnf reinstall -y -q $o "$1" || dnf install -y -q $o "$1" || dnf downgrade -y -q $o "$1"`, "sh", pkg}
}

func (a *Agent) downloadPackage(ctx context.Context, version, file, dst, wantHex string) error {
	err := a.downloadVerified(ctx, "/api/v1/agent-packages/"+url.PathEscape(version)+"/"+url.PathEscape(file), dst, wantHex, 200<<20)
	if err != nil && !strings.HasPrefix(err.Error(), "download ") {
		// the server tells download failures from failed installs by this prefix
		err = fmt.Errorf("download %s: %w", file, err)
	}
	return err
}

// downloadVerified fetches path from the server over mTLS into dst and
// keeps it only when its SHA-256 is wantHex. Large files take longer than
// the API client's 2 minute timeout: the download has 30 minutes unless
// ctx sets its own deadline. An interrupted download stays as dst.part and
// the next call resumes it with a Range request.
func (a *Agent) downloadVerified(ctx context.Context, path, dst, wantHex string, limit int64) error {
	file := filepath.Base(dst)
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
	}
	part := dst + ".part"
	var have int64
	if st, err := os.Stat(part); err == nil && st.Size() < limit {
		have = st.Size()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.Server+path, nil)
	if err != nil {
		return err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	// not the client's 2 minute total timeout: a large package on a slow
	// link takes longer; ctx bounds the download
	resp, err := (&http.Client{Transport: a.client.Transport}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent && have > 0 && strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", have)):
	case resp.StatusCode == http.StatusOK: // no range support (S3 store): from the start
		have = 0
	default:
		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable || resp.StatusCode == http.StatusPartialContent {
			_ = os.Remove(part) // start over next time
		}
		if err := busyOf("download "+file, resp); err != nil {
			return err
		}
		return fmt.Errorf("download %s: %s", file, resp.Status)
	}
	f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	// the part already there counts toward the checksum
	if err := f.Truncate(have); err != nil {
		f.Close()
		return err
	}
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return err
	}
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit-have)); err != nil {
		f.Close()
		return err // the part stays for the next attempt
	}
	if err := f.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantHex {
		_ = os.Remove(part)
		return releaseError{fmt.Errorf("%s: checksum mismatch", file)}
	}
	return os.Rename(part, dst)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// updateDownload is the agent update package downloading in the
// background: on a slow link it takes up to 30 minutes, and the check in
// cycle must keep running lock, lost mode and wipe commands meanwhile.
type updateDownload struct {
	mu      sync.Mutex
	running bool
	file    string
	err     error // the last finished download of file failed, reported once
}

// fetchUpdate reports whether dst holds the package with SHA-256 want. If
// not, it starts the download in the background (once) and returns false:
// the next call reports a failure, and the check in that a success starts
// installs the package. A partial download stays for the Range resume.
func (a *Agent) fetchUpdate(ctx context.Context, version, file, dst, want string) (bool, error) {
	if fileSHA256(dst) == want {
		return true, nil
	}
	a.upd.mu.Lock()
	defer a.upd.mu.Unlock()
	if a.upd.running {
		return false, nil
	}
	if err := a.upd.err; err != nil && a.upd.file == file {
		a.upd.err = nil
		return false, err
	}
	// packages of earlier updates: installed or failed, no longer needed
	// (no marker, so no install is running)
	dir := filepath.Dir(dst)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != file+".part" {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	a.upd.running, a.upd.file, a.upd.err = true, file, nil
	go func() {
		err := a.downloadPackage(ctx, version, file, dst, want)
		a.upd.mu.Lock()
		a.upd.running, a.upd.err = false, err
		a.upd.mu.Unlock()
		if err == nil {
			a.kickCheckin() // install now, not at the next interval
		}
	}()
	return false, nil
}

// fileSHA256 is the hex SHA-256 of a file, "" when it cannot be read.
func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
