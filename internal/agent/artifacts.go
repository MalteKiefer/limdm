package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Uploaded packages, scripts and files (https://docs.limdm.com/console/software/packages/). The agent
// downloads each over the mTLS agent API, keeps it only when its SHA-256
// matches the signed declaration, and installs it once per hash. Every
// kind runs as root (package scripts, the script itself, a file anywhere),
// so all of them need allow_scripts, the device's own opt in that the
// server cannot switch on.

const (
	artifactDir  = stateDir + "/artifacts"
	artifactDone = stateDir + "/artifacts-done.json"
)

// artifactFits says whether a kind installs on a family: a package kind
// only on its own family, an unknown kind nowhere.
func artifactFits(kind, family string) bool {
	switch kind {
	case "flatpak", "script", "file":
		return true
	case "xbps":
		return family == "void"
	case "deb":
		return family == "debian"
	case "pacman":
		return family == "arch"
	case "apk":
		return family == "alpine"
	case "rpm":
		return family == "fedora" || family == "suse"
	}
	return false
}

func artifactKey(a api.Artifact) string { return a.SHA256 + ":" + a.Path }

// artifactID names what an artifact installs, across uploads: the file
// path, else kind and name (vendor-vpn 1.0 and 2.0).
func artifactID(a api.Artifact) string {
	if a.Kind == "file" {
		return "file:" + a.Path
	}
	return a.Kind + ":" + a.Name
}

// artifactInstalled: installed once with this hash and still the upload
// applied under its ID, so a rollback to an earlier upload installs that
// one again. ids counts the declared artifacts per ID: two declared under
// one ID would replace each other every cycle, so each runs once.
func artifactInstalled(art api.Artifact, done map[string]time.Time, applied map[string]string, ids map[string]int) bool {
	if _, ok := done[artifactKey(art)]; !ok {
		return false
	}
	cur, ok := applied[artifactID(art)]
	return !ok || ids[artifactID(art)] > 1 || cur == art.SHA256
}

func (a *Agent) applyArtifacts(list []api.Artifact) error {
	if len(list) == 0 {
		return nil
	}
	if !a.cfg.AllowScripts {
		return errors.New("uploaded packages, scripts and files install only on devices enrolled with allow_scripts")
	}
	done := map[string]time.Time{}
	if b, err := os.ReadFile(artifactDone); err == nil {
		// unreadable: installing everything again would rerun one time scripts
		if err := json.Unmarshal(b, &done); err != nil {
			return fmt.Errorf("%s is corrupt, not installing (remove it to install every artifact again): %w", artifactDone, err)
		}
	}
	var errs []error
	fails := map[string]artifactFail{} // only those still declared
	ids := map[string]int{}
	shas := map[string]bool{}
	for _, art := range list {
		ids[artifactID(art)]++
		shas[art.SHA256] = true
	}
	// partial downloads of artifacts no longer declared
	parts, _ := filepath.Glob(filepath.Join(artifactDir, "*.part"))
	for _, p := range parts {
		if sha, _, _ := strings.Cut(filepath.Base(p), "."); !shas[sha] {
			_ = os.Remove(p)
		}
	}
	if a.state.ArtifactApplied == nil {
		a.state.ArtifactApplied = map[string]string{}
	}
	for _, art := range list {
		key := artifactKey(art)
		if artifactInstalled(art, done, a.state.ArtifactApplied, ids) {
			continue
		}
		if !artifactFits(art.Kind, a.host.family) {
			continue // a deb on an rpm system: the blueprint usually holds both
		}
		if pkgKind(art.Kind) && a.host.imageBased() {
			errs = append(errs, fmt.Errorf("%s: a %s package does not install on an image based system (ostree, transactional), use a Flatpak", art.Name, art.Kind))
			continue
		}
		f := a.state.ArtifactFails[key]
		if f.N > 0 {
			fails[key] = f
		}
		if wait, final := f.retry(art.Kind); final || time.Now().Before(wait) {
			errs = append(errs, fmt.Errorf("%s: failed %d times, next attempt %s: %s", art.Name, f.N, f.nextText(final, wait), f.Err))
			continue
		}
		if _, err := a.installArtifact(art, ""); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", art.Name, err))
			if !errors.Is(err, errPkgLocked) { // a held lock is no failed attempt
				// a refused package never fits: no further attempt
				fails[key] = artifactFail{N: f.N + 1, At: time.Now().UTC(), Err: truncate(err.Error(), 300), Final: errors.Is(err, errPreflight)}
			}
			continue
		}
		delete(fails, key)
		a.state.ArtifactApplied[artifactID(art)] = art.SHA256
		done[artifactKey(art)] = time.Now().UTC()
		b, _ := json.Marshal(done)
		_, err := writeIfChanged(artifactDone, string(b), 0o600) // atomic: a crash leaves the old or the new list
		errs = append(errs, err)
		a.event("installed uploaded %s %s (%s)", art.Kind, art.Name, art.SHA256[:12])
	}
	a.state.ArtifactFails = fails
	return errors.Join(errs...)
}

// artifactFail counts the failed attempts of one artifact: each downloads
// and runs it again, so they back off, and a script (whose side effects
// repeat) stops after artifactScriptTries.
type artifactFail struct {
	N     int       `json:"n"`
	At    time.Time `json:"at"`
	Err   string    `json:"err,omitempty"`
	Final bool      `json:"final,omitempty"` // refused before the install (errPreflight)
}

const artifactScriptTries = 3

// retry tells when the next attempt is due; final: none for a script that
// failed too often (a new upload, with a new hash, starts over).
func (f artifactFail) retry(kind string) (time.Time, bool) {
	if f.N == 0 {
		return time.Time{}, false
	}
	if f.Final || kind == "script" && f.N >= artifactScriptTries {
		return time.Time{}, true
	}
	wait := min(15*time.Minute<<min(f.N-1, 10), 24*time.Hour) // 15 min, 30 min, ... a day
	return f.At.Add(wait), false
}

func (f artifactFail) nextText(final bool, at time.Time) string {
	if final {
		return "only after a new upload"
	}
	return at.Local().Format(time.DateTime)
}

// pkgNameCheck refuses a package whose name is not the declared one
// (want "": any name).
func pkgNameCheck(m pkgMeta, want string) error {
	if want != "" && m.Name != want {
		return fmt.Errorf("%w: the package is named %s, the app declares %s", errPreflight, m.Name, want)
	}
	return nil
}

// pkgKind: an artifact kind the package manager installs.
func pkgKind(kind string) bool {
	return slices.Contains([]string{"deb", "rpm", "apk", "pacman", "xbps"}, kind)
}

// installArtifact downloads and installs an artifact; for a package it
// returns the package's metadata. pkgName, when set, is the name the
// package must have (an app's upload declares it for its removal).
// Download errors wrap errRetry.
func (a *Agent) installArtifact(art api.Artifact, pkgName string) (pkgMeta, error) {
	if err := art.Validate(); err != nil {
		return pkgMeta{}, err
	}
	// ponytail: one bounded attempt per cycle, the download resumes on the
	// next (applyArtifacts backs off); a background download if the cycle
	// must not wait at all
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := os.MkdirAll(artifactDir, 0o700); err != nil {
		return pkgMeta{}, err
	}
	file := filepath.Join(artifactDir, art.SHA256)
	switch art.Kind {
	case "deb":
		file += ".deb"
	case "rpm":
		file += ".rpm"
	case "apk":
		file += ".apk"
	case "pacman":
		file += ".pkg.tar"
	case "xbps":
		file += ".xbps"
	case "flatpak":
		file += ".flatpak"
	}
	if err := a.downloadVerified(ctx, "/api/v1/artifacts/"+art.SHA256, file, art.SHA256, art.Size); err != nil {
		return pkgMeta{}, fmt.Errorf("%w (%w)", err, errRetry)
	}
	defer os.Remove(file)
	var err error
	var m pkgMeta
	switch art.Kind {
	case "deb", "rpm", "apk", "pacman", "xbps": // preflight, install, self protection
		if pkgName != "" { // refused before anything installs
			if m, err = a.preflightPackage(art.Kind, file); err == nil {
				err = pkgNameCheck(m, pkgName)
			}
			if err != nil {
				return m, err
			}
		}
		m, err = a.installLocalPackage(art.Kind, file)
	case "flatpak": // --reinstall: a new upload of an installed app replaces it
		flatpakSysMu.Lock()
		_, err = run(30*time.Minute, "flatpak", "install", "--system", "--noninteractive", "--reinstall", "--bundle", file)
		flatpakSysMu.Unlock()
	case "script": // the interpreter its shebang names, like script commands
		head := make([]byte, 4096)
		var f *os.File
		if f, err = os.Open(file); err == nil {
			n, _ := f.Read(head)
			f.Close()
			argv := append(scriptInterpreter(string(head[:n])), file)
			_, err = runPkgRun(30*time.Minute, argv[0], argv[1:]...) // like IT's scripts: its installs pass the store lock
		}
	case "file":
		// like managed files: no symlink in the path (a user writable
		// directory could redirect the write), the declared mode despite the
		// service umask, parents created 0755
		// ponytail: read whole, the upload size limit bounds it
		var content []byte
		if content, err = os.ReadFile(file); err == nil {
			_, err = writeNoFollow(art.Path, content, os.FileMode(art.FileMode()), 0, 0)
		}
		// the new file has its directory's label, not the one policy names
		if err == nil && exists("/sys/fs/selinux/enforce") && hasCmd("restorecon") {
			_, _ = run(time.Minute, "restorecon", "-F", "--", art.Path)
		}
	default: // downloaded but never installed must not count as installed
		err = fmt.Errorf("this agent cannot install kind %s", art.Kind)
	}
	return m, err
}
