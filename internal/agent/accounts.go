package agent

import (
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// adminGroups grant root via sudo on Debian, Ubuntu (sudo, admin) and Fedora (wheel).
var adminGroups = []string{"sudo", "wheel", "admin"}

// repos reads apt sources (one line .list and deb822 .sources), zypper
// .repo files or the repositories dnf loads (dnfRepos).
func (h *host) repos() []api.Repo {
	if h.family == "debian" {
		var out []api.Repo
		files, _ := filepath.Glob("/etc/apt/sources.list.d/*.list")
		files = append([]string{"/etc/apt/sources.list"}, files...)
		for _, f := range files {
			out = append(out, parseAptList(readFile(f), f)...)
		}
		files, _ = filepath.Glob("/etc/apt/sources.list.d/*.sources")
		for _, f := range files {
			out = append(out, parseDeb822(readFile(f), f)...)
		}
		return out
	}
	if h.family == "arch" {
		return pacmanRepos()
	}
	if h.family == "void" {
		return xbpsRepos()
	}
	if h.family == "fedora" {
		return dnfRepos()
	}
	_, dir := h.repoDirs()
	files, _ := filepath.Glob(dir + "/*.repo")
	def := zyppDefaults()
	var out []api.Repo
	for _, f := range files {
		out = append(out, parseYumRepo(readFile(f), f, def)...)
	}
	return out
}

func parseAptList(content, file string) []api.Repo {
	var out []api.Repo
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		enabled := true
		if l, ok := strings.CutPrefix(line, disabledLine); ok { // switched off by LiMDM
			line, enabled = l, false
		}
		if !strings.HasPrefix(line, "deb ") {
			continue // comments, deb-src
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "deb"))
		signed, trusted, keyFile := false, false, ""
		if strings.HasPrefix(rest, "[") {
			end := strings.Index(rest, "]")
			if end < 0 {
				continue
			}
			signed = strings.Contains(rest[:end], "signed-by=")
			for _, o := range strings.Fields(rest[1:end]) {
				if v, ok := strings.CutPrefix(o, "signed-by="); ok && strings.HasPrefix(v, "/") {
					keyFile = v
				}
				if k, v, ok := strings.Cut(o, "="); ok && slices.Contains(aptUnverifiedOptions, k) && truthy(v) {
					trusted = true
				}
			}
			rest = strings.TrimSpace(rest[end+1:])
		}
		f := strings.Fields(rest)
		if len(f) < 2 {
			continue
		}
		out = append(out, api.Repo{Type: "deb", Name: filepath.Base(file), URL: f[0], Suites: f[1], Components: strings.Join(f[2:], " "),
			Enabled: enabled, Signed: signed, Check: aptCheck(signed, trusted), KeyFile: keyFile, File: file})
	}
	return out
}

// parseDeb822 handles stanzas separated by blank lines.
func parseDeb822(content, file string) []api.Repo {
	var out []api.Repo
	for _, stanza := range strings.Split(strings.ReplaceAll(content, "\r", ""), "\n\n") {
		kv := map[string]string{}
		for _, line := range strings.Split(stanza, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if k, v, ok := strings.Cut(line, ":"); ok && !strings.HasPrefix(line, " ") {
				kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
		if !strings.Contains(" "+kv["types"]+" ", " deb ") || kv["uris"] == "" {
			continue
		}
		out = append(out, api.Repo{Type: "deb", Name: filepath.Base(file), URL: kv["uris"],
			Suites: kv["suites"], Components: kv["components"], Enabled: !strings.EqualFold(kv["enabled"], "no"),
			Signed: kv["signed-by"] != "", Check: aptCheck(kv["signed-by"] != "", slices.ContainsFunc(aptUnverifiedOptions, func(o string) bool { return truthy(kv[o]) })),
			KeyFile: keyPath(kv["signed-by"]), File: file})
	}
	return out
}

// parseYumRepo reads a .repo file; def holds the [main] signature settings
// a repo inherits when it leaves them out.
func parseYumRepo(content, file string, def rpmDefaults) []api.Repo {
	var out []api.Repo
	var cur *api.Repo
	var gpg, repoGpg, pkgGpg string
	flush := func() {
		if cur != nil {
			pkg, meta := def.effective(gpg, repoGpg, pkgGpg)
			cur.Signed = pkg
			switch {
			case pkg:
				cur.Check = "global" // rpm keys are always global
			case meta:
				cur.Check = "metadata"
			default:
				cur.Check = "none"
			}
			out = append(out, *cur)
		}
		gpg, repoGpg, pkgGpg = "", "", ""
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			cur = &api.Repo{Type: "rpm", Name: strings.Trim(line, "[]"), Enabled: true, File: file}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || cur == nil {
			continue
		}
		switch strings.TrimSpace(k) {
		case "baseurl", "metalink", "mirrorlist":
			if cur.URL == "" {
				cur.URL = strings.TrimSpace(v)
			}
		case "enabled":
			cur.Enabled = strings.TrimSpace(v) != "0"
		case "gpgkey":
			if f := strings.Fields(v); len(f) > 0 {
				if p, ok := strings.CutPrefix(f[0], "file://"); ok {
					cur.KeyFile = p
				}
			}
		case "gpgcheck":
			gpg = v
		case "repo_gpgcheck":
			repoGpg = v
		case "pkg_gpgcheck":
			pkgGpg = v
		}
	}
	flush()
	return out
}

// pacmanRepos lists the repositories of pacman.conf as pacman-conf
// resolves them: includes followed, SigLevel merged with the global one.
func pacmanRepos() []api.Repo {
	names, err := run(30*time.Second, "pacman-conf", "--repo-list")
	if err != nil {
		return nil
	}
	global, _ := run(30*time.Second, "pacman-conf", "SigLevel") // what repositories without their own inherit
	var out []api.Repo
	for _, name := range strings.Fields(names) {
		conf, err := run(30*time.Second, "pacman-conf", "-r", name)
		if err == nil {
			out = append(out, parsePacmanRepo(name, conf, global))
		}
	}
	return out
}

// parsePacmanRepo reads pacman-conf -r: "Server = url" and one
// "SigLevel = flag" line per flag the repository sets itself; what it
// leaves out comes from the global SigLevel (pacman-conf SigLevel, one
// flag per line). Packages are verified only with Required and without
// TrustAll: Optional takes unsigned packages, Never checks none, TrustAll
// accepts keys of marginal and unknown trust.
func parsePacmanRepo(name, conf, global string) api.Repo {
	r := api.Repo{Type: "pacman", Name: name, Enabled: true, File: pacmanConf, Check: "none"}
	var flags []string
	for _, line := range strings.Split(conf, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case k == "Server" && r.URL == "":
			r.URL = v
		case k == "SigLevel":
			flags = append(flags, strings.Fields(v)...)
		}
	}
	level, trust := pacmanPkgSig(flags)
	gLevel, gTrust := pacmanPkgSig(strings.Fields(global))
	if level == "" {
		level = gLevel
	}
	if trust == "" {
		trust = gTrust
	}
	if level == "Required" && trust != "TrustAll" {
		r.Check, r.Signed = "global", true
	}
	return r
}

// pacmanPkgSig is the package signature level (Required, Optional, Never)
// and trust (TrustedOnly, TrustAll) of SigLevel flags; a later flag wins,
// Database flags do not count.
func pacmanPkgSig(flags []string) (level, trust string) {
	for _, f := range flags {
		switch f = strings.TrimPrefix(f, "Package"); f {
		case "Required", "Optional", "Never":
			level = f
		case "TrustedOnly", "TrustAll":
			trust = f
		}
	}
	return level, trust
}

// aptUnverifiedOptions are the source options (one line and deb822, case
// insensitive there) that let apt install packages without a valid
// signature.
var aptUnverifiedOptions = []string{"trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure"}

// aptUnverifiedConfig lists the apt-config dump settings that turn off
// signature enforcement for every source.
func aptUnverifiedConfig(dump string) []string {
	keys := []string{"APT::Get::AllowUnauthenticated", "Acquire::AllowInsecureRepositories",
		"Acquire::AllowDowngradeToInsecureRepositories", "Acquire::AllowWeakRepositories"}
	var bad []string
	for _, l := range strings.Split(dump, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `";`)
		for _, want := range keys {
			if strings.EqualFold(k, want) && aptTrue(v) && !slices.Contains(bad, want) {
				bad = append(bad, want)
			}
		}
	}
	return bad
}

// aptTrue follows apt's boolean parsing.
func aptTrue(v string) bool {
	switch strings.ToLower(v) {
	case "1", "yes", "true", "with", "on", "enable":
		return true
	}
	return false
}

func aptCheck(signedBy, trusted bool) string {
	switch {
	case trusted:
		return "none"
	case signedBy:
		return "pinned"
	}
	return "global"
}

// iniKey is the value of key in a simple INI file (first occurrence).
func iniKey(content, key string) string {
	for _, line := range strings.Split(content, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			return v
		}
	}
	return ""
}

// keyPath returns a Signed-By value when it names a file (it may also be an inline key).
func keyPath(v string) string {
	if strings.HasPrefix(v, "/") && !strings.ContainsAny(v, " \n") {
		return v
	}
	return ""
}
