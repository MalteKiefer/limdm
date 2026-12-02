package agent

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/maltekiefer/limdm/internal/api"
)

// dnf5 (Fedora 41 and later) spreads its configuration: [main] comes from
// the drop-ins of /usr/share/dnf5/libdnf.conf.d and /etc/dnf/libdnf5.conf.d
// and then /etc/dnf/dnf.conf, repositories from every reposdir (Fedora 45
// ships its own in /usr/share/dnf5/repos.d), and the repos.override.d files
// (dnf config-manager setopt, GNOME Software) change them afterwards.
// dnf4 (RHEL 9 family) has only dnf.conf and the repository directories,
// so the same reading works there.

const (
	dnfOverrideDir     = "/etc/dnf/repos.override.d"
	dnfYumReposDir     = "/etc/yum.repos.d"
	dnfOverridePrefix  = "limdm-disabled-"
	dnfOverrideBackup  = "# limdm: no source file in " + dnfYumReposDir + ", an override in " + dnfOverrideDir + " switches it off\n"
	dnfDefaultReposdir = "/etc/yum.repos.d,/etc/yum/repos.d,/etc/distro.repos.d,/usr/share/dnf5/repos.d"
)

// dnfAlias: dnf5 knows gpgcheck as the old name of pkg_gpgcheck, the one
// set last wins.
var dnfAlias = map[string]string{"gpgcheck": "pkg_gpgcheck"}

// mergedDropIns lists the *ext files of dirs sorted by name, where a file
// of a later directory hides the one of the same name in an earlier one.
func mergedDropIns(ext string, dirs ...string) []string {
	byName := map[string]string{}
	for _, d := range dirs {
		files, _ := filepath.Glob(d + "/*" + ext)
		for _, f := range files {
			byName[filepath.Base(f)] = f
		}
	}
	out := make([]string, 0, len(byName))
	for _, n := range sortedKeys(byName) {
		out = append(out, byName[n])
	}
	return out
}

type iniSection struct {
	name string
	kv   map[string]string
}

// iniSections reads the sections of an ini file in order; keys are renamed
// through alias, the last value of a key wins.
func iniSections(content string, alias map[string]string) []iniSection {
	var out []iniSection
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			out = append(out, iniSection{name: strings.TrimSpace(strings.Trim(line, "[]")), kv: map[string]string{}})
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || len(out) == 0 || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if a, ok := alias[k]; ok {
			k = a
		}
		out[len(out)-1].kv[k] = strings.TrimSpace(v)
	}
	return out
}

// dnfMain is the merged [main] configuration of dnf.
func dnfMain() map[string]string {
	files := append(mergedDropIns(".conf", confRoot+"/usr/share/dnf5/libdnf.conf.d", confRoot+"/etc/dnf/libdnf5.conf.d"), confRoot+dnfConf)
	m := map[string]string{}
	for _, f := range files {
		for _, s := range iniSections(readFile(f), dnfAlias) {
			if s.name == "main" {
				for k, v := range s.kv {
					m[k] = v
				}
			}
		}
	}
	return m
}

// dnfReposdirs are the repository directories in the order dnf reads them.
func dnfReposdirs(m map[string]string) []string {
	v := m["reposdir"]
	if v == "" {
		v = dnfDefaultReposdir
	}
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
}

// dnfRepos lists the repositories as dnf loads them: the first definition
// of a repository ID wins, the overrides apply in file order, and gpgcheck
// and pkg_gpgcheck are the same option.
func dnfRepos() []api.Repo {
	m := dnfMain()
	// unset means off; Fedora's vendor drop-in sets pkg_gpgcheck=True
	def := rpmDefaults{repo: m["repo_gpgcheck"], pkg: m["pkg_gpgcheck"]}
	var overrides []iniSection
	for _, f := range mergedDropIns(".repo", confRoot+"/usr/share/dnf5/repos.override.d", confRoot+dnfOverrideDir) {
		overrides = append(overrides, iniSections(readFile(f), dnfAlias)...)
	}
	seen := map[string]bool{}
	var out []api.Repo
	for _, dir := range dnfReposdirs(m) {
		files, _ := filepath.Glob(confRoot + dir + "/*.repo")
		for _, f := range files {
			for _, s := range iniSections(readFile(f), dnfAlias) {
				if seen[s.name] {
					continue
				}
				seen[s.name] = true
				for _, o := range overrides {
					if ok, _ := path.Match(o.name, s.name); ok {
						for k, v := range o.kv {
							s.kv[k] = v
						}
					}
				}
				var b strings.Builder
				b.WriteString("[" + s.name + "]\n")
				for _, k := range sortedKeys(s.kv) {
					b.WriteString(k + "=" + s.kv[k] + "\n")
				}
				out = append(out, parseYumRepo(b.String(), strings.TrimPrefix(f, confRoot), def)...)
			}
		}
	}
	return out
}

// dnfVendorRepoFile is the file of a repository directory other than
// /etc/yum.repos.d named name, "" without one: such a file belongs to its
// package (fedora-repos), an override switches its repositories off.
func dnfVendorRepoFile(name string) string {
	for _, dir := range dnfReposdirs(dnfMain()) {
		if p := confRoot + dir + "/" + name; dir != dnfYumReposDir && exists(p) {
			return p
		}
	}
	return ""
}

// dnfOverridePath is the repos.override.d file that switches off the
// repositories of a vendor repository file; it sorts after the admin's
// numbered overrides, so it wins.
func dnfOverridePath(name string) string {
	return dnfOverrideDir + "/" + dnfOverridePrefix + name
}

// dnfOverrideSource is what disableRepoContent turns into the override for
// a vendor repository file: only its section headers, each gets enabled=0.
func dnfOverrideSource(repoFile string) string {
	var b strings.Builder
	for _, s := range iniSections(repoFile, nil) {
		b.WriteString("[" + s.name + "]\n")
	}
	return b.String()
}
