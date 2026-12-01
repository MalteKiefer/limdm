package agent

import (
	"path/filepath"
	"strings"
)

// confRoot prefixes the configuration paths read through vendorConf; tests
// point it at a temporary directory.
var confRoot = ""

// vendorConf lists the files of a UAPI.6 style configuration in the order
// libeconf and libzypp read them: /etc/<main>, or /usr/etc/<main> when the
// admin has none, then the *<ext> drop-ins of /usr/etc/<dir> and /etc/<dir>
// sorted by name, where an /etc drop-in hides the vendor one of the same
// name. Later files override earlier ones; main or dir may be empty.
func vendorConf(main, dir, ext string) []string {
	var out []string
	for _, p := range []string{"/etc/" + main, "/usr/etc/" + main} {
		if main != "" && exists(confRoot+p) {
			out = append(out, confRoot+p)
			break
		}
	}
	if dir == "" {
		return out
	}
	byName := map[string]string{}
	for _, d := range []string{"/usr/etc/" + dir, "/etc/" + dir} {
		files, _ := filepath.Glob(confRoot + d + "/*" + ext)
		for _, f := range files {
			byName[filepath.Base(f)] = f
		}
	}
	for _, n := range sortedKeys(byName) {
		out = append(out, byName[n])
	}
	return out
}

// loginDefsMerged is login.defs as shadow reads it (openSUSE keeps the
// vendor file in /usr/etc), the last value of a key wins, plus the files
// it came from.
func loginDefsMerged() (map[string]string, []string) {
	files := vendorConf("login.defs", "login.defs.d", ".defs")
	m := map[string]string{}
	for _, f := range files {
		for k, v := range loginDefs(readFile(f)) {
			m[k] = v
		}
	}
	return m, files
}

// rpmDefaults are the [main] signature settings a .repo section inherits,
// raw values with "" for unset.
type rpmDefaults struct {
	gpg, repo, pkg string
	zypp           bool // libzypp: repo_gpgcheck follows gpgcheck
}

func rpmOn(v string) bool {
	return truthy(v) || strings.EqualFold(strings.TrimSpace(v), "on")
}

// onOr is v as a switch, def when v is unset.
func onOr(v string, def bool) bool {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return rpmOn(v)
}

// effective resolves a repo's own gpgcheck, repo_gpgcheck and pkg_gpgcheck
// (dnf5, libzypp) against the defaults: whether packages are verified and
// whether the metadata is.
func (d rpmDefaults) effective(gpg, repo, pkg string) (pkgOn, metaOn bool) {
	g := onOr(gpg, onOr(d.gpg, false))
	return onOr(pkg, onOr(d.pkg, g)), onOr(repo, onOr(d.repo, d.zypp && g))
}

// dnfDefaults reads dnf.conf; gpgcheck is off when it is unset.
func dnfDefaults() rpmDefaults {
	c := readFile("/etc/dnf/dnf.conf")
	return rpmDefaults{gpg: iniKey(c, "gpgcheck"), repo: iniKey(c, "repo_gpgcheck"), pkg: iniKey(c, "pkg_gpgcheck")}
}

// zyppDefaults merges [main] of zypp.conf and its drop-ins as libzypp does;
// gpgcheck is on when nothing sets it.
func zyppDefaults() rpmDefaults {
	d := rpmDefaults{gpg: "1", zypp: true}
	for _, f := range vendorConf("zypp/zypp.conf", "zypp/zypp.conf.d", ".conf") {
		section := "main"
		for _, line := range strings.Split(readFile(f), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.TrimSpace(strings.Trim(line, "[]"))
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || section != "main" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			switch strings.TrimSpace(k) {
			case "gpgcheck":
				d.gpg = v
			case "repo_gpgcheck":
				d.repo = v
			case "pkg_gpgcheck":
				d.pkg = v
			}
		}
	}
	return d
}
