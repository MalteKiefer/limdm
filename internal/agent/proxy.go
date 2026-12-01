package agent

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"

	"github.com/maltekiefer/limdm/internal/api"
)

const (
	proxyProfile = "/etc/profile.d/limdm-proxy.sh"
	proxyEnvD    = "/etc/environment.d/60-limdm-proxy.conf"
	proxyUnit    = "/etc/systemd/system/limdm-agent.service.d/60-limdm-proxy.conf"
	proxyApt     = "/etc/apt/apt.conf.d/60limdm-proxy"
	proxyDnf5    = "/etc/dnf/libdnf5.conf.d/60-limdm-proxy.conf"
	dnfConf      = "/etc/dnf/dnf.conf"    // dnf4 (RHEL 9 family) has no drop in directory for [main]
	suseProxy    = "/etc/sysconfig/proxy" // SUSE: zypper, YaST and the login environment read it
)

// declaredProxy is the proxy the agent's own HTTP clients use. Nil until a
// proxy declaration was applied or removed in this process: then the
// environment of the unit (our drop in) decides, as read at start.
var declaredProxy atomic.Pointer[api.Proxy]

// agentProxy picks the proxy for the agent's requests. It is evaluated per
// request, so a new or removed declaration applies without a restart
// (http.ProxyFromEnvironment reads the environment only once).
func agentProxy(r *http.Request) (*url.URL, error) {
	return proxyFor(declaredProxy.Load())(r)
}

// proxyFor picks the proxy of p for a request; nil p: the environment.
func proxyFor(p *api.Proxy) func(*http.Request) (*url.URL, error) {
	if p == nil {
		return http.ProxyFromEnvironment
	}
	return func(r *http.Request) (*url.URL, error) { return declaredProxyURL(p, r) }
}

func declaredProxyURL(p *api.Proxy, r *http.Request) (*url.URL, error) {
	host := r.URL.Hostname()
	if host == "localhost" || noProxyMatch(host, p.NoProxy) {
		return nil, nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil, nil
	}
	u := p.HTTP
	if r.URL.Scheme == "https" {
		u = p.HTTPS
	}
	if u == "" {
		return nil, nil
	}
	return url.Parse(u)
}

// noProxyMatch reports whether host is excluded by a no_proxy list: "*",
// exact names, domain suffixes (".example.com" or "example.com"), addresses
// and CIDR ranges. Ports in entries are ignored.
func noProxyMatch(host, list string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	ip := net.ParseIP(h)
	for _, e := range strings.Split(strings.ToLower(list), ",") {
		e = strings.TrimSpace(e)
		switch e {
		case "":
			continue
		case "*":
			return true
		}
		if _, n, err := net.ParseCIDR(e); err == nil {
			if ip != nil && n.Contains(ip) {
				return true
			}
			continue
		}
		if eh, _, err := net.SplitHostPort(e); err == nil {
			e = eh
		}
		e = strings.Trim(strings.TrimPrefix(e, "*"), ".[]")
		if h == e || (ip == nil && strings.HasSuffix(h, "."+e)) {
			return true
		}
	}
	return false
}

// proxyVars are the variables a proxy declaration sets, lower and upper case.
func proxyVars(p *api.Proxy) map[string]string {
	m := map[string]string{}
	for k, v := range map[string]string{"http_proxy": p.HTTP, "https_proxy": p.HTTPS, "no_proxy": p.NoProxy} {
		if v != "" {
			m[k], m[strings.ToUpper(k)] = v, v
		}
	}
	return m
}

// applyProxy writes the proxy for login shells, user sessions, apt, dnf4 and
// dnf5, snapd, and the agent's own unit; it sets the variables in the
// agent's environment too, so every tool the agent runs inherits them right
// away (package transactions in systemd-run units get them from
// txUnitArgs). Removing the declaration cleans all up.
func (a *Agent) applyProxy(p *api.Proxy) error {
	var profile, envd, unit, apt, dnf, dnfProxy string
	vars := map[string]string{}
	if p != nil {
		vars = proxyVars(p)
		var b, e, u strings.Builder
		b.WriteString(managedHeader)
		e.WriteString(managedHeader)
		u.WriteString(managedHeader + "[Service]\n")
		for _, k := range sortedKeys(vars) {
			v := vars[k]
			fmt.Fprintf(&b, "export %s='%s'\n", k, strings.ReplaceAll(v, "'", `'\''`)) // single quotes: no shell expansion
			fmt.Fprintf(&e, "%s=%s\n", k, v)
			fmt.Fprintf(&u, "Environment=%s=%s\n", k, v) // values are allowlisted: no spaces, quotes or % specifiers
		}
		profile, envd, unit = b.String(), e.String(), u.String()
		if p.HTTP != "" || p.HTTPS != "" {
			apt = managedHeader
			if p.HTTP != "" {
				apt += fmt.Sprintf("Acquire::http::Proxy %q;\n", p.HTTP)
			}
			if p.HTTPS != "" {
				apt += fmt.Sprintf("Acquire::https::Proxy %q;\n", p.HTTPS)
			}
		}
		if dnfProxy = firstNonEmpty(p.HTTPS, p.HTTP); dnfProxy != "" {
			dnf = managedHeader + "[main]\nproxy=" + dnfProxy + "\n"
		}
	}
	_, e1 := writeOrRemove(proxyProfile, profile, 0o644)
	_, e2 := writeOrRemove(proxyEnvD, envd, 0o644)
	var e3 error
	switch a.host.family {
	case "debian":
		_, e3 = writeOrRemove(proxyApt, apt, 0o644)
	case "suse":
		if exists(suseProxy) {
			e3 = a.syncSUSEProxy(p)
		}
	case "fedora":
		_, e3 = writeOrRemove(proxyDnf5, dnf, 0o644)
		if exists(dnfConf) {
			prev, err := syncDNFProxy(dnfConf, dnfProxy, a.state.DNFProxy)
			if err == nil {
				a.state.DNFProxy = prev
			}
			e3 = errors.Join(e3, err)
		}
	}
	var e4 error
	unitRemoved := false
	if systemd() {
		changed, err := writeOrRemove(proxyUnit, unit, 0o644)
		e4, unitRemoved = err, changed && unit == ""
		if changed && err == nil {
			_, e4 = sh("systemctl", "daemon-reload") // the next start of the agent has the variables
		}
	}
	// the agent's own environment and HTTP clients, without a restart
	if p != nil || a.proxySet || unitRemoved {
		a.proxySet = p != nil
		for _, k := range []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
			if v, ok := vars[k]; ok {
				os.Setenv(k, v) //nolint:errcheck // valid names, cannot fail
			} else {
				os.Unsetenv(k) //nolint:errcheck // valid names, cannot fail
			}
		}
		q := api.Proxy{}
		if p != nil {
			q = *p
		}
		declaredProxy.Store(&q)
	}
	return errors.Join(e1, e2, e3, e4, applyProxyDconf(p), applySnapProxy(p))
}

// GNOME and the browsers that follow its system proxy (Chromium, Firefox
// with "use system proxy settings") read gsettings, not the environment.
var (
	proxyDconf      = "/etc/dconf/db/local.d/60-limdm-proxy"
	proxyDconfLocks = "/etc/dconf/db/local.d/locks/60-limdm-proxy"
)

// proxyDconfFiles renders the declaration as locked dconf defaults of
// org.gnome.system.proxy; empty strings remove them.
func proxyDconfFiles(p *api.Proxy) (settings, locks string) {
	if p == nil || p.HTTP == "" && p.HTTPS == "" {
		return "", ""
	}
	var b strings.Builder
	b.WriteString(managedHeader + "[system/proxy]\nmode='manual'\n")
	keys := []string{"/system/proxy/mode"}
	var hosts []string
	for _, h := range strings.Split(p.NoProxy, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, "'"+h+"'") // validated: no quotes
		}
	}
	if len(hosts) > 0 {
		b.WriteString("ignore-hosts=[" + strings.Join(hosts, ", ") + "]\n")
		keys = append(keys, "/system/proxy/ignore-hosts")
	}
	for _, s := range []struct{ name, url string }{{"http", p.HTTP}, {"https", p.HTTPS}} {
		u, err := url.Parse(s.url)
		if s.url == "" || err != nil || u.Hostname() == "" {
			continue
		}
		port := u.Port()
		if port == "" {
			port = map[bool]string{true: "443", false: "80"}[u.Scheme == "https"]
		}
		fmt.Fprintf(&b, "\n[system/proxy/%s]\nhost='%s'\nport=%s\n", s.name, u.Hostname(), port)
		keys = append(keys, "/system/proxy/"+s.name+"/host", "/system/proxy/"+s.name+"/port")
	}
	return b.String(), managedHeader + strings.Join(keys, "\n") + "\n"
}

// applyProxyDconf writes the GNOME proxy where dconf is in use; it never
// installs dconf for it.
func applyProxyDconf(p *api.Proxy) error {
	settings, locks := "", ""
	if hasCmd("dconf") {
		settings, locks = proxyDconfFiles(p)
	}
	c1, e1 := writeOrRemove(proxyDconf, settings, 0o644)
	c2, e2 := writeOrRemove(proxyDconfLocks, locks, 0o644)
	if err := errors.Join(e1, e2); err != nil || !c1 && !c2 || !hasCmd("dconf") {
		return err
	}
	return dconfUpdate(true, settings != "")
}

// sysconfigOwned remembers what LiMDM changed in a sysconfig file: the
// values found before (Orig) and the values it wrote (Wrote).
type sysconfigOwned struct {
	Orig  map[string]string `json:"orig"`
	Wrote map[string]string `json:"wrote"`
}

// syncSUSEProxy sets PROXY_ENABLED, HTTP_PROXY, HTTPS_PROXY and NO_PROXY in
// /etc/sysconfig/proxy (the file belongs to the distribution, so only these
// keys change). Without a declaration the values found before come back,
// for keys nobody changed since.
func (a *Agent) syncSUSEProxy(p *api.Proxy) error {
	b, err := os.ReadFile(suseProxy)
	if err != nil {
		return err
	}
	s, owned := syncSysconfig(string(b), suseProxyValues(p), a.state.SUSEProxy)
	if _, err := writeIfChanged(suseProxy, s, 0o644); err != nil {
		return err
	}
	a.state.SUSEProxy = owned
	return nil
}

// suseProxyValues are the /etc/sysconfig/proxy values of a declaration; nil
// without one.
func suseProxyValues(p *api.Proxy) map[string]string {
	if p == nil {
		return nil
	}
	enabled := "no"
	if p.HTTP != "" || p.HTTPS != "" {
		enabled = "yes"
	}
	return map[string]string{"PROXY_ENABLED": enabled, "HTTP_PROXY": p.HTTP, "HTTPS_PROXY": p.HTTPS, "NO_PROXY": p.NoProxy}
}

// syncSysconfig writes want as KEY="value" lines into a sysconfig file, or,
// with want nil, restores owned.Orig for keys that still hold owned.Wrote.
// Values are allowlisted by the declaration (no quotes, spaces or $).
func syncSysconfig(s string, want map[string]string, owned *sysconfigOwned) (string, *sysconfigOwned) {
	if want == nil {
		if owned == nil {
			return s, nil
		}
		for k, v := range owned.Orig {
			if cur, ok := sysconfigValue(s, k); !ok || cur == owned.Wrote[k] {
				s = setSysconfigValue(s, k, v)
			}
		}
		return s, nil
	}
	if owned == nil {
		owned = &sysconfigOwned{Orig: map[string]string{}}
		for k := range want {
			owned.Orig[k], _ = sysconfigValue(s, k)
		}
	}
	for _, k := range sortedKeys(want) {
		s = setSysconfigValue(s, k, want[k])
	}
	owned.Wrote = want
	return s, owned
}

func sysconfigValue(s, key string) (string, bool) {
	for _, l := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), key+"="); ok {
			return strings.Trim(v, `"'`), true
		}
	}
	return "", false
}

func setSysconfigValue(s, key, value string) string {
	line := key + `="` + value + `"`
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), key+"=") {
			lines[i] = line
			return strings.Join(lines, "\n") + "\n"
		}
	}
	return strings.Join(append(lines, line), "\n") + "\n"
}

// syncDNFProxy sets proxy in the [main] section of dnf.conf, or removes it
// when want is empty and the value is still the one LiMDM wrote (prev). It
// returns the value LiMDM now owns.
func syncDNFProxy(path, want, prev string) (string, error) {
	const section, key = "main", "proxy"
	b, err := os.ReadFile(path)
	if err != nil {
		return prev, err
	}
	s := string(b)
	cur := iniValue(s, section, key)
	switch {
	case want != "" && cur != want:
		s = setINIValue(s, section, key, want)
	case want == "" && prev != "" && cur == prev:
		s = removeINIKey(s, section, key)
	default:
		return want, nil // already right, or changed by hand and not ours any more
	}
	_, err = writeIfChanged(path, s, 0o644)
	return want, err
}

// removeINIKey drops key from section.
func removeINIKey(s, section, key string) string {
	var out []string
	cur := ""
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			cur = t[1 : len(t)-1]
		} else if k, _, ok := strings.Cut(t, "="); ok && cur == section && strings.TrimSpace(k) == key {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}
