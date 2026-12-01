package agent

import (
	"os"

	"github.com/maltekiefer/limdm/internal/api"
)

// snapProxyMark records the snapd proxy LiMDM set, so removing the
// declaration unsets only what LiMDM set; a variable for tests.
var snapProxyMark = stateDir + "/snap-proxy"

// snapProxyArgs are the `snap` arguments that bring snapd (store access of
// snap refresh, which reads neither profile.d nor environment.d) to the
// declaration, and the marker content they leave; nil when nothing is to do.
func snapProxyArgs(p *api.Proxy, mark string) ([]string, string) {
	want := ""
	if p != nil && (p.HTTP != "" || p.HTTPS != "") {
		want = "http=" + p.HTTP + "\nhttps=" + p.HTTPS + "\n"
	}
	if want == mark {
		return nil, want
	}
	if want == "" {
		return []string{"unset", "system", "proxy.http", "proxy.https"}, ""
	}
	args := []string{"set", "system"}
	for _, kv := range [][2]string{{"proxy.http", p.HTTP}, {"proxy.https", p.HTTPS}} {
		if kv[1] != "" {
			args = append(args, kv[0]+"="+kv[1])
		} else {
			args = append(args, kv[0]+"!") // "key!" unsets in snap set
		}
	}
	return args, want
}

// applySnapProxy sets snapd's system proxy while a proxy is declared.
func applySnapProxy(p *api.Proxy) error {
	if !hasCmd("snap") {
		return nil
	}
	args, want := snapProxyArgs(p, readFile(snapProxyMark))
	if args == nil {
		return nil
	}
	if _, err := sh("snap", args...); err != nil {
		return err
	}
	if want == "" {
		return os.Remove(snapProxyMark)
	}
	_, err := writeIfChanged(snapProxyMark, want, 0o600)
	return err
}
