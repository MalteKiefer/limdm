package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Flatpak exists in two kinds of installations: the system one and one per
// user (~/.local/share/flatpak). User installations are read and changed by
// running flatpak as that user.

// flatpakUsers are the regular accounts with a user installation, or with a
// home if all is set (to add remotes for everyone). A home root may not
// enter (NFS with root_squash) counts as one with an installation: flatpak
// runs as the user there, so its apps still get updates and the filters.
func flatpakUsers(accts []api.Account, all bool) []api.Account {
	var res []api.Account
	for _, a := range accts {
		if a.System || a.UID < 1000 || !userRe.MatchString(a.Name) || !filepath.IsAbs(a.Home) {
			continue
		}
		if st, err := os.Stat(a.Home); err != nil || !st.IsDir() {
			continue
		}
		if !all {
			if _, err := os.Stat(filepath.Join(a.Home, ".local/share/flatpak")); err != nil && !errors.Is(err, fs.ErrPermission) {
				continue
			}
		}
		res = append(res, a)
	}
	return res
}

// flatpakCmd runs flatpak for the system installation (user nil) or as a
// user. A user's flatpak runs with the user's uid and gid set directly:
// runuser would open a PAM session and log two journal lines each call,
// every inventory cycle. Tests replace it.
var flatpakCmd = runFlatpak

// flatpakRead bounds a flatpak query (list, remotes): a user can stop
// their own flatpak (SIGSTOP) or a hung NFS home can, and the check in
// must not wait minutes for it.
const flatpakRead = 20 * time.Second

func runFlatpak(user *api.Account, timeout time.Duration, args ...string) (string, error) {
	if user == nil {
		return run(timeout, "flatpak", append([]string{"--system"}, args...)...)
	}
	env, dropped := userFlatpakEnv(user)
	var out string
	var err error
	if user.UID > 0 && user.GID > 0 && user.UID <= math.MaxInt32 && user.GID <= math.MaxInt32 {
		cred := &syscall.Credential{Uid: uint32(user.UID), Gid: uint32(user.GID)}
		out, err = runAs(cred, env, timeout, "flatpak", append([]string{"--user"}, args...)...)
	} else {
		out, err = runuserFallback(timeout, user.Name, strconv.Itoa(user.UID), env, "flatpak", append([]string{"--user"}, args...)...)
	}
	return out, proxyDropped(err, dropped)
}

// userFlatpakEnv is the environment of a user's flatpak. FLATPAK_USER_DIR
// pins the user installation to ~/.local/share/flatpak, where the agent
// looks for it, whatever XDG_DATA_HOME the session sets. dropped: the
// agent's proxy has credentials and is not passed on.
func userFlatpakEnv(user *api.Account) (env []string, dropped bool) {
	proxy, dropped := userProxyEnv()
	env = append([]string{"HOME=" + user.Home, "USER=" + user.Name, "LOGNAME=" + user.Name,
		"XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(user.UID), "FLATPAK_USER_DIR=" + filepath.Join(user.Home, ".local/share/flatpak")}, proxy...)
	return env, dropped
}

// proxyDropped names the cause of a failed user run when the proxy was
// held back: otherwise it reads as a plain network failure.
func proxyDropped(err error, dropped bool) error {
	if err == nil || !dropped {
		return err
	}
	return fmt.Errorf("%w (the agent's proxy has credentials, which are not passed to programs run as a user: use a proxy without credentials for Flatpak)", err)
}

// userProxyEnv is the agent's proxy for a user's flatpak, only without
// credentials in it: the user could read them from the process. dropped
// reports a proxy with credentials, of which none is passed.
func userProxyEnv() (env []string, dropped bool) {
	for _, k := range []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		v := os.Getenv(k)
		if v == "" {
			continue
		}
		if u, err := url.Parse(v); !strings.HasPrefix(strings.ToLower(k), "no_") && (err != nil || u.User != nil || strings.Contains(v, "@")) {
			return nil, true // one proxy with credentials: none at all, the install fails and says so
		}
		env = append(env, k+"="+v)
	}
	return env, false
}

func flatpakInventory(accts []api.Account) ([]api.FlatpakApp, []api.FlatpakRemoteInfo) {
	if !hasCmd("flatpak") {
		return nil, nil
	}
	var apps []api.FlatpakApp
	var remotes []api.FlatpakRemoteInfo
	collect := func(user *api.Account, installation string) {
		if out, err := flatpakCmd(user, flatpakRead, "list", "--app", "--columns=application,name,version,branch,origin"); err == nil {
			apps = append(apps, parseFlatpakApps(out, installation)...)
		}
		if out, err := flatpakCmd(user, flatpakRead, "remotes", "--show-disabled", "--columns=name,url,title,options"); err == nil {
			remotes = append(remotes, parseFlatpakRemotes(out, installation)...)
		}
	}
	collect(nil, "system")
	for _, u := range flatpakUsers(accts, false) {
		collect(&u, u.Name)
	}
	return apps, remotes
}

func flatpakColumns(line string, n int) []string {
	f := strings.Split(line, "\t")
	for len(f) < n {
		f = append(f, "")
	}
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	return f
}

func parseFlatpakApps(out, installation string) []api.FlatpakApp {
	var res []api.FlatpakApp
	for _, l := range strings.Split(out, "\n") {
		f := flatpakColumns(l, 5)
		if f[0] == "" || f[0] == "Application ID" {
			continue
		}
		res = append(res, api.FlatpakApp{ID: f[0], Name: f[1], Version: f[2], Branch: f[3], Origin: f[4], Installation: installation})
	}
	return res
}

func parseFlatpakRemotes(out, installation string) []api.FlatpakRemoteInfo {
	var res []api.FlatpakRemoteInfo
	for _, l := range strings.Split(out, "\n") {
		f := flatpakColumns(l, 4)
		if f[0] == "" || f[0] == "Name" {
			continue
		}
		res = append(res, api.FlatpakRemoteInfo{Name: f[0], URL: f[1], Title: f[2], Installation: installation,
			Disabled: strings.Contains(","+f[3]+",", ",disabled,")})
	}
	return res
}

// remoteURLChanged: a remote's repository URL differs from the wanted one.
// ponytail: a .flatpakrepo URL is not compared, the remote keeps the URL
// from the file it was added with; compare the file's Url= when it matters.
func remoteURLChanged(cur, want string) bool {
	return !strings.HasSuffix(want, ".flatpakrepo") && strings.TrimSuffix(cur, "/") != strings.TrimSuffix(want, "/")
}

// applyRemote adds or updates a remote in one installation.
func applyRemote(user *api.Account, r api.FlatpakRemote, existing []api.FlatpakRemoteInfo) error {
	var cur *api.FlatpakRemoteInfo
	for i := range existing {
		if existing[i].Name == r.Name {
			cur = &existing[i]
		}
	}
	if cur != nil && remoteKeyless(user, r.Name) { // left by a failed add: unusable, add it again
		if _, err := flatpakCmd(user, time.Minute, "remote-delete", "--force", r.Name); err != nil {
			return err
		}
		cur = nil
	}
	if cur == nil {
		if _, err := flatpakCmd(user, 5*time.Minute, "remote-add", "--if-not-exists", r.Name, r.URL); err != nil {
			// flatpak keeps a remote whose key check failed: unusable, it breaks
			// remote-ls for every remote and would hide the failure next time
			_, _ = flatpakCmd(user, time.Minute, "remote-delete", "--force", r.Name)
			return fmt.Errorf("%w%s", err, keylessHint(r.URL))
		}
		if remoteKeyless(user, r.Name) { // added without fetching its key (no network): just as unusable
			_, _ = flatpakCmd(user, time.Minute, "remote-delete", "--force", r.Name)
			return fmt.Errorf("the remote was added without a signing key, it could not verify anything%s", keylessHint(r.URL))
		}
	} else if remoteURLChanged(cur.URL, r.URL) {
		if _, err := flatpakCmd(user, time.Minute, "remote-modify", "--url="+r.URL, r.Name); err != nil {
			return err
		}
	}
	if cur == nil || cur.Disabled != r.Disabled {
		flag := "--enable"
		if r.Disabled {
			flag = "--disable"
		}
		if _, err := flatpakCmd(user, time.Minute, "remote-modify", flag, r.Name); err != nil {
			return err
		}
	}
	return nil
}
