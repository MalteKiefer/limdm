package agent

import (
	"errors"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A screen locker running as the user hands the flow to the agent and
// unlocks only on a confirmation newer than its request.
func TestPAMAuthViaAgent(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	defer func(f func(DesktopRequest) (DesktopResponse, error), p time.Duration) { desktopCall, pamPoll = f, p }(desktopCall, pamPoll)
	pamPoll = time.Millisecond
	fresh, stale := time.Now(), time.Now().Add(-time.Hour)
	for _, c := range []struct {
		name  string
		start DesktopResponse
		poll  DesktopResponse
		err   error
		want  int
	}{
		{"confirmed", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true, URI: "u", Code: "c"}}, DesktopResponse{OK: true, SSO: &SSOStatus{Confirmed: &fresh}}, nil, 0},
		{"old confirmation", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true}}, DesktopResponse{OK: true, SSO: &SSOStatus{Confirmed: &stale}}, nil, 1},
		{"failed", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true}}, DesktopResponse{OK: true, SSO: &SSOStatus{Error: "not confirmed", Confirmed: &fresh}}, nil, 1},
		{"no flow needed", DesktopResponse{OK: true}, DesktopResponse{}, nil, 1},
		{"refused", DesktopResponse{Error: offlineText, SSO: &SSOStatus{}}, DesktopResponse{}, nil, 1},
		{"agent down", DesktopResponse{}, DesktopResponse{}, errors.New("no socket"), 1},
		// a flow started elsewhere (tray, another process) confirmed: not ours
		{"other flow", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true, Flow: "a"}}, DesktopResponse{OK: true, SSO: &SSOStatus{Confirmed: &fresh, Flow: "b"}}, nil, 1},
		{"own flow", DesktopResponse{OK: true, SSO: &SSOStatus{Managed: true, Running: true, Flow: "a"}}, DesktopResponse{OK: true, SSO: &SSOStatus{Confirmed: &fresh, Flow: "a"}}, nil, 0},
	} {
		desktopCall = func(req DesktopRequest) (DesktopResponse, error) {
			if req.Op == "pam-auth" {
				return c.start, c.err
			}
			return c.poll, nil
		}
		if got := pamAuthViaAgent("en", me.Username, "pw"); got != c.want {
			t.Errorf("%s: %d", c.name, got)
		}
	}
	if pamAuthViaAgent("en", me.Username+"x", "pw") != 1 {
		t.Error("another user unlocked")
	}
}

// A screen locker's flow binds its password and its unlock: nobody joins
// it, and a locker never joins a flow started elsewhere.
func TestSSOFlowTaken(t *testing.T) {
	var none *ssoFlow
	tray, lock, done := &ssoFlow{running: true}, &ssoFlow{running: true, pam: true}, &ssoFlow{pam: true}
	for _, c := range []struct {
		name string
		f    *ssoFlow
		pam  bool
		want bool
	}{
		{"no flow, locker", none, true, false},
		{"tray joins tray", tray, false, false},
		{"locker joins tray", tray, true, true},
		{"tray joins locker", lock, false, true},
		{"locker joins locker", lock, true, true},
		{"finished", done, true, false},
	} {
		if c.f.taken(c.pam) != c.want {
			t.Errorf("%s: want %v", c.name, c.want)
		}
	}
}

// The tray offers the confirmation when it helps: always in session mode
// without one, never in login mode without a local password.
func TestSSOStatusDue(t *testing.T) {
	now := time.Now()
	session := pamPolicy{}
	session.Mode, session.LocalPassword, session.ReverifyHours, session.GraceHours = "session", true, 8, 4
	login := pamPolicy{}
	login.Mode, login.ReverifyHours = "login", 8
	loginPW := login
	loginPW.LocalPassword = true
	for _, c := range []struct {
		name      string
		p         pamPolicy
		age       time.Duration
		confirmed bool
		want      bool
	}{
		{"session never confirmed", session, 0, false, true},
		{"session fresh", session, time.Hour, true, false},
		{"session overdue", session, 9 * time.Hour, true, true},
		{"login pure SSO", login, time.Hour, true, false},
		{"login pure SSO never", login, 0, false, false},
		{"login local password fresh", loginPW, time.Hour, true, false},
		{"login local password overdue", loginPW, 9 * time.Hour, true, true},
		{"login local password never", loginPW, 0, false, true},
	} {
		if got := ssoStatusDue(c.p, now.Add(-c.age), c.confirmed, false, now); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestShadowExpired(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	today := now.Unix() / 86400
	entry := func(exp string) []string { return []string{"carol", "!$6$x", "20000", "0", "99999", "7", "", exp, ""} }
	for exp, want := range map[string]bool{
		"": false, "1": true, "0": true, "-1": false, "junk": false,
		strconv.FormatInt(today, 10): true, strconv.FormatInt(today+1, 10): false,
	} {
		if shadowExpired(entry(exp), now) != want {
			t.Errorf("expiry %q: want %v", exp, want)
		}
	}
	if shadowExpired([]string{"carol", "x"}, now) {
		t.Error("short entry")
	}
}

// Removal takes only the hook out and keeps later edits of the stack.
func TestWithoutPAMLine(t *testing.T) {
	stack := "auth required pam_env.so\nauth sufficient " + pamLine("/usr/bin/limdm-agent") + "\nauth required pam_pwquality.so\nauth sufficient pam_unix.so"
	got := withoutPAMLine(stack)
	if strings.Contains(got, "pam_exec") || !strings.Contains(got, "pam_pwquality") || strings.Count(got, "\n") != 2 {
		t.Errorf("got %q", got)
	}
}

// Identity provider answers become one short line: no forged event lines.
func TestOneLine(t *testing.T) {
	got := oneLine("oauth2: cannot fetch token: 403\nResponse: <html>\r\n2026-12-01T10:00:00Z login ok user=alice\n" + strings.Repeat("x", 1000))
	if strings.ContainsAny(got, "\r\n") || len(got) > 300 {
		t.Errorf("got %q", got)
	}
}

// Refusals that mean only SSO may let the user in lock the password
// before pam_unix decides; a foreign nologin text does not.
func TestSSORequired(t *testing.T) {
	if !ssoRequired("", true) || !ssoRequired(pwRuleKey, false) || !ssoRequired(offlineText, false) {
		t.Error("SSO required but not locked")
	}
	if !deviceLocked() && ssoRequired("Maintenance until 10:00", false) {
		t.Error("a foreign nologin text locks")
	}
}

// pam_exec gives the hook no PATH: it sets its own before anything runs.
func TestPAMAuthSetsPath(t *testing.T) {
	t.Setenv("PATH", "")
	t.Setenv("PAM_TYPE", "account")
	PAMAuth()
	if !strings.Contains(os.Getenv("PATH"), "/usr/sbin") {
		t.Errorf("PATH %q", os.Getenv("PATH"))
	}
}

// Only https verification URIs and codes without control characters reach
// xdg-open and the terminal.
func TestCheckVerification(t *testing.T) {
	if err := checkVerification("https://www.google.com/device?code=ABCD", "ABCD-EFGH"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"file:///home/jdoe/x.desktop", "ABCD"}, {"smb://host/share", "ABCD"}, {"https:///path", "ABCD"},
		{"https://idp.example/\x1b]0;x\x07", "ABCD"}, {"https://idp.example/device", "AB\x1b[2J"}, {"https://idp.example/device", ""}} {
		if checkVerification(c[0], c[1]) == nil {
			t.Errorf("accepted %q %q", c[0], c[1])
		}
	}
	if got := printable("device authorization: \x1b[31mbad\r\n"); got != "device authorization: [31mbad" {
		t.Errorf("printable: %q", got)
	}
}

// A user removed from the desktop user list stays locked against the
// helpdesk: its unlock is refused before any account command runs.
func TestRemovedUserUnlockNeedsAdmin(t *testing.T) {
	a := &Agent{}
	a.state.DirRemoved = map[string]bool{"jdoe": true}
	if _, err := a.userCommand("user_unlock", `{"username":"jdoe","no_admin":true}`); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Fatalf("helpdesk unlock: %v", err)
	}
}

// sweep#1: offline means three missed check ins, at least 30 minutes, so a
// long check in interval does not read as offline before every check in.
func TestOfflineAfter(t *testing.T) {
	for _, c := range []struct {
		secs int
		want time.Duration
	}{
		{0, 30 * time.Minute},
		{300, 30 * time.Minute},
		{1700, 85 * time.Minute},
		{3600, 3 * time.Hour},
		{86400, 72 * time.Hour},
	} {
		if got := offlineAfter(c.secs); got != c.want {
			t.Errorf("offlineAfter(%d) = %v, want %v", c.secs, got, c.want)
		}
	}
}

// sweep#2: with the login switched off, people dropped from the signed list
// and earlier failed removals are still locked; only listed people who are
// neither locked by IT nor removed get their password back.
func TestRemovalsAndUnlockOnDisable(t *testing.T) {
	for _, c := range []struct {
		name         string
		prev, cur    map[string]string
		pending      map[string]bool
		wantRemovals []string
	}{
		{"nothing changed", map[string]string{"bob": "b@x"}, map[string]string{"bob": "b@x"}, nil, nil},
		{"dropped", map[string]string{"alice": "a@x", "bob": "b@x"}, map[string]string{"bob": "b@x"}, nil, []string{"alice"}},
		{"failed lock retried", map[string]string{}, map[string]string{}, map[string]bool{"carol": true}, []string{"carol"}},
		{"pending and dropped once", map[string]string{"alice": "a@x"}, map[string]string{}, map[string]bool{"alice": true}, []string{"alice"}},
		{"back in the list", map[string]string{}, map[string]string{"dave": "d@x"}, map[string]bool{"dave": true}, []string{"dave"}},
	} {
		if got := removals(c.prev, c.cur, c.pending); !slices.Equal(got, c.wantRemovals) {
			t.Errorf("%s: removals = %v, want %v", c.name, got, c.wantRemovals)
		}
	}
	st := &State{UserLocked: map[string]bool{"itlocked": true}, DirRemoved: map[string]bool{"gone": true},
		RemovePending: map[string]bool{"pending": true}}
	users := map[string]string{"bob": "", "itlocked": "", "gone": "", "pending": ""}
	if got := unlockOnDisable(users, st); !slices.Equal(got, []string{"bob"}) {
		t.Errorf("unlockOnDisable = %v, want [bob]", got)
	}
}

// sweep#3: the account gate goes first in the account stack (before a
// sufficient pam_localuser), replaces an older version, and auth and account
// lines are inserted and removed independently.
func TestInsertAccountLine(t *testing.T) {
	gate := "account required " + accountLine("/usr/bin/limdm-agent")
	stack := "auth required pam_env.so\nauth sufficient " + pamLine("/usr/bin/limdm-agent") + "\nauth sufficient pam_unix.so\n" +
		"account required pam_unix.so\naccount sufficient pam_localuser.so\naccount required pam_permit.so"
	for _, c := range []struct {
		name, in string
		wantErr  bool
	}{
		{"fresh", stack, false},
		{"again", strings.Replace(stack, "account required pam_unix.so", gate+"\naccount required pam_unix.so", 1), false},
		{"older version", strings.Replace(stack, "account required pam_unix.so", "account required pam_exec.so /usr/sbin/limdm-agent pam-account\naccount required pam_unix.so", 1), false},
		{"no account module", "auth sufficient pam_unix.so", true},
	} {
		got, err := insertAccountLine(c.in, gate)
		if c.wantErr {
			if err == nil {
				t.Errorf("%s: no error", c.name)
			}
			continue
		}
		lines := strings.Split(got, "\n")
		if err != nil || strings.Count(got, "pam-account") != 1 || lines[3] != gate || !strings.Contains(got, " pam-auth") {
			t.Errorf("%s: got %q, %v", c.name, got, err)
		}
	}
	// the auth hook insert keeps the gate, the removal takes both
	both, _ := insertAccountLine(stack, gate)
	again, err := insertPAMLine(both, "auth sufficient "+pamLine("/usr/local/bin/limdm-agent"))
	if err != nil || !strings.Contains(again, gate) || strings.Count(again, " pam-auth") != 1 {
		t.Errorf("auth insert: %q, %v", again, err)
	}
	if out := withoutPAMLine(both); strings.Contains(out, "pam_exec") || !strings.Contains(out, "pam_localuser") {
		t.Errorf("removal: %q", out)
	}
}

// sweep#3: only a confirmation recorded moments ago lets a login pass the
// account phase while SSO is due (pure SSO mode).
func TestFreshConfirmation(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		at        time.Time
		confirmed bool
		want      bool
	}{
		{now.Add(-30 * time.Second), true, true},
		{now.Add(-2 * time.Minute), true, true},
		{now.Add(-3 * time.Minute), true, false},
		{now.Add(-30 * 24 * time.Hour), true, false},
		{now.Add(30 * time.Second), true, true}, // clock jitter
		{now.Add(time.Hour), true, false},
		{time.Time{}, false, false},
	} {
		if got := freshConfirmation(c.at, c.confirmed, now); got != c.want {
			t.Errorf("freshConfirmation(%v, %v) = %v", now.Sub(c.at), c.confirmed, got)
		}
	}
}

// sweep#3: the account gate checks the login services, lockers and the
// fingerprint and smartcard services; everything else passes untouched.
func TestPAMAccountServices(t *testing.T) {
	t.Setenv("PATH", os.Getenv("PATH")) // PAMAccount sets its own
	for _, c := range []struct {
		typ, service string
	}{
		{"auth", "gdm-fingerprint"},
		{"account", "sshd"},
		{"account", "sudo"},
		{"account", "cron"},
		{"account", "su"},
	} {
		t.Setenv("PAM_TYPE", c.typ)
		t.Setenv("PAM_SERVICE", c.service)
		t.Setenv("PAM_USER", "limdm-test-nobody")
		if got := PAMAccount(); got != 0 {
			t.Errorf("%s/%s: exit %d", c.typ, c.service, got)
		}
	}
	for _, s := range []string{"gdm-password", "gdm-fingerprint", "gdm-smartcard", "kde-fingerprint", "kde", "polkit-1"} {
		if _, ok := pamServices[s]; !ok && !slices.Contains(accountServices, s) {
			t.Errorf("%s not checked in the account phase", s)
		}
	}
}

// sweep#4: during a device lock only root passes the account gate; unknown
// (directory) names count as not root.
func TestIsRoot(t *testing.T) {
	for _, c := range []struct {
		name string
		want bool
	}{
		{"root", true},
		{"limdm-test-no-such-user", false},
		{"", false},
	} {
		if got := isRoot(c.name); got != c.want {
			t.Errorf("isRoot(%q) = %v", c.name, got)
		}
	}
	if u, err := user.Current(); err == nil && u.Uid != "0" && isRoot(u.Username) {
		t.Errorf("%s counted as root", u.Username)
	}
}

// sweep#6: polkit's device flow answers one action: it never sets the
// picked admin's local password nor records SSO for them.
func TestStoresSSO(t *testing.T) {
	for service, want := range map[string]bool{"polkit-1": false, "gdm-password": true, "login": true, "kde": true} {
		if got := storesSSO(service); got != want {
			t.Errorf("storesSSO(%q) = %v", service, got)
		}
	}
}

// sweep#3, #5 and #7: the package files carry the account gate, revert
// authselect only while LiMDM's profile is selected and take LiMDM's sudo,
// polkit and sshd access away at the uninstall, without touching accounts.
func TestPackagingScripts(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	profile := read("../../packaging/limdm-pam-config")
	pre := read("../../packaging/agent-preremove.sh")
	for _, c := range []struct {
		name, text, want string
	}{
		{"debian profile account", profile, "Account-Type: Additional"},
		{"debian profile gate", profile, "pam_exec.so quiet stdout /usr/bin/limdm-agent pam-account"},
		{"authselect guard", pre, "authselect current --raw"},
		{"authselect prev removed", pre, "rm -f /var/lib/limdm/authselect.prev"},
		{"gate line removed", pre, "pam_exec\\.so.* pam-account/d"},
		{"sudoers", pre, "/etc/sudoers.d/70-limdm-*"},
		{"polkit", pre, "/etc/polkit-1/rules.d/60-limdm-*.rules"},
		{"sshd drop in", pre, "/etc/ssh/sshd_config.d/00-limdm-keys.conf"},
		{"key files", pre, "rm -rf /etc/ssh/limdm_authorized_keys"},
		{"sshd checked", pre, `"$sshd" -t`},
	} {
		if !strings.Contains(c.text, c.want) {
			t.Errorf("%s: %q missing", c.name, c.want)
		}
	}
	for _, bad := range []string{"userdel", "gpasswd", "deluser"} {
		if strings.Contains(pre, bad) {
			t.Errorf("pre remove touches accounts: %s", bad)
		}
	}
}
