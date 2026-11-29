package agent

import (
	"io"
	"log/slog"
	"os/user"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestPasswdShell(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nsvc:x:1500:1500::/home/svc:/usr/bin/zsh\n"
	if passwdShell(passwd, "svc") != "/usr/bin/zsh" || passwdShell(passwd, "nobody") != "" {
		t.Fatal("passwd shell")
	}
}

func TestLocalUsersValidation(t *testing.T) {
	item := func(p string) api.LibraryItem {
		return api.LibraryItem{Name: "x", Type: api.TypeLocalUsers, Payload: []byte(p)}
	}
	if err := item(`{"users":[{"name":"svc-backup","uid":1500,"groups":["backup"],"shell":"/bin/sh","locked":true,"authorized_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq backup@example.com"]}]}`).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{
		"root":        `{"users":[{"name":"root"}]}`,
		"uid 0 range": `{"users":[{"name":"svc","uid":500}]}`,
		"twice":       `{"users":[{"name":"svc"},{"name":"svc"}]}`,
		"key options": `{"users":[{"name":"svc","authorized_keys":["command=\"/bin/sh\" ssh-ed25519 AAAA x"]}]}`,
		"key newline": `{"users":[{"name":"svc","authorized_keys":["ssh-ed25519 AAAA x\nssh-rsa BBBB y"]}]}`,
		"shell":       `{"users":[{"name":"svc","shell":"bash"}]}`,
	} {
		if item(p).Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// An account dropped from the declaration loses its declared groups and
// sessions, and the lock is undone when it is declared unlocked again.
func TestLocalUserUndeclaredLock(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	_, calls := stubTools(t, "usermod", "gpasswd", "loginctl")
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.LocalUsers = map[string]localUserState{me.Username: {Groups: []string{"docker"}}}
	if err := a.applyLocalUsers(nil); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(calls(), "|")
	for _, want := range []string{"gpasswd -d " + me.Username + " docker", "usermod -L -e 1 " + me.Username, "loginctl terminate-user " + me.Username} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
	if st := a.state.LocalUsers[me.Username]; !st.Locked || len(st.Groups) > 0 {
		t.Fatalf("state %+v", st)
	}
	if err := a.applyLocalUsers(nil); err != nil || calls() != nil {
		t.Fatal("locked again")
	}
	if !a.state.LocalUsers[me.Username].Locked {
		t.Fatal("lock forgotten")
	}
}
