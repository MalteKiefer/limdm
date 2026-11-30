package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// A new enrollment forgets everything enrollmentKeys names, in memory too.
func TestResetEnrollmentMatchesKeys(t *testing.T) {
	now := time.Now().UTC()
	st := State{CommandKey: "k", CommandKeyPrev: "p", CommandKeyPrevUntil: now, DoneCommands: map[int64]time.Time{1: now},
		Escrowed: map[string]time.Time{"uuid": now}, EscrowNotified: now, SignedSeq: map[string]int64{"users": 9},
		Users: []api.User{{Username: "alice", Admin: true}}, Catalog: &api.Catalog{Hash: "h"}, SignedData: true,
		UpdateRuns: map[string]api.UpdateRun{api.SourceOSAll: {Wave: 25}}, UpdateGate: &api.UpdateGate{Wave: 25}}
	st.resetEnrollment()
	var got, zero map[string]json.RawMessage
	b, _ := json.Marshal(st)
	_ = json.Unmarshal(b, &got)
	b, _ = json.Marshal(State{})
	_ = json.Unmarshal(b, &zero)
	for _, k := range enrollmentKeys {
		if string(got[k]) != string(zero[k]) {
			t.Errorf("%s survives a new enrollment: %s", k, got[k])
		}
	}
}

func TestPowerDelayClockBehind(t *testing.T) {
	now := time.Now()
	if got := powerDelay(5, now.Add(3*time.Hour), now); got != 5 {
		t.Fatalf("device 3 h behind the server: %d minutes, want 5", got)
	}
}

func TestDnfCheckUpdateStopsAtObsoletes(t *testing.T) {
	out := "kernel.x86_64 6.11.4-301.el9 baseos\nObsoleting Packages\ngrub2-tools.x86_64 1:2.06-61.el9 baseos\n    grub2-tools.x86_64 1:2.06-46.el9 @baseos\n"
	if l := parseDnfCheckUpdate(out); len(l) != 1 || l[0].Name != "kernel" {
		t.Fatalf("%+v", l)
	}
}

func TestParseUnitShow(t *testing.T) {
	st := parseUnitShow("Type=simple\nActiveState=activating\nUnitFileState=enabled\n")
	if !st.active || st.oneshot || st.file != "enabled" {
		t.Fatalf("auto restart: %+v", st)
	}
	if st := parseUnitShow("Type=oneshot\nActiveState=inactive\nUnitFileState=disabled\n"); st.active || !st.oneshot || st.file != "disabled" {
		t.Fatalf("oneshot: %+v", st)
	}
}

// Only faults of the release count as a failed update on the server.
func TestUpdateReleaseErrors(t *testing.T) {
	old := UpdatePubKey
	t.Cleanup(func() { UpdatePubKey = old })
	a := &Agent{host: &host{family: "debian"}}
	UpdatePubKey = ""
	if err := a.installUpdate(context.Background(), api.AgentUpdate{Version: "999.0.0"}); err == nil || errors.As(err, new(releaseError)) {
		t.Fatalf("missing key is local, not the release's fault: %v", err)
	}
	UpdatePubKey = strings.Repeat("00", 32)
	if err := a.installUpdate(context.Background(), api.AgentUpdate{Version: "999.0.0", Sums: "x", SumsSig: "00"}); !errors.As(err, new(releaseError)) {
		t.Fatalf("bad signature is the release's fault: %v", err)
	}
}

// A declared proxy that does not work must not cut the agent off.
func TestProxyFallsBackDirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	declaredProxy.Store(&api.Proxy{HTTPS: "http://proxy.invalid:3128"})
	t.Cleanup(func() { declaredProxy.Store(nil) })
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "proxy.invalid") {
			return nil, errors.New("no such host")
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	st := &swapTransport{}
	tc := srv.Client().Transport.(*http.Transport).TLSClientConfig // trusts the test certificate (example.com)
	st.cur.Store(&http.Transport{TLSClientConfig: tc, Proxy: agentProxy, DialContext: dial})
	st.direct.Store(&http.Transport{TLSClientConfig: tc, DialContext: dial})
	req, _ := http.NewRequest(http.MethodPost, "https://example.com:8443/api/v1/checkin", strings.NewReader("hello"))
	resp, err := (&http.Client{Transport: st}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "hello" {
		t.Fatalf("body %q", b)
	}
}
