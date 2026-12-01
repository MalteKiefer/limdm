package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestDefaultRoutes(t *testing.T) {
	table := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlp1s0	00000000	0101A8C0	0003	0	0	600	00000000	0	0	0
wlp1s0	0001A8C0	00000000	0001	0	0	600	00FFFFFF	0	0	0
docker0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
tun0	00000000	00000000	0000	0	0	50	00000000	0	0	0
`
	got := defaultRoutes(table)
	if !slices.Equal(got, []string{"wlp1s0 0101A8C0"}) {
		t.Fatalf("default routes: %v", got)
	}
	if defaultRoutes("") != nil {
		t.Fatal("no table, no routes")
	}
}

func TestSuspended(t *testing.T) {
	prev := time.Now()
	if suspended(prev, prev.Add(10*time.Second)) {
		t.Fatal("both clocks advanced alike")
	}
	if !slept(8*time.Hour+10*time.Second, 10*time.Second) || slept(11*time.Second, 10*time.Second) {
		t.Fatal("wall clock ahead of the monotonic clock")
	}
}

func TestProxySkipped(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		failed time.Time
		want   bool
	}{
		{time.Time{}, false},
		{now.Add(-time.Minute), true},
		{now.Add(-proxyRetry - time.Second), false},
	} {
		var n int64
		if !c.failed.IsZero() {
			n = c.failed.UnixNano()
		}
		if got := proxySkipped(n, now); got != c.want {
			t.Errorf("failed %v: %v, want %v", c.failed, got, c.want)
		}
	}
}

func TestIsProxyAddr(t *testing.T) {
	prev := declaredProxy.Load()
	t.Cleanup(func() { declaredProxy.Store(prev) })
	declaredProxy.Store(&api.Proxy{HTTPS: "http://proxy.corp:3128"})
	if !isProxyAddr("proxy.corp:3128") || isProxyAddr("mdm.example.com:8444") {
		t.Fatal("proxy address with port")
	}
	declaredProxy.Store(&api.Proxy{HTTPS: "http://proxy.corp"})
	if !isProxyAddr("proxy.corp:80") {
		t.Fatal("default port of an http proxy")
	}
	declaredProxy.Store(&api.Proxy{})
	if isProxyAddr("proxy.corp:80") {
		t.Fatal("no proxy declared")
	}
}

func TestTimeSyncVerdict(t *testing.T) {
	for _, c := range []struct {
		skew   time.Duration
		synced bool
		want   string
	}{
		{0, true, pass},
		{90 * time.Second, true, pass},
		{-90 * time.Second, true, pass},
		{0, false, fail},
		{-10 * time.Minute, true, fail},
		{3 * time.Minute, true, fail},
	} {
		if got, detail := timeSyncVerdict("systemd-timesyncd", c.skew, c.synced); got != c.want {
			t.Errorf("skew %v synced %v: %s (%s), want %s", c.skew, c.synced, got, detail, c.want)
		}
	}
}

func TestChronyUnsynced(t *testing.T) {
	if !chronyUnsynced("Reference ID    : 00000000 ()\nLeap status     : Not synchronised\n") {
		t.Fatal("not synchronised")
	}
	if chronyUnsynced("Reference ID    : C0A80101 (192.168.1.1)\nLeap status     : Normal\n") || chronyUnsynced("") {
		t.Fatal("synchronised or unknown")
	}
}

// A 401 is told apart, so the cycle renews the certificate instead of only
// backing off.
func TestPostRejected(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	a := &Agent{cfg: Config{Server: srv.URL}, client: srv.Client()}
	if err := a.post(context.Background(), "/api/v1/checkin", struct{}{}, new(struct{})); !errors.Is(err, errRejected) {
		t.Fatalf("401: %v", err)
	}
}

// The update package downloads in the background; the cycle does not wait
// for it, and the check in its end starts finds it ready.
func TestFetchUpdateBackground(t *testing.T) {
	body := []byte("package contents")
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Write(body)
	}))
	defer srv.Close()
	a := &Agent{cfg: Config{Server: srv.URL}, client: srv.Client(), kick: make(chan struct{}, 1)}
	dir := t.TempDir()
	dst := filepath.Join(dir, "limdm-agent_2.0.0_amd64.deb")
	if err := os.WriteFile(filepath.Join(dir, "limdm-agent_1.0.0_amd64.deb"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ready, err := a.fetchUpdate(context.Background(), "2.0.0", filepath.Base(dst), dst, want); ready || err != nil {
		t.Fatalf("first call: %v %v", ready, err)
	}
	if ready, err := a.fetchUpdate(context.Background(), "2.0.0", filepath.Base(dst), dst, want); ready || err != nil {
		t.Fatalf("while downloading: %v %v", ready, err)
	}
	if exists(filepath.Join(dir, "limdm-agent_1.0.0_amd64.deb")) {
		t.Fatal("old package left")
	}
	close(release)
	select {
	case <-a.kick:
	case <-time.After(10 * time.Second):
		t.Fatal("no check in after the download")
	}
	if ready, err := a.fetchUpdate(context.Background(), "2.0.0", filepath.Base(dst), dst, want); !ready || err != nil {
		t.Fatalf("after the download: %v %v", ready, err)
	}
}
