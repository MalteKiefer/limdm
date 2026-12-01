package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// snapRefreshCache keeps the pending refreshes: each snap refresh --list is
// a store query, while snapd itself checks only four times a day.
var snapRefreshCache struct {
	sync.Mutex
	at   time.Time
	list []api.SnapApp
}

const snapRefreshTTL = 6 * time.Hour

// snapRefreshes lists the refreshes the store offers, asking at most every
// snapRefreshTTL. A failure (offline) keeps the last answer and retries on
// the next call.
func snapRefreshes() []api.SnapApp {
	c := &snapRefreshCache
	c.Lock()
	defer c.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < snapRefreshTTL {
		return c.list
	}
	if out, err := run(30*time.Second, "snap", "refresh", "--list", "--unicode=never", "--color=never"); err == nil {
		c.at, c.list = time.Now(), parseSnapList(out)
	}
	return c.list
}

// snapdTracking returns the full tracking channel of each snap from snapd's
// REST API (GET /v2/snaps on /run/snapd.socket), nil when snapd does not
// answer.
func snapdTracking() map[string]string {
	cl := http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", "/run/snapd.socket")
		}}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://localhost/v2/snaps", nil)
	if err != nil {
		return nil
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	return parseSnapdTracking(io.LimitReader(resp.Body, 16<<20))
}

func parseSnapdTracking(r io.Reader) map[string]string {
	var body struct {
		Result []struct {
			Name     string `json:"name"`
			Tracking string `json:"tracking-channel"`
		} `json:"result"`
	}
	if json.NewDecoder(r).Decode(&body) != nil {
		return nil
	}
	m := map[string]string{}
	for _, s := range body.Result {
		m[s.Name] = s.Tracking
	}
	return m
}
