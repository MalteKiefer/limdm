package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Flathub search for the software catalog (console and desktop app). The
// server asks Flathub's API; devices never talk to it for searching.

const flathubAPI = "https://flathub.org/api/v2"

type flathubHit struct {
	AppID          string `json:"app_id"`
	Name           string `json:"name"`
	Summary        string `json:"summary"`
	Icon           string `json:"icon"`
	DeveloperName  string `json:"developer_name"`
	MainCategories any    `json:"main_categories"` // a string or a list, depending on the entry
}

func (h flathubHit) category() string {
	switch v := h.MainCategories.(type) {
	case string:
		return catalogCategory(v)
	case []any:
		for _, c := range v {
			if s, ok := c.(string); ok {
				return catalogCategory(s)
			}
		}
	}
	return ""
}

// catalogCategory maps freedesktop and Flathub categories to the catalog's.
func catalogCategory(c string) string {
	switch strings.ToLower(c) {
	case "audiovideo", "audio", "video", "player", "music":
		return "Multimedia"
	case "development", "ide", "debugger":
		return "Development"
	case "graphics", "2dgraphics", "3dgraphics", "photography", "rastergraphics", "vectorgraphics":
		return "Graphics"
	case "network", "webbrowser":
		return "Internet"
	case "chat", "instantmessaging", "email", "videoconference", "telephony":
		return "Communication"
	case "office", "wordprocessor", "spreadsheet", "presentation":
		return "Office"
	case "game", "games":
		return "Games"
	case "education", "science":
		return "Education"
	case "security":
		return "Security"
	case "system", "utility", "utilities":
		return "Utilities"
	}
	return ""
}

// flathubClient talks to Flathub's API and icon server; redirects stay on
// Flathub's hosts over HTTPS (flathubRedirect).
var flathubClient = &http.Client{Timeout: 20 * time.Second, CheckRedirect: flathubRedirect}

// flathubRedirect follows a redirect only to https on flathub.org or one of
// its subdomains, at most 5 times: a misconfigured upstream cannot send the
// server to another host (blind SSRF) or to plain HTTP.
func flathubRedirect(req *http.Request, via []*http.Request) error {
	h := req.URL.Hostname()
	if req.URL.Scheme != "https" || req.URL.User != nil || (h != "flathub.org" && !strings.HasSuffix(h, ".flathub.org")) {
		return fmt.Errorf("flathub: redirect to %s refused", req.URL.Redacted())
	}
	if len(via) >= 5 {
		return errors.New("flathub: too many redirects")
	}
	return nil
}

// errFlathubBusy: Flathub asked the server to slow down (429, or 502 to 504
// while overloaded). Every call fails at once until flathubPause ends, so
// a refresh or lookup run ends quickly instead of getting the server's
// address blocked for every tenant.
var errFlathubBusy = errors.New("flathub busy, retrying later")

// flathubPause is when calls to Flathub may start again (Unix nanoseconds).
var flathubPause atomic.Int64

// flathubPaused reports whether Flathub asked for a pause that is not over.
func flathubPaused() bool { return time.Now().UnixNano() < flathubPause.Load() }

// pauseFlathub honours Retry-After (seconds or an HTTP date), one minute
// without it, at most an hour.
func pauseFlathub(resp *http.Response) {
	d := time.Minute
	if v := resp.Header.Get("Retry-After"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			d = time.Duration(min(n, 3600)) * time.Second
		} else if t, err := http.ParseTime(v); err == nil {
			d = min(max(time.Until(t), 0), time.Hour)
		}
	}
	until := time.Now().Add(d).UnixNano()
	for {
		cur := flathubPause.Load()
		if cur >= until || flathubPause.CompareAndSwap(cur, until) {
			return
		}
	}
}

// flathubDo sends req with flathubClient; a busy answer pauses all calls.
func flathubDo(req *http.Request) (*http.Response, error) {
	if flathubPaused() {
		return nil, errFlathubBusy
	}
	req.Header.Set("User-Agent", "limdm-server")
	resp, err := flathubClient.Do(req) //nolint:gosec // Flathub's API or a flathubIconURL, redirects on Flathub only
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		pauseFlathub(resp)
		resp.Body.Close()
		return nil, fmt.Errorf("%w: %s %s", errFlathubBusy, req.URL.Path, resp.Status)
	}
	return resp, nil
}

// flathubGet downloads u (an icon on Flathub's hosts), at most limit bytes.
func flathubGet(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil) //nolint:gosec // callers pass flathubIconURL or Flathub's repository URL
	if err != nil {
		return nil, err
	}
	resp, err := flathubDo(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// flathubCache keeps search results and icons for an hour, so devices and
// the console cannot make the server hammer Flathub (which would block the
// server's address for everybody).
type cacheEntry struct {
	val []byte
	at  time.Time
}

var (
	flathubMu    sync.Mutex
	flathubCache = map[string]cacheEntry{}
	flathubBytes int // sum of len(val) in flathubCache
)

// flathubCacheMax bounds the cache by size: icons are up to maxLogo each.
const flathubCacheMax = 32 << 20

func cached(key string, fetch func() ([]byte, error)) ([]byte, error) {
	flathubMu.Lock()
	if e, ok := flathubCache[key]; ok && time.Since(e.at) < time.Hour {
		flathubMu.Unlock()
		return e.val, nil
	}
	flathubMu.Unlock()
	b, err := fetch()
	if err != nil {
		return nil, err
	}
	flathubMu.Lock()
	defer flathubMu.Unlock()
	if len(flathubCache) > 2000 || flathubBytes+len(b) > flathubCacheMax { // bounded: drop everything older than an hour, else all
		for k, e := range flathubCache {
			if time.Since(e.at) >= time.Hour {
				flathubBytes -= len(e.val)
				delete(flathubCache, k)
			}
		}
		if len(flathubCache) > 2000 || flathubBytes+len(b) > flathubCacheMax {
			flathubCache, flathubBytes = map[string]cacheEntry{}, 0
		}
	}
	flathubBytes += len(b) - len(flathubCache[key].val)
	flathubCache[key] = cacheEntry{val: b, at: time.Now()}
	return b, nil
}

func flathubJSON(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, flathubAPI+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := flathubDo(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errFlathubNoApp
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("flathub %s: %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}

// flathubSearch finds apps on Flathub. Those tenant has already (its own
// apps and shared ones; tenant 0: every app) come first, marked in_catalog
// with their app; devices (tenant -1) do not get them. Apps of other
// tenants are plain hits: they neither show nor hide what others have.
func (s *Server) flathubSearch(ctx context.Context, query string, tenant int64) ([]api.FlatpakHit, error) {
	query = strings.TrimSpace(query)
	if len(query) < 2 || len(query) > 80 {
		return []api.FlatpakHit{}, nil // nothing to search
	}
	var res struct {
		Hits []flathubHit `json:"hits"`
	}
	raw, err := cached("search:"+strings.ToLower(query), func() ([]byte, error) {
		var r json.RawMessage
		err := flathubJSON(ctx, http.MethodPost, "/search", map[string]any{"query": query, "hits_per_page": 24, "page": 1}, &r)
		return r, err
	})
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	known := map[string]string{} // Flatpak ID to app
	rows, err := s.db.Query(ctx, `SELECT src->>'flatpak', a.slug FROM catalog_apps a, jsonb_array_elements(a.sources) src
		WHERE src->>'flatpak' IS NOT NULL AND ($1 = 0 OR a.tenant_id = $1 OR a.tenant_id = 1 AND a.shared) ORDER BY a.slug DESC`, tenant)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, app string
		if rows.Scan(&id, &app) == nil {
			known[id] = app // descending: the first slug wins
		}
	}
	rows.Close()
	hits := []api.FlatpakHit{} // never JSON null: the console script reads .length
	have := []api.FlatpakHit{}
	for _, h := range res.Hits {
		app, in := known[h.AppID]
		if !api.ValidFlatpakID(h.AppID) || in && tenant < 0 { // devices: what the catalog offers is not a hit
			continue
		}
		hit := api.FlatpakHit{ID: h.AppID, Name: truncate(h.Name, 80), Summary: truncate(h.Summary, 300), Remote: "flathub",
			Icon: flathubIconURL(h.Icon), Category: h.category(), Developer: truncate(h.DeveloperName, 80), InCatalog: in, App: app}
		if in {
			have = append(have, hit)
		} else {
			hits = append(hits, hit)
		}
	}
	return append(have, hits...), nil
}

var flathubIconPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,300}\.png$`)

// flathubIconURL keeps icon links to Flathub's own media server only and
// rebuilds them on the fixed host.
func flathubIconURL(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host != "dl.flathub.org" || p.RawQuery != "" || p.User != nil ||
		!flathubIconPath.MatchString(p.Path) || strings.Contains(p.Path, "..") {
		return ""
	}
	return "https://dl.flathub.org/" + strings.TrimPrefix(p.Path, "/")
}

// errFlathubNoApp: Flathub answered, but has no such app.
var errFlathubNoApp = errors.New("flathub has no such app")

// flathubInfo is an app's metadata on Flathub.
type flathubInfo struct {
	App       api.CatalogApp // name, summary, category, mode available, the Flatpak source
	Icon      []byte         // validated PNG, nil when none
	Developer string
}

// flathubApp reads an app's metadata for the catalog: name, summary,
// category, developer and icon. errFlathubNoApp when Flathub does not know it.
func (s *Server) flathubApp(ctx context.Context, id string) (flathubInfo, error) {
	var a struct {
		ID            string          `json:"id"`
		Name          string          `json:"name"`
		Summary       string          `json:"summary"`
		Icon          string          `json:"icon"`
		Categories    []string        `json:"categories"`
		DeveloperName string          `json:"developer_name"`
		Developer     json.RawMessage `json:"developer"` // {"name": ...} in newer appstream data
	}
	if err := flathubJSON(ctx, http.MethodGet, "/appstream/"+url.PathEscape(id), nil, &a); err != nil {
		return flathubInfo{}, err
	}
	if a.ID != id || a.Name == "" {
		return flathubInfo{}, errFlathubNoApp
	}
	// texts from outside: one line, no control characters
	clean := func(v string, n int) string { return truncate(strings.TrimSpace(oneLine(cleanText(v))), n) }
	info := flathubInfo{App: api.CatalogApp{Name: clean(a.Name, 80), Summary: clean(a.Summary, 300), Mode: api.AppAvailable,
		Sources: []api.AppSource{{Kind: "flatpak", Flatpak: id}}}, Developer: a.DeveloperName}
	if info.Developer == "" {
		var d struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(a.Developer, &d) == nil {
			info.Developer = d.Name
		}
	}
	info.Developer = clean(info.Developer, 80)
	for _, c := range a.Categories {
		if info.App.Category = catalogCategory(c); info.App.Category != "" {
			break
		}
	}
	if u := flathubIconURL(a.Icon); u != "" {
		ictx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		// validLogo passes an empty file: no icon then, not an empty one
		if b, err := flathubGet(ictx, u, maxLogo+1); err == nil && len(b) > 0 && validLogo(b) == nil {
			info.Icon = b
		}
	}
	return info, nil
}

// flathubIcon serves a Flathub icon through the server (the console's CSP
// allows no foreign images, devices only talk to the server). Only
// dl.flathub.org URLs and PNG icons pass.
func (s *Server) flathubIcon(w http.ResponseWriter, r *http.Request) {
	u := flathubIconURL(r.URL.Query().Get("u"))
	if u == "" {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	b, err := cached("icon:"+u, func() ([]byte, error) {
		b, err := flathubGet(ctx, u, maxLogo+1)
		if err == nil {
			err = validLogo(b)
		}
		return b, err
	})
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = w.Write(b)
}

// flathubSearchJSON answers a search of the console (tenant of the
// session) or of a device (its tenant; tenant -1: look it up).
func (s *Server) flathubSearchJSON(w http.ResponseWriter, r *http.Request, tenant int64) {
	if tenant < 0 {
		device, _ := r.Context().Value(deviceKey).(string)
		if err := s.db.QueryRow(r.Context(), `SELECT tenant_id FROM devices WHERE id=$1`, device).Scan(&tenant); err != nil {
			s.failAPI(w, err)
			return
		}
	}
	hits, err := s.flathubSearch(r.Context(), r.URL.Query().Get("q"), tenant)
	if err != nil {
		s.log.Warn("flathub search", "err", err)
		problem(w, errFlathubDown.Status, errFlathubDown.Msg) // not "no apps found"
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(hits)
}
