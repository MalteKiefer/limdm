package agent

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// searchIconsDir caches the icons of search hits for the desktop app.
var searchIconsDir = "/var/cache/limdm/search"

// Bounds of the search icon cache: an icon older than searchIconAge is
// fetched again (Flathub changes icons), and at most searchIconMax stay.
const (
	searchIconAge = 7 * 24 * time.Hour
	searchIconMax = 300
)

// pruneSearchIcons removes icons older than searchIconAge and the oldest
// beyond searchIconMax.
func pruneSearchIcons(now time.Time) {
	files, _ := filepath.Glob(filepath.Join(searchIconsDir, "*.png"))
	type icon struct {
		path string
		mod  time.Time
	}
	var keep []icon
	for _, f := range files {
		st, err := os.Lstat(f)
		if err != nil {
			continue
		}
		if !st.Mode().IsRegular() || now.Sub(st.ModTime()) > searchIconAge {
			_ = os.Remove(f)
			continue
		}
		keep = append(keep, icon{f, st.ModTime()})
	}
	if len(keep) <= searchIconMax {
		return
	}
	slices.SortFunc(keep, func(a, b icon) int { return b.mod.Compare(a.mod) })
	for _, i := range keep[searchIconMax:] {
		_ = os.Remove(i.path)
	}
}

// searchIcons sets the cached icon of each hit, fetching missing ones
// through the server, a few at a time.
func (a *Agent) searchIcons(hits []DesktopHit) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i := range hits {
		h := &hits[i]
		if h.FlatpakHit.Icon == "" {
			continue
		}
		f := searchIconsDir + "/" + h.ID + ".png"
		if exists(f) {
			h.Icon = f
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			var png []byte
			if a.getBytes("/api/v1/catalog/flathub-icon?u="+url.QueryEscape(h.FlatpakHit.Icon), 512<<10, &png) == nil &&
				bytes.HasPrefix(png, []byte("\x89PNG\r\n\x1a\n")) {
				if _, err := writeIfChanged(f, string(png), 0o644); err == nil {
					h.Icon = f
				}
			}
		}()
	}
	wg.Wait()
}
