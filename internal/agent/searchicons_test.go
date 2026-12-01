package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Old icons go (and are fetched again), and the cache keeps the newest
// searchIconMax.
func TestPruneSearchIcons(t *testing.T) {
	searchIconsDir = t.TempDir()
	defer func() { searchIconsDir = "/var/cache/limdm/search" }()
	now := time.Now()
	for i := range searchIconMax + 10 {
		f := filepath.Join(searchIconsDir, fmt.Sprintf("org.example.App%d.png", i))
		os.WriteFile(f, []byte("png"), 0o644)
		mod := now.Add(-time.Duration(i) * time.Minute)
		if i == 0 {
			mod = now.Add(-8 * 24 * time.Hour)
		}
		os.Chtimes(f, mod, mod)
	}
	pruneSearchIcons(now)
	left, _ := filepath.Glob(filepath.Join(searchIconsDir, "*.png"))
	if len(left) != searchIconMax || exists(filepath.Join(searchIconsDir, "org.example.App0.png")) ||
		!exists(filepath.Join(searchIconsDir, "org.example.App1.png")) || exists(filepath.Join(searchIconsDir, fmt.Sprintf("org.example.App%d.png", searchIconMax+9))) {
		t.Fatalf("%d icons left", len(left))
	}
}
