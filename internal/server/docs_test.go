package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docsLinks reads testdata/docslinks.txt: the pages and anchors of the
// documentation site the code may link to.
func docsLinks(t *testing.T) map[string]bool {
	t.Helper()
	b, err := os.ReadFile("testdata/docslinks.txt")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out[l] = true
		}
	}
	return out
}

var docsLink = regexp.MustCompile(`https://docs\.limdm\.com/[^\s"'` + "`" + `()<>\[\],;*]*`)

// TestDocsLinks checks that every link to docs.limdm.com in the repository
// (code, templates, web, packaging, README, SECURITY and CHANGELOG) is listed
// in testdata/docslinks.txt, so a page or anchor that moves on the site is
// caught by the site's check of that list instead of rotting silently.
func TestDocsLinks(t *testing.T) {
	known := docsLinks(t)
	skip := map[string]bool{".git": true, "node_modules": true, "dist": true, "testdata": true, "vendor": true}
	n := 0
	err := filepath.WalkDir("../..", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Ext(p) {
		case ".go", ".md", ".json", ".ts", ".tsx", ".html", ".css", ".sh", ".yml", ".yaml", ".service", ".po", ".sql":
		default:
			if filepath.Base(p) != ".gitignore" {
				return nil
			}
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			for _, u := range docsLink.FindAllString(line, -1) {
				u = strings.TrimRight(u, ".:")
				n++
				if !known[u] {
					t.Errorf("%s:%d: %s is not in testdata/docslinks.txt", p, i+1, u)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no documentation links found")
	}
	// the console builds these from docsURL and a relative path
	for _, g := range glossary {
		if g.Doc != "" && !known[docsURL+g.Doc] {
			t.Errorf("glossary %q: %s is not in testdata/docslinks.txt", g.Term, docsURL+g.Doc)
		}
	}
	for typ, info := range typeInfo {
		if !known[docsURL+info.Doc] {
			t.Errorf("%s: %s is not in testdata/docslinks.txt", typ, docsURL+info.Doc)
		}
	}
}
