package server

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// The in console help must cover every declaration type, link a page of
// the library reference (listed in testdata/docslinks.txt, TestDocsLinks)
// and be translated completely.
func TestHelpComplete(t *testing.T) {
	var keys []string
	for typ := range api.Types {
		info, ok := typeInfo[typ]
		switch {
		case !ok:
			t.Errorf("%s: no description", typ)
		case !strings.HasPrefix(info.Doc, "library/"):
			t.Errorf("%s: documentation %q is not a library reference page", typ, info.Doc)
		}
		keys = append(keys, info.Desc)
	}
	for _, g := range glossary {
		keys = append(keys, g.Term, g.Text)
	}
	for _, v := range statusHelp {
		keys = append(keys, v)
	}
	for _, v := range auditActions {
		keys = append(keys, v)
	}
	keys = append(keys, checkDetailPrefixes...)
	// compliance check titles come from the agent; the console translates them
	src, err := os.ReadFile("../agent/checks.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`\{ID: "[^"]+", Title: "([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		keys = append(keys, m[1])
	}
	for _, k := range keys {
		if _, ok := deCatalog[k]; !ok {
			t.Errorf("missing German text for %q", k)
		}
	}
}
