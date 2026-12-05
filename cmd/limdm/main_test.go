package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/agent"
	"github.com/maltekiefer/limdm/internal/api"
)

// fakeAgent answers the socket protocol with canned responses and records
// the requests.
func fakeAgent(t *testing.T, answer func(agent.DesktopRequest) agent.DesktopResponse) *[]agent.DesktopRequest {
	t.Helper()
	socket = filepath.Join(t.TempDir(), "agent.sock")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var got []agent.DesktopRequest
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req agent.DesktopRequest
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			_ = json.Unmarshal(line, &req)
			got = append(got, req)
			_ = json.NewEncoder(c).Encode(answer(req))
			c.Close()
		}
	}()
	return &got
}

func TestSoftwareInstallByName(t *testing.T) {
	reqs := fakeAgent(t, func(r agent.DesktopRequest) agent.DesktopResponse {
		if r.Op == "catalog" {
			return agent.DesktopResponse{OK: true, Apps: []agent.DesktopApp{{CatalogApp: api.CatalogApp{ID: "vlc", Name: "VLC media player", Mode: "available"}}}}
		}
		return agent.DesktopResponse{OK: true}
	})
	if err := run("software", []string{"install", "vlc media player"}); err != nil {
		t.Fatal(err)
	}
	last := (*reqs)[len(*reqs)-1]
	if last.Op != "app-install" || last.App != "vlc" {
		t.Fatalf("sent %+v", last)
	}
	if err := run("software", []string{"install", "gimp"}); err == nil {
		t.Fatal("an app outside the catalog must be refused")
	}
	if err := run("software", []string{"request", "vlc", "--note", "for a course"}); err != nil {
		t.Fatal(err)
	}
	if last := (*reqs)[len(*reqs)-1]; last.Op != "app-request" || last.Note != "for a course" {
		t.Fatalf("note lost: %+v", last)
	}
}

// A removal taking more packages is confirmed with the list the agent sent.
func TestRemoveDeps(t *testing.T) {
	reqs := fakeAgent(t, func(r agent.DesktopRequest) agent.DesktopResponse {
		switch {
		case r.Op == "catalog":
			return agent.DesktopResponse{OK: true, Apps: []agent.DesktopApp{{CatalogApp: api.CatalogApp{ID: "evince", Name: "Evince", Mode: "available"}}}}
		case len(r.Also) == 0:
			return agent.DesktopResponse{Error: "removing it also removes other packages", Also: []string{"gnome-core"}}
		}
		return agent.DesktopResponse{OK: true}
	})
	if err := run("software", []string{"remove", "evince"}); err == nil {
		t.Fatal("removed without a confirmation")
	}
	if err := run("software", []string{"remove", "--with-dependents", "evince"}); err != nil {
		t.Fatal(err)
	}
	if last := (*reqs)[len(*reqs)-1]; last.Op != "app-remove" || last.App != "evince" || strings.Join(last.Also, " ") != "gnome-core" {
		t.Fatalf("sent %+v", last)
	}
}

func TestChecksSortedAndStrict(t *testing.T) {
	list := []agent.DesktopCheck{
		{ID: "b", Level: 1, Status: "pass"},
		{ID: "z", Level: 2, Status: "fail"},
		{ID: "c", Level: 1, Status: "na"},
		{ID: "y", Level: 1, Status: "fail"},
		{ID: "a", Level: 1, Status: "fail"},
	}
	sortChecks(list)
	var got string
	for _, c := range list {
		got += c.ID
	}
	if got != "ayzcb" {
		t.Fatalf("order %s", got)
	}
	fakeAgent(t, func(agent.DesktopRequest) agent.DesktopResponse {
		return agent.DesktopResponse{Status: &agent.DesktopStatus{CheckList: list}}
	})
	if err := run("checks", nil); err != nil {
		t.Fatalf("without --strict: %v", err)
	}
	if err := run("checks", []string{"--strict"}); !errors.Is(err, errChecksFailing) {
		t.Fatalf("--strict: %v", err)
	}
}

// stdout runs f and returns what it printed.
func stdout(t *testing.T, f func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	ferr := f()
	os.Stdout = old
	w.Close()
	b, _ := io.ReadAll(r)
	if ferr != nil {
		t.Fatal(ferr)
	}
	return string(b)
}

// TestJSONIgnoresLanguage: machine readable output is the same in every
// language, the table is translated.
func TestJSONIgnoresLanguage(t *testing.T) {
	list := []agent.DesktopCheck{{ID: "fw", Level: 1, Title: "Host firewall is active", Status: "fail", Detail: "missing: nftables"}}
	fakeAgent(t, func(agent.DesktopRequest) agent.DesktopResponse {
		return agent.DesktopResponse{Status: &agent.DesktopStatus{CheckList: list}}
	})
	t.Cleanup(func() { lang = "en" })
	var outs []string
	for _, l := range []string{"en", "de", "ru"} {
		lang = l
		outs = append(outs, stdout(t, func() error { return run("checks", []string{"--json"}) }))
	}
	if outs[0] != outs[1] || outs[0] != outs[2] || !strings.Contains(outs[0], `"title": "Host firewall is active"`) {
		t.Fatalf("JSON differs by language:\n%s", strings.Join(outs, "\n"))
	}
	lang = "de"
	if table := stdout(t, func() error { return run("checks", nil) }); !strings.Contains(table, "Host Firewall ist aktiv") || !strings.Contains(table, "PRÜFUNG") ||
		!strings.Contains(table, "FEHLGESCHLAGEN") || !strings.Contains(table, "fehlt: nftables") {
		t.Fatalf("table not translated:\n%s", table)
	}
}

func TestAgentErrorsAreErrors(t *testing.T) {
	fakeAgent(t, func(agent.DesktopRequest) agent.DesktopResponse { return agent.DesktopResponse{Error: "not allowed"} })
	if err := run("info", nil); err == nil {
		t.Fatal("refusal of the agent not reported")
	}
}

// --version works, unknown options are refused before asking the agent, a
// search points to the catalog app it leaves out, and the update mode and
// login mode are shown in the user's language.
func TestCLIUsability(t *testing.T) {
	reqs := fakeAgent(t, func(r agent.DesktopRequest) agent.DesktopResponse {
		switch r.Op {
		case "catalog":
			return agent.DesktopResponse{OK: true, Apps: []agent.DesktopApp{{CatalogApp: api.CatalogApp{ID: "vlc", Name: "VLC", Mode: "available"}}}}
		case "search":
			return agent.DesktopResponse{OK: true, Hits: []agent.DesktopHit{{FlatpakHit: api.FlatpakHit{ID: "com.github.rafostar.Clapper", Name: "Clapper"}}}}
		}
		return agent.DesktopResponse{OK: true, Status: &agent.DesktopStatus{Updates: "security", UpdateWindow: "02:00-05:00", DesktopLogin: "off"}}
	})
	t.Cleanup(func() { lang = "en" })
	if out := stdout(t, func() error { return run("--version", nil) }); out != agent.Version+"\n" {
		t.Fatalf("--version: %q", out)
	}
	for _, c := range [][]string{{"info", "--bogus"}, {"checks", "-x"}, {"sync", "now"}} {
		if err := run(c[0], c[1:]); err == nil || !strings.Contains(err.Error(), c[1]) {
			t.Errorf("%v: %v", c, err)
		}
	}
	if len(*reqs) != 0 {
		t.Fatalf("refused options reached the agent: %+v", *reqs)
	}
	if out := stdout(t, func() error { return run("software", []string{"help"}) }); !strings.Contains(out, "software search QUERY") {
		t.Fatalf("software help: %q", out)
	}
	if out := stdout(t, func() error { return run("software", []string{"search", "vlc"}) }); !strings.Contains(out, "vlc (VLC)") || !strings.Contains(out, "Clapper") {
		t.Fatalf("search: %q", out)
	}
	lang = "de"
	if out := stdout(t, func() error { return run("info", nil) }); !strings.Contains(out, "Sicherheitsupdates, Fenster 02:00-05:00") || !strings.Contains(out, "aus") {
		t.Fatalf("info: %q", out)
	}
}

// A per user app is marked in the list, and its error is translated.
func TestListAppsUserScope(t *testing.T) {
	t.Cleanup(func() { lang = "en" })
	lang = "de"
	out := stdout(t, func() error {
		return listApps(agent.DesktopResponse{Apps: []agent.DesktopApp{
			{ID: "gimp", Name: "GIMP", Mode: "required", Scope: "user", Error: "no space in the user's home"},
			{ID: "firefox", Name: "Firefox", Mode: "available"},
		}})
	})
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[1], "nur für Sie") || !strings.Contains(lines[1], "kein Platz in Ihrem persönlichen Ordner") || strings.Contains(lines[2], "nur für Sie") {
		t.Fatalf("%s", out)
	}
}
