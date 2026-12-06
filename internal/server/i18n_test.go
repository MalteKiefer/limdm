package server

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// notifyTexts are the fixed texts and title prefixes of notifications
// (localNotice translates them per channel).
var notifyTexts = []string{"Open in LiMDM", "Agent update failed", "App requested", "Approval requested", "Audit log verification failed",
	"Backup failed", "Command failed", "Console role changed", "Device enrolled", "Device user disabled", "Key rotation finished",
	"Key rotation started", "Key rotation", "Log archive failed", "Log store refuses new lines", "Network CRL token rotated",
	"Recovery key viewed", "Report ready", "Script sent", "Stored backup damaged or missing", "Test notification", "Wipe sent",
	"Lost mode sent", "A new device joined the fleet.", "Outbound jobs resumed",
	"No backup configuration change during the pause. Notices raised during the pause were discarded; check the audit log.",
	"Notices raised during the pause were discarded; check the audit log for backup configuration changes.",
	"Notices raised during the pause were discarded; backup configuration changes since the pause"}

// problemArg is the position of the message in the problem helpers.
var problemArg = map[string]int{"problem": 2, "problemField": 3, "retryLater": 2, "deny": 3}

// literalProblems are the problem details the server writes as literals:
// problem, problemField, retryLater, deny and the userError and fieldError
// messages, which apiFail turns into problems, and the errors.New texts of
// validate methods and localTargetProblem, which invalid() turns into 422
// answers.
func literalProblems(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	lit := func(e ast.Expr) (string, bool) {
		bl, ok := e.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(bl.Value)
		return s, err == nil && s != ""
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && (fd.Name.Name == "validate" || fd.Name.Name == "localTargetProblem") && fd.Body != nil {
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok && len(c.Args) == 1 {
						if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "New" {
							if x, ok := sel.X.(*ast.Ident); ok && x.Name == "errors" {
								if s, ok := lit(c.Args[0]); ok {
									out[s] = fset.Position(c.Pos()).String()
								}
							}
						}
					}
					return true
				})
			}
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				name := ""
				switch fn := n.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				if i, ok := problemArg[name]; ok && len(n.Args) > i {
					if s, ok := lit(n.Args[i]); ok {
						out[s] = fset.Position(n.Pos()).String()
					}
				}
			case *ast.CompositeLit:
				// notice titles and texts: localNotice translates a literal
				// as a whole, a built one by the literal part before ": "
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "notice" {
					for _, e := range n.Elts {
						kv, ok := e.(*ast.KeyValueExpr)
						if k, _ := kv.Key.(*ast.Ident); !ok || k == nil || (k.Name != "Title" && k.Name != "Text") {
							continue
						}
						v := kv.Value
						whole := true
						for {
							b, ok := v.(*ast.BinaryExpr)
							if !ok {
								break
							}
							v, whole = b.X, false
						}
						if s, ok := lit(v); ok {
							head, _, cut := strings.Cut(s, ": ")
							if !cut && !whole {
								continue // a text built from parts without a fixed head is data
							}
							out[head] = fset.Position(n.Pos()).String()
						}
					}
				}
				if id, ok := n.Type.(*ast.Ident); ok && (id.Name == "userError" || id.Name == "fieldError") {
					for _, e := range n.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							e = kv.Value
						}
						if s, ok := lit(e); ok && (id.Name != "fieldError" || strings.ContainsAny(s, " :")) {
							out[s] = fset.Position(n.Pos()).String()
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// germanKeys are the texts the server shows that need a German entry.
func germanKeys(t *testing.T) map[string]string {
	t.Helper()
	keys := map[string]string{}
	re := regexp.MustCompile(`\{\{t ("(?:[^"\\]|\\.)*")\}\}`)
	files, _ := fs.Glob(webFS, "web/*.html")
	for _, f := range files {
		b, _ := fs.ReadFile(webFS, f)
		for _, m := range re.FindAllSubmatch(b, -1) {
			k, err := strconv.Unquote(string(m[1]))
			if err != nil {
				t.Fatal(err)
			}
			keys[k] = f
		}
	}
	for _, l := range typeLabels {
		keys[l] = "type label"
	}
	for _, l := range auditActions {
		keys[l] = "audit action"
	}
	for _, l := range commandLabels {
		keys[l] = "command label"
	}
	for _, f := range api.EventFormats {
		keys[f] = "agent event"
	}
	for _, e := range notifyEvents {
		keys[e.Label] = "notification event"
	}
	for _, s := range notifyTexts {
		keys[s] = "notification"
	}
	for s, pos := range literalProblems(t) {
		keys[s] = pos
	}
	return keys
}

// Every text the server shows has a German entry.
func TestGermanCatalogComplete(t *testing.T) {
	for k, where := range germanKeys(t) {
		if _, ok := deCatalog[k]; !ok {
			t.Errorf("%s: missing German text for %q", where, k)
		}
	}
}

// schemaHintTexts are the English texts of the schema hints; German comes
// with them, the other languages translate them through the catalogs.
func schemaHintTexts() []string {
	var out []string
	add := func(t tr) {
		if t[0] != "" {
			out = append(out, t[0])
		}
	}
	for _, hints := range schemaHints {
		for _, x := range hints {
			add(x.T)
			add(x.D)
			add(x.Sec)
			for _, e := range x.EnumT {
				add(e)
			}
		}
	}
	return out
}

var formatVerbs = regexp.MustCompile(`%(?:\[\d+\])?[sdvqx]`)

// French, Spanish, Italian and Russian have every German text and every
// schema hint, with the same format verbs, and nothing else.
func TestCatalogsComplete(t *testing.T) {
	want := map[string]bool{}
	for k := range deCatalog {
		want[k] = true
	}
	for _, s := range schemaHintTexts() {
		want[s] = true
	}
	verbs := func(s string) int { return len(formatVerbs.FindAllString(s, -1)) }
	for _, l := range langs[2:] {
		for k := range want {
			v, ok := catalogs[l][k]
			switch {
			case !ok:
				t.Errorf("%s: missing text for %q", l, k)
			case strings.TrimSpace(v) == "":
				t.Errorf("%s: empty text for %q", l, k)
			case verbs(v) != verbs(k):
				t.Errorf("%s: format verbs of %q differ: %q", l, k, v)
			}
		}
		for k := range catalogs[l] {
			if !want[k] {
				t.Errorf("%s: text %q is used nowhere", l, k)
			}
		}
	}
}

func TestRequestLang(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Language", "pt-BR, fr-CH;q=0.9, de;q=0.8, en;q=0.5")
	if requestLang(r) != "fr" {
		t.Fatal("Accept-Language not honoured")
	}
	r.Header.Set("Cookie", langCookie+"=ru")
	if requestLang(r) != "ru" {
		t.Fatal("cookie must win")
	}
	r.Header.Set("Cookie", langCookie+"=xx")
	if requestLang(r) != "fr" {
		t.Fatal("unknown cookie value must be ignored")
	}
	w := httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/lang/it", nil)
	r.SetPathValue("lang", "it")
	r.Header.Set("Referer", "https://evil.example/x")
	(&Server{}).setLang(w, r)
	if loc := w.Header().Get("Location"); loc != "/" {
		t.Fatalf("open redirect: %q", loc)
	}
	w = httptest.NewRecorder()
	r.SetPathValue("lang", "xx")
	(&Server{}).setLang(w, r)
	if w.Code != 404 {
		t.Fatalf("unknown language: %d", w.Code)
	}
}

// Problem details of the admin API come in the caller's language.
func TestProblemLanguage(t *testing.T) {
	w := httptest.NewRecorder()
	w.Header().Set("Content-Language", "de")
	problem(w, 404, "not found")
	var p struct{ Detail string }
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Detail != deCatalog["not found"] {
		t.Fatalf("detail %q, %v", p.Detail, err)
	}
	w = httptest.NewRecorder()
	problem(w, 404, "not found")
	if !strings.Contains(w.Body.String(), `"detail":"not found"`) {
		t.Fatal(w.Body.String())
	}
}

// The tunnel events of the agent (wgtunnel.go, wgcoexist.go) are found by
// their key, not by a shorter format with the same start, and come in German.
func TestTunnelEventText(t *testing.T) {
	for want, text := range map[string]string{
		"management_tunnel_not_up":            "management tunnel limdm0 not up: no key",
		"management_tunnel_filter_not_loaded": "management tunnel limdm0: inbound filter not loaded: nft: exit 1",
		"management_tunnel_nm_dropin":         "management tunnel limdm0: NetworkManager drop in: read only file system",
		"management_tunnel_mark_not_set":      "management tunnel limdm0: firewall mark not set: operation not permitted",
		"management_tunnel_bypass_not_set":    "management tunnel limdm0: routing past other VPNs not set up, another VPN may carry or block its UDP to 203.0.113.7: exit status 2",
		"management_tunnel_restored":          "management tunnel limdm0: policy rule 42 (from all fwmark 0x1092 lookup 4242), the firewall mark 0x1092 removed since the last check (another program or the network configuration), restored",
		"management_tunnel_nm_managed":        "management tunnel limdm0: NetworkManager still manages it (state connected) although /etc/NetworkManager/conf.d/90-limdm.conf marks it unmanaged: overridden by /etc/NetworkManager/conf.d/99-x.conf (unmanaged-devices= replaces the list, unmanaged-devices+= adds to it)",
		"management_tunnel_rpfilter_skip":     "management tunnel limdm0: its UDP to 203.0.113.7 goes through the other VPN, not past it on wlan0: the reverse path filter of wlan0 is strict (rp_filter=1) and the table inet limdm_tunnel, which marks the hub's answers, is not loaded (nftables missing?)",
		"management_tunnel_bypass_fallback":   "management tunnel limdm0 got no handshake within 3m0s with its UDP routed past the other VPN (203.0.113.7 via 192.168.1.1 dev wlan0): trying again through the other VPN; kept while it works, until the endpoint or uplink changes, for at most 24h0m0s",
		"management_tunnel_retry_refused":     "management tunnel limdm0 got no handshake within 3m0s: trying the tunnel the server sent last (endpoint hub.example.com:51820)",
		"management_tunnel_back_to_last":      "management tunnel from the server (endpoint hub.example.com:51820) got no handshake within 3m0s: back to the last working tunnel (endpoint old.example.com:51820)",
		"management_tunnel_refused":           "management tunnel from the server refused: bad key",
		"management_tunnel_not_stored":        "management tunnel not stored in agent.json: disk full",
		"management_tunnel_lan_server":        "management tunnel: the server address 10.0.0.1 lies in the network 10.0.0.0/24: that address of the local network is reached through limdm0 instead (a gateway or DNS server there stops working); IT should choose a WireGuard pool no device network uses",
		"management_tunnel_lan_device":        "management tunnel: the device's tunnel address 10.0.0.5 lies in the network 10.0.0.0/24: hosts there may reach the device at that address; IT should choose a WireGuard pool no device network uses",
	} {
		k, p, out := eventText("de", text)
		if k != want || out != api.FormatEvent(deCatalog[api.EventFormats[want]], p) || !strings.HasPrefix(out, "Verwaltungstunnel") {
			t.Errorf("%s: %q %q %q", want, k, p, out)
		}
	}
}

// Agent events and notifications come in the reader's language.
func TestEventAndNoticeText(t *testing.T) {
	k, p, out := eventText("de", "declarations updated (token 7)")
	if k != "declarations_updated_token" || len(p) != 1 || out != api.FormatEvent(deCatalog["declarations updated (token %s)"], p) || !strings.Contains(out, "7") {
		t.Fatalf("%q %q %q", k, p, out)
	}
	if _, _, out := eventText("de", "an unknown line"); out != "an unknown line" {
		t.Fatal(out)
	}
	n := localNotice("de", notice{Title: "Command failed: wipe", Text: "A new device joined the fleet."})
	if n.Title != deCatalog["Command failed"]+": wipe" || n.Text != deCatalog["A new device joined the fleet."] {
		t.Fatalf("%+v", n)
	}
}
