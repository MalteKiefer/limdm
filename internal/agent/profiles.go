package agent

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// What the desktop app shows besides the status: the declarations in force
// with their settings (like the profiles list on macOS), the CA
// certificates LiMDM installed, and the agent's journal.

// DesktopProfile is one declaration as the user sees it. Secrets are masked.
type DesktopProfile struct {
	Identifier string   `json:"identifier"`
	Type       string   `json:"type"`
	Active     bool     `json:"active"`
	Reasons    []string `json:"reasons,omitempty"`
	Settings   string   `json:"settings"` // indented JSON
}

// DesktopLogLine is one journal entry of the agent or its watchdog.
type DesktopLogLine struct {
	Time  time.Time `json:"time"`
	Level string    `json:"level"` // error | warning | info
	Text  string    `json:"text"`
}

// Masking is deliberately broad: anything that may carry a credential is
// hidden. Script bodies and file contents are never shown, URLs lose their
// user info (proxy credentials). Script params, environment variables of
// root scripts, are hidden as a whole.
var secretWords = []string{"secret", "pass", "pwd", "params", "token", "private", "key", "credential", "auth",
	"psk", "pin", "apikey", "body", "content", "hash", "otp"}

const masked = "••••••"

func secretKey(k string) bool {
	lk := strings.ToLower(k)
	for _, w := range secretWords {
		if strings.Contains(lk, w) {
			return true
		}
	}
	return false
}

// stripUserinfo removes "user:password@" from URLs inside a string value.
func stripUserinfo(s string) string {
	if !strings.Contains(s, "://") || !strings.Contains(s, "@") {
		return s
	}
	if u, err := url.Parse(s); err == nil && u.User != nil {
		u.User = url.User(masked)
		return u.String()
	}
	return s
}

// maskSecrets hides secret looking values at any depth.
func maskSecrets(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if secretKey(k) && x != nil {
				if s, ok := x.(string); ok && s == "" {
					continue
				}
				t[k] = masked
				continue
			}
			t[k] = maskSecrets(x)
		}
	case []any:
		for i := range t {
			t[i] = maskSecrets(t[i])
		}
	case string:
		return stripUserinfo(t)
	}
	return v
}

func (a *Agent) desktopProfiles() []DesktopProfile {
	status := map[string]api.DeclarationStatus{}
	for _, s := range a.declStatus {
		status[s.Identifier] = s
	}
	var out []DesktopProfile
	for _, d := range a.state.Declarations {
		var v any
		settings := ""
		if json.Unmarshal(d.Payload, &v) == nil {
			b, _ := json.MarshalIndent(maskSecrets(v), "", "  ")
			settings = string(b)
		}
		st := status[d.Identifier]
		out = append(out, DesktopProfile{Identifier: d.Identifier, Type: d.Type, Active: st.Active, Reasons: st.Reasons, Settings: settings})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identifier < out[j].Identifier })
	return out
}

// certInfo describes the declared CA certificates as the device holds them
// and the local anchors LiMDM did not write.
func (a *Agent) certInfo() []api.CertInfo {
	dir, ext := "", ""
	if a.host != nil {
		dir, ext, _ = a.host.caAnchors()
	}
	info := certInfoIn(a.pol.Extra.Certificates, dir, ext, p11kitStore(dir)...)
	if a.state.CATrustStale { // the anchor file is there, the trust store rebuild failed: TLS clients do not know it yet
		for i := range info {
			if info[i].Status == "installed" {
				info[i].Status = "missing"
			}
		}
	}
	return info
}

// p11kitStore is where `trust anchor --store` writes on p11-kit systems:
// the parent of the anchors directory (.p11-kit files), next to anchors/
// and blocklist/.
func p11kitStore(anchors string) []string {
	switch anchors {
	case "/etc/pki/ca-trust/source/anchors", "/etc/pki/trust/anchors", "/etc/ca-certificates/trust-source/anchors":
		return []string{filepath.Dir(anchors)}
	case "/usr/local/share/ca-certificates": // Debian: local CAs enabled in /etc/ca-certificates.conf
		return []string{"/usr/share/ca-certificates/extra"}
	}
	return nil
}

// p11kitDistrusted marks a p11-kit object that removes trust instead of adding it.
var p11kitDistrusted = regexp.MustCompile(`(?m)^(x-distrusted: true|trusted: false)\s*$`)

// maxUnmanagedAnchors bounds the local anchors reported.
const maxUnmanagedAnchors = 50

// pemCerts are the certificates of an anchor file: PEM blocks, or one DER
// certificate (p11-kit reads both).
func pemCerts(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		b, rest := pem.Decode(data)
		if b == nil {
			break
		}
		if x, err := x509.ParseCertificate(b.Bytes); err == nil && b.Type == "CERTIFICATE" {
			out = append(out, x)
		}
		data = rest
	}
	if len(out) == 0 {
		if x, err := x509.ParseCertificate(data); err == nil {
			out = append(out, x)
		}
	}
	return out
}

func certInfoIn(certs []api.Certificate, dir, ext string, stores ...string) []api.CertInfo {
	var out []api.CertInfo
	add := func(name, status string, x *x509.Certificate) {
		sum := sha256.Sum256(x.Raw)
		out = append(out, api.CertInfo{Name: name, Status: status, Subject: x.Subject.String(), Issuer: x.Issuer.String(),
			NotBefore: x.NotBefore, NotAfter: x.NotAfter, SHA256: hex.EncodeToString(sum[:])})
	}
	for _, c := range certs {
		b, _ := pem.Decode([]byte(c.PEM))
		if b == nil {
			continue
		}
		x, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			continue
		}
		status := ""
		if dir != "" {
			status = "missing"
			for _, have := range pemCerts([]byte(readFile(filepath.Join(dir, "limdm-"+c.Name+ext)))) {
				if bytes.Equal(have.Raw, x.Raw) {
					status = "installed"
				}
			}
		}
		add(c.Name, status, x)
	}
	if dir == "" {
		return out
	}
	n := 0
	for i, d := range append([]string{dir}, stores...) {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if i == 0 && strings.HasPrefix(e.Name(), "limdm-") || !e.Type().IsRegular() && e.Type()&os.ModeSymlink == 0 {
				continue
			}
			if st, err := os.Stat(filepath.Join(d, e.Name())); err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
				continue
			}
			data := readFile(filepath.Join(d, e.Name()))
			if p11kitDistrusted.MatchString(data) {
				continue
			}
			name := e.Name()
			if i > 0 {
				name = filepath.Join(d, name)
			}
			for _, x := range pemCerts([]byte(data)) {
				if n++; n > maxUnmanagedAnchors {
					return out
				}
				add(name, "unmanaged", x)
			}
		}
	}
	return out
}

// agentJournal returns the latest entries of the agent and its watchdog.
func agentJournal(n int) []DesktopLogLine {
	if runit() {
		return svlogdLines(readTail(agentLogFile, 1<<20), n)
	}
	out, err := run(10*time.Second, "journalctl", "-u", agentUnit, "-u", "limdm-watchdog.service",
		"-n", strconv.Itoa(n), "-o", "json", "--all", "--output-fields=MESSAGE,PRIORITY", "--no-pager", "-q") // --all: long messages are not null
	if err != nil {
		return nil
	}
	var lines []DesktopLogLine
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var e struct {
			Realtime string `json:"__REALTIME_TIMESTAMP"`
			Priority string `json:"PRIORITY"`
			Message  any    `json:"MESSAGE"`
		}
		if json.Unmarshal([]byte(l), &e) != nil {
			continue
		}
		msg, ok := e.Message.(string)
		if !ok {
			continue // binary message
		}
		us, _ := strconv.ParseInt(e.Realtime, 10, 64)
		p, _ := strconv.Atoi(e.Priority)
		lines = append(lines, agentLogLine(time.UnixMicro(us), p, msg))
	}
	return lines
}

// agentLogLine is one agent log line at a syslog priority; a JSON line
// (slog) shows its message and attributes and sets the level itself.
func agentLogLine(t time.Time, prio int, msg string) DesktopLogLine {
	line := DesktopLogLine{Time: t, Level: "info", Text: msg}
	switch {
	case prio <= 3:
		line.Level = "error"
	case prio == 4:
		line.Level = "warning"
	}
	// the agent logs JSON (slog): show the message and its attributes
	if strings.HasPrefix(msg, "{") {
		var j map[string]any
		if json.Unmarshal([]byte(msg), &j) == nil {
			if lv, _ := j["level"].(string); lv == "ERROR" {
				line.Level = "error"
			} else if lv == "WARN" {
				line.Level = "warning"
			}
			var b bytes.Buffer
			fmt.Fprint(&b, j["msg"])
			keys := make([]string, 0, len(j))
			for k := range j {
				if k != "msg" && k != "time" && k != "level" {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(&b, " %s=%v", k, j[k])
			}
			line.Text = b.String()
		}
	}
	if len(line.Text) > 600 {
		line.Text = line.Text[:600]
	}
	return line
}
