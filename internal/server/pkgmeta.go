package server

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/maltekiefer/limdm/internal/api"
)

// Package metadata of uploads (C4): the server reads rpm headers, apk
// (gzip tar with .PKGINFO) and deb with control.tar.gz with the standard
// library only, every read bounded. Other formats (pacman, xbps, deb with
// xz or zstd control) are checked on the device; their arch comes from the
// file name as a suggestion. The device's preflight is the control: this
// fills the console and refuses packages that name the agent.

// pkgMeta is what the server found in an upload.
type pkgMeta struct {
	Kind      string   `json:"-"`
	PkgName   string   `json:"pkgname,omitempty"`
	Version   string   `json:"version,omitempty"`
	Arch      string   `json:"-"` // uname machine, "any" for noarch, "" unknown
	Families  []string `json:"-"`
	Obsoletes []string `json:"obsoletes,omitempty"`
	Conflicts []string `json:"conflicts,omitempty"`
	Replaces  []string `json:"replaces,omitempty"`
	Provides  []string `json:"provides,omitempty"`
	Checked   bool     `json:"-"` // the server parsed the metadata
}

// metaLimit bounds what a parser reads of an upload.
const metaLimit = 64 << 20

var errNotPackage = errors.New("not a package")

// uploadRefusal is a plain words refusal of an upload's content; Code
// (the problem's code) lets the console show it in the user's language.
type uploadRefusal struct{ Code, Msg string }

func (e uploadRefusal) Error() string { return e.Msg }

// Upload refusal codes (problem code of a 422).
const (
	refuseWindows    = "windows"
	refuseMacOS      = "macos"
	refuseUnknown    = "unknown"
	refuseNoName     = "no_name"
	refuseAgent      = "agent_conflict"
	refuseGzipNotAPK = "gzip_not_apk"
	refuseNotUTF8    = "not_utf8"
)

// detectUpload decides the kind of an upload from its first bytes (head)
// and name, then reads its metadata from r (the whole file).
func detectUpload(r io.ReadSeeker, filename string) (pkgMeta, error) {
	head := make([]byte, 512)
	n, _ := io.ReadFull(r, head)
	head = head[:n]
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return pkgMeta{}, err
	}
	name := strings.ToLower(path.Base(filename))
	var m pkgMeta
	var err error
	switch {
	case bytes.HasPrefix(head, []byte("!<arch>\ndebian")):
		m, err = parseDeb(io.LimitReader(r, metaLimit))
		m.Kind, m.Families = "deb", []string{"debian"}
	case bytes.HasPrefix(head, []byte{0xed, 0xab, 0xee, 0xdb}):
		m, err = parseRPM(io.LimitReader(r, metaLimit))
		m.Kind = "rpm" // fedora, suse or both: the admin chooses
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		if m, err = parseAPK(io.LimitReader(r, metaLimit)); errors.Is(err, errNotPackage) {
			return m, uploadRefusal{refuseGzipNotAPK, "This is a gzip archive, not an Alpine package (.apk with .PKGINFO)."}
		}
		m.Kind, m.Families = "apk", []string{"alpine"}
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}), bytes.HasPrefix(head, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		m = archFromName(name)
	case bytes.HasPrefix(head, []byte("#!")):
		if !utf8.Valid(head) {
			return m, uploadRefusal{refuseNotUTF8, "A script must be UTF-8 text."}
		}
		m.Kind = "script"
	case strings.HasSuffix(name, ".flatpak"): // a GVariant bundle; flatpak checks it on the device
		m.Kind = "flatpak"
	case bytes.HasPrefix(head, []byte("MZ")):
		return m, uploadRefusal{refuseWindows, "This is a Windows program. LiMDM installs Linux packages (deb, rpm, apk, pacman, xbps)."}
	case bytes.HasPrefix(head, []byte{0xcf, 0xfa, 0xed, 0xfe}), bytes.HasPrefix(head, []byte("xar!")), bytes.HasPrefix(head, []byte{0x78, 0x01, 0x73, 0x0d}):
		return m, uploadRefusal{refuseMacOS, "This is a macOS file. LiMDM installs Linux packages (deb, rpm, apk, pacman, xbps)."}
	default:
		return m, uploadRefusal{refuseUnknown, "This file is not a package LiMDM can install (deb, rpm, apk, pacman, xbps or a script)."}
	}
	if err != nil {
		return m, uploadRefusal{"", "The package metadata cannot be read: " + err.Error()}
	}
	if m.Checked && !validPkgName(m.PkgName) {
		return m, uploadRefusal{refuseNoName, "The package has no valid name in its metadata."}
	}
	if names := agentNamed(m); names != "" {
		return m, uploadRefusal{refuseAgent, "The package names the LiMDM agent in its metadata (" + names + "); it could remove or replace the agent."}
	}
	return m, nil
}

var pkgNameMetaRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._@-]{0,127}$`)

func validPkgName(n string) bool { return pkgNameMetaRe.MatchString(n) }

// agentNamed lists where a package's metadata names the agent.
func agentNamed(m pkgMeta) string {
	var out []string
	for _, f := range []struct {
		what  string
		names []string
	}{{"Name", []string{m.PkgName}}, {"Obsoletes", m.Obsoletes}, {"Conflicts", m.Conflicts}, {"Replaces", m.Replaces}, {"Provides", m.Provides}} {
		if slices.ContainsFunc(f.names, func(n string) bool { return strings.EqualFold(n, "limdm-agent") || strings.EqualFold(n, "limdm") }) {
			out = append(out, f.what)
		}
	}
	return strings.Join(out, ", ")
}

// archFromName suggests kind, families and arch of a pacman or xbps
// package from its name (name-ver-rel-arch.pkg.tar.zst, name-ver_rev.arch.xbps).
func archFromName(name string) pkgMeta {
	if base, ok := strings.CutSuffix(name, ".xbps"); ok {
		m := pkgMeta{Kind: "xbps", Families: []string{"void"}}
		if i := strings.LastIndexByte(base, '.'); i > 0 {
			m.Arch = normArch(base[i+1:])
		}
		return m
	}
	m := pkgMeta{Kind: "pacman", Families: []string{"arch"}}
	if i := strings.Index(name, ".pkg.tar"); i > 0 {
		if j := strings.LastIndexByte(name[:i], '-'); j > 0 {
			m.Arch = normArch(name[j+1 : i])
		}
	}
	return m
}

// normArch maps package arch names to uname machine names; a musl build
// keeps its -musl suffix (x86_64-musl).
func normArch(a string) string {
	if base, ok := strings.CutSuffix(a, "-musl"); ok {
		if b := normArch(base); b != "" && b != "any" {
			return b + "-musl"
		}
		return ""
	}
	switch a {
	case "all", "noarch", "any":
		return "any"
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "i386", "i586", "x86":
		return "i686"
	case "armhf", "armv7", "armv7hl":
		return "armv7l"
	}
	if len(a) > 20 || strings.Trim(a, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
		return ""
	}
	return strings.ReplaceAll(a, "-", "_")
}

// ---- rpm ----

const (
	rpmTagName      = 1000
	rpmTagVersion   = 1001
	rpmTagRelease   = 1002
	rpmTagEpoch     = 1003
	rpmTagArch      = 1022
	rpmTagProvides  = 1047
	rpmTagConflicts = 1054
	rpmTagObsoletes = 1090
)

// parseRPM reads the lead, skips the signature header and reads the main
// header's name, version, arch and dependency names.
func parseRPM(r io.Reader) (pkgMeta, error) {
	var m pkgMeta
	br := bufio.NewReader(r)
	if _, err := io.CopyN(io.Discard, br, 96); err != nil { // lead
		return m, errors.New("short rpm lead")
	}
	if _, err := rpmHeader(br, true); err != nil {
		return m, fmt.Errorf("rpm signature header: %w", err)
	}
	tags, err := rpmHeader(br, false)
	if err != nil {
		return m, fmt.Errorf("rpm header: %w", err)
	}
	first := func(t int) string {
		if v := tags[t]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	m.PkgName, m.Arch = first(rpmTagName), normArch(first(rpmTagArch))
	m.Version = first(rpmTagVersion) + "-" + first(rpmTagRelease)
	if e := first(rpmTagEpoch); e != "" && e != "0" {
		m.Version = e + ":" + m.Version
	}
	m.Provides, m.Conflicts, m.Obsoletes = tags[rpmTagProvides], tags[rpmTagConflicts], tags[rpmTagObsoletes]
	m.Checked = true
	return m, nil
}

// rpmHeader reads one header structure; sig headers are padded to 8 bytes.
// It returns the string tags it knows (epoch as a decimal string).
func rpmHeader(r io.Reader, sig bool) (map[int][]string, error) {
	var intro [16]byte
	if _, err := io.ReadFull(r, intro[:]); err != nil {
		return nil, err
	}
	if !bytes.Equal(intro[:4], []byte{0x8e, 0xad, 0xe8, 0x01}) {
		return nil, errors.New("bad magic")
	}
	nindex, hsize := binary.BigEndian.Uint32(intro[8:]), binary.BigEndian.Uint32(intro[12:])
	if nindex > 4096 || hsize > 32<<20 {
		return nil, errors.New("too large")
	}
	index := make([]byte, nindex*16)
	if _, err := io.ReadFull(r, index); err != nil {
		return nil, err
	}
	data := make([]byte, hsize)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	if sig {
		if pad := (8 - (16+len(index)+len(data))%8) % 8; pad > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(pad)); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	out := map[int][]string{}
	for i := 0; i < len(index); i += 16 {
		tag := int(binary.BigEndian.Uint32(index[i:]))
		typ := binary.BigEndian.Uint32(index[i+4:])
		off, count := binary.BigEndian.Uint32(index[i+8:]), binary.BigEndian.Uint32(index[i+12:])
		switch tag {
		case rpmTagName, rpmTagVersion, rpmTagRelease, rpmTagArch, rpmTagProvides, rpmTagConflicts, rpmTagObsoletes, rpmTagEpoch:
		default:
			continue
		}
		if uint64(off) >= uint64(len(data)) || count == 0 || count > 10000 {
			return nil, fmt.Errorf("tag %d out of range", tag)
		}
		if tag == rpmTagEpoch {
			if typ != 4 || uint64(off)+4 > uint64(len(data)) {
				return nil, errors.New("bad epoch")
			}
			out[tag] = []string{fmt.Sprint(binary.BigEndian.Uint32(data[off:]))}
			continue
		}
		if typ != 6 && typ != 8 && typ != 9 { // string, string array, i18n string
			return nil, fmt.Errorf("tag %d: type %d", tag, typ)
		}
		rest := data[off:]
		for range count {
			end := bytes.IndexByte(rest, 0)
			if end < 0 {
				return nil, fmt.Errorf("tag %d: unterminated", tag)
			}
			out[tag] = append(out[tag], string(rest[:end]))
			rest = rest[end+1:]
			if typ == 6 {
				break
			}
		}
	}
	return out, nil
}

// ---- apk ----

// gunzipLimit caps what a package parser unpacks: a gzip bomb costs CPU
// up to this, not without end.
const gunzipLimit = 256 << 20

// parseAPK reads .PKGINFO from an apk v2 package: concatenated gzip
// streams (signature, control, data) that read as one tar stream.
func parseAPK(r io.Reader) (pkgMeta, error) {
	var m pkgMeta
	zr, err := gzip.NewReader(r)
	if err != nil {
		return m, errNotPackage
	}
	tr := tar.NewReader(io.LimitReader(zr, gunzipLimit))
	for range 64 { // .PKGINFO comes after the signature entries
		h, err := tr.Next()
		if err != nil {
			return m, errNotPackage
		}
		if h.Name != ".PKGINFO" {
			continue
		}
		if h.Size > 1<<20 {
			return m, errors.New(".PKGINFO too large")
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return m, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(line, " = ")
			if !ok || strings.HasPrefix(k, "#") {
				continue
			}
			v = strings.TrimSpace(v)
			switch strings.TrimSpace(k) {
			case "pkgname":
				m.PkgName = v
			case "pkgver":
				m.Version = v
			case "arch":
				m.Arch = normArch(v)
			case "provides":
				m.Provides = append(m.Provides, depName(v))
			case "replaces":
				m.Replaces = append(m.Replaces, depName(v))
			case "depend":
				if c, ok := strings.CutPrefix(v, "!"); ok {
					m.Conflicts = append(m.Conflicts, depName(c))
				}
			}
		}
		m.Checked = true
		return m, nil
	}
	return m, errNotPackage
}

// depName is the package name of a dependency (name>=1.0, so:libc, foo:any).
func depName(d string) string {
	d = strings.TrimSpace(d)
	if i := strings.IndexAny(d, "<>=~ ("); i >= 0 {
		d = d[:i]
	}
	if n, _, ok := strings.Cut(d, ":"); ok && n != "so" && n != "cmd" && n != "pc" {
		d = n // name:arch (Debian multiarch)
	}
	return d
}

// ---- deb ----

// parseDeb walks the ar archive to control.tar.gz and reads its control
// file. A control.tar.xz or .zst is checked on the device only.
func parseDeb(r io.Reader) (pkgMeta, error) {
	var m pkgMeta
	if _, err := io.CopyN(io.Discard, r, 8); err != nil {
		return m, err
	}
	for range 8 {
		var h [60]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return m, errors.New("no control member")
		}
		name := strings.TrimRight(strings.TrimSpace(string(h[:16])), "/")
		var size int64
		if _, err := fmt.Sscan(strings.TrimSpace(string(h[48:58])), &size); err != nil || size < 0 || size > metaLimit || string(h[58:60]) != "`\n" {
			return m, errors.New("bad ar header")
		}
		body := io.LimitReader(r, size)
		switch {
		case name == "control.tar.gz":
			return debControl(body)
		case strings.HasPrefix(name, "control.tar"):
			return m, nil // xz or zstd: checked on the device (MetaChecked false)
		}
		if _, err := io.CopyN(io.Discard, r, size+size%2); err != nil {
			return m, err
		}
	}
	return m, errors.New("no control member")
}

func debControl(r io.Reader) (pkgMeta, error) {
	var m pkgMeta
	zr, err := gzip.NewReader(r)
	if err != nil {
		return m, err
	}
	tr := tar.NewReader(io.LimitReader(zr, gunzipLimit))
	for range 64 {
		h, err := tr.Next()
		if err != nil {
			return m, errors.New("no control file")
		}
		if path.Clean(strings.TrimPrefix(h.Name, "./")) != "control" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			return m, err
		}
		fields := map[string]string{}
		var last string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				if last != "" {
					fields[last] += " " + strings.TrimSpace(line)
				}
				continue
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			last = strings.ToLower(strings.TrimSpace(k))
			fields[last] = strings.TrimSpace(v)
		}
		deps := func(k string) []string {
			var out []string
			for _, alt := range strings.FieldsFunc(fields[k], func(r rune) bool { return r == ',' || r == '|' }) {
				if n := depName(alt); n != "" {
					out = append(out, n)
				}
			}
			return out
		}
		m.PkgName, m.Version, m.Arch = fields["package"], fields["version"], normArch(fields["architecture"])
		m.Provides, m.Replaces = deps("provides"), deps("replaces")
		m.Conflicts = append(deps("conflicts"), deps("breaks")...)
		m.Checked = true
		return m, nil
	}
	return m, errors.New("no control file")
}

// uploadName is the artifacts.name of an upload: the package name, else
// the file name without its extensions, made to fit api.ArtifactNameRe.
func uploadName(m pkgMeta, filename string) string {
	n := m.PkgName
	if n == "" {
		n = path.Base(filename)
		if i := strings.IndexByte(n, '.'); i > 0 {
			n = n[:i]
		}
	}
	n = strings.Map(func(r rune) rune {
		if r < 128 && (r == '.' || r == '_' || r == '+' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return r
		}
		return '-'
	}, n)
	n = strings.TrimLeft(n, "._+-")
	if len(n) > 100 {
		n = n[:100]
	}
	if !api.ArtifactNameRe.MatchString(n) {
		return "upload"
	}
	return n
}
