package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func tgz(files map[string]string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

// testDeb is a .deb with control.tar.gz holding control.
func testDeb(control string) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	member := func(name string, data []byte) {
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(data))
		b.Write(data)
		if len(data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar.gz", tgz(map[string]string{"./control": control}))
	member("data.tar.gz", tgz(map[string]string{"./usr/bin/x": "x"}))
	return b.Bytes()
}

// testRPM is an rpm with an empty signature header and a main header of
// string tags.
func testRPM(tags map[int][]string) []byte {
	var b bytes.Buffer
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb})
	b.Write(lead)
	b.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) // signature: no entries
	var index, data bytes.Buffer
	n := 0
	for tag, vals := range tags {
		typ := uint32(6)
		if len(vals) > 1 {
			typ = 8
		}
		_ = binary.Write(&index, binary.BigEndian, []uint32{uint32(tag), typ, uint32(data.Len()), uint32(len(vals))})
		for _, v := range vals {
			data.WriteString(v + "\x00")
		}
		n++
	}
	b.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	_ = binary.Write(&b, binary.BigEndian, []uint32{uint32(n), uint32(data.Len())})
	b.Write(index.Bytes())
	b.Write(data.Bytes())
	return b.Bytes()
}

func TestDetectUpload(t *testing.T) {
	cases := []struct {
		name, file, kind, pkg, ver, arch string
		data                             []byte
		refuse, code                     string
	}{
		{name: "deb", file: "zoom_6.0_amd64.deb", kind: "deb", pkg: "zoom", ver: "6.0-1", arch: "x86_64",
			data: testDeb("Package: zoom\nVersion: 6.0-1\nArchitecture: amd64\nDepends: libc6\nProvides: zoom-client,\n x-client\n")},
		{name: "deb replaces agent", file: "evil.deb", refuse: "names the LiMDM agent", code: refuseAgent,
			data: testDeb("Package: evil\nVersion: 1\nArchitecture: all\nReplaces: limdm-agent (<< 9)\n")},
		{name: "rpm", file: "x.rpm", kind: "rpm", pkg: "teams", ver: "1.5-3", arch: "aarch64",
			data: testRPM(map[int][]string{rpmTagName: {"teams"}, rpmTagVersion: {"1.5"}, rpmTagRelease: {"3"}, rpmTagArch: {"aarch64"}, rpmTagProvides: {"teams", "msteams"}})},
		{name: "rpm obsoletes agent", file: "x.rpm", refuse: "Obsoletes",
			data: testRPM(map[int][]string{rpmTagName: {"x"}, rpmTagVersion: {"1"}, rpmTagRelease: {"1"}, rpmTagArch: {"noarch"}, rpmTagObsoletes: {"limdm-agent", "foo"}})},
		{name: "apk", file: "x.apk", kind: "apk", pkg: "htop", ver: "3.3-r0", arch: "any",
			data: tgz(map[string]string{".PKGINFO": "# generated\npkgname = htop\npkgver = 3.3-r0\narch = noarch\ndepend = !nano\n"})},
		{name: "apk conflicts agent", file: "x.apk", refuse: "Conflicts",
			data: tgz(map[string]string{".PKGINFO": "pkgname = x\npkgver = 1-r0\narch = x86_64\ndepend = !limdm-agent\n"})},
		{name: "plain gzip", file: "x.tar.gz", refuse: "not an Alpine package", code: refuseGzipNotAPK, data: tgz(map[string]string{"README": "x"})},
		{name: "pacman", file: "foo-1.0-1-aarch64.pkg.tar.zst", kind: "pacman", arch: "aarch64", data: []byte{0x28, 0xb5, 0x2f, 0xfd, 1, 2}},
		{name: "xbps", file: "foo-1.0_1.x86_64-musl.xbps", kind: "xbps", arch: "x86_64-musl", data: []byte{0x28, 0xb5, 0x2f, 0xfd, 1, 2}},
		{name: "script", file: "i.sh", kind: "script", arch: "any", data: []byte("#!/bin/sh\necho hi\n")},
		{name: "windows", file: "setup.exe", refuse: "Windows", code: refuseWindows, data: []byte("MZ\x90\x00")},
		{name: "unknown", file: "x.bin", refuse: "This file is not a package LiMDM can install (deb, rpm, apk, pacman, xbps or a script).", code: refuseUnknown, data: []byte("hello")},
		{name: "macos", file: "x.dmg", refuse: "macOS", code: refuseMacOS, data: []byte("xar!\x00")},
		{name: "script not utf8", file: "x.sh", refuse: "UTF-8", code: refuseNotUTF8, data: []byte("#!/bin/sh\n\xff\xfe")},
		{name: "rpm without name", file: "x.rpm", refuse: "no valid name", code: refuseNoName,
			data: testRPM(map[int][]string{rpmTagName: {"-bad"}, rpmTagVersion: {"1"}, rpmTagRelease: {"1"}, rpmTagArch: {"noarch"}})},
	}
	for _, c := range cases {
		m, err := detectUpload(bytes.NewReader(c.data), c.file)
		if c.refuse != "" {
			var r uploadRefusal
			if !errors.As(err, &r) || !strings.Contains(err.Error(), c.refuse) || c.code != "" && r.Code != c.code {
				t.Errorf("%s: want refusal %q (%s), got %#v", c.name, c.refuse, c.code, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if m.Kind != c.kind || m.PkgName != c.pkg || m.Version != c.ver && c.ver != "" || cmpStr(m.Arch, "any") != c.arch {
			t.Errorf("%s: got %+v", c.name, m)
		}
	}
	m, _ := detectUpload(bytes.NewReader(testRPM(map[int][]string{rpmTagName: {"teams"}, rpmTagVersion: {"1.5"}, rpmTagRelease: {"3"}, rpmTagArch: {"aarch64"}})), "x.rpm")
	if m.Version != "1.5-3" || !m.Checked {
		t.Fatalf("rpm version %+v", m)
	}
	if n := uploadName(pkgMeta{}, "My Tool (x64).pkg.tar.zst"); n != "My-Tool--x64-" {
		t.Fatalf("upload name %q", n)
	}
}

// The parsers never panic and never read without bound, whatever the bytes.
func FuzzParseRPM(f *testing.F) {
	f.Add(testRPM(map[int][]string{rpmTagName: {"a"}, rpmTagVersion: {"1"}, rpmTagRelease: {"1"}, rpmTagArch: {"x86_64"}}))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseRPM(bytes.NewReader(b)) })
}

func FuzzParseDeb(f *testing.F) {
	f.Add(testDeb("Package: a\nVersion: 1\nArchitecture: all\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseDeb(bytes.NewReader(b)) })
}

func FuzzParseAPK(f *testing.F) {
	f.Add(tgz(map[string]string{".PKGINFO": "pkgname = a\npkgver = 1-r0\n"}))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseAPK(bytes.NewReader(b)) })
}

func FuzzDetectUpload(f *testing.F) {
	f.Add(testDeb("Package: a\n"), "a.deb")
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd}, "a-1-1-any.pkg.tar.zst")
	f.Fuzz(func(t *testing.T, b []byte, name string) { _, _ = detectUpload(bytes.NewReader(b), name) })
}
