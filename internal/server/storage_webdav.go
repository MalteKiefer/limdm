package server

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
)

// davStore is a WebDAV folder (Nextcloud, ownCloud, Hetzner Storage Box,
// Apache mod_dav), over https only: PUT streams a file, MKCOL creates the
// folders, PROPFIND lists, DELETE removes. With a user the secret is the
// password (basic auth), without one a bearer token.
type davStore struct {
	base, user, secret string
	client             *http.Client
}

func (d *davStore) url(name string) string {
	var parts []string
	for _, p := range strings.Split(name, "/") {
		if p != "" {
			parts = append(parts, url.PathEscape(p))
		}
	}
	if len(parts) == 0 {
		return d.base
	}
	return d.base + "/" + strings.Join(parts, "/")
}

// do sends a request (storeSend: retries, stall watch); body opens the
// body anew for every attempt (nil: none). A non 2xx answer returns the
// closed response with the error; 404 wraps os.ErrNotExist.
func (d *davStore) do(ctx context.Context, method, u string, body func() io.Reader, size int64, hdr http.Header) (*http.Response, error) {
	return d.send(ctx, method, u, body, size, hdr, nil)
}

// send is do with the effect check of storeSend.
func (d *davStore) send(ctx context.Context, method, u string, body func() io.Reader, size int64, hdr http.Header, done func(context.Context) bool) (*http.Response, error) {
	resp, err := storeSend(ctx, d.client, func(ctx context.Context) (*http.Request, error) {
		var r io.Reader
		if body != nil && size > 0 {
			r = body()
		}
		req, err := http.NewRequestWithContext(ctx, method, u, r)
		if err != nil {
			return nil, err
		}
		req.ContentLength = size
		for k, v := range hdr {
			req.Header[k] = v
		}
		if r != nil && method == http.MethodPut {
			req.Header.Set("Expect", "100-continue") // a refusal (auth, quota) comes before the body
		}
		if d.user != "" {
			req.SetBasicAuth(d.user, d.secret)
		} else if d.secret != "" {
			req.Header.Set("Authorization", "Bearer "+d.secret)
		}
		return req, nil
	}, done)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return resp, objectMissing("WebDAV " + method + ": " + resp.Status)
		}
		return resp, fmt.Errorf("WebDAV %s: %s", method, resp.Status)
	}
	return resp, nil
}

// mkcol creates the configured folder and the folders above name; existing
// ones answer 405 (RFC 4918 9.3.1). A failure on the configured folder
// itself is left to the PUT, which names the real cause (a missing parent
// answers 409, a folder the account may not create 403).
func (d *davStore) mkcol(ctx context.Context, name string) error {
	if resp, err := d.do(ctx, "MKCOL", d.base, nil, 0, nil); err == nil {
		resp.Body.Close()
	}
	dir := ""
	for _, p := range strings.Split(path.Dir(name), "/") {
		if p == "" || p == "." {
			continue
		}
		dir = path.Join(dir, p)
		resp, err := d.do(ctx, "MKCOL", d.url(dir), nil, 0, nil)
		if err != nil && (resp == nil || resp.StatusCode != http.StatusMethodNotAllowed) {
			return err
		}
		if err == nil {
			resp.Body.Close()
		}
	}
	return nil
}

// Put uploads to a staged name next to the archive and moves it into
// place (RFC 4918 9.9, Overwrite: F), so an upload cut off never leaves a
// partial file under an archive name. A failed upload removes the staged
// file.
func (d *davStore) Put(ctx context.Context, name, file string) error {
	if err := d.mkcol(ctx, name); err != nil {
		return err
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	tmp := path.Join(path.Dir(name), ".put-"+path.Base(name))
	hdr := http.Header{"Content-Type": {"application/octet-stream"}}
	resp, err := d.do(ctx, http.MethodPut, d.url(tmp), func() io.Reader { return io.NewSectionReader(f, 0, st.Size()) }, st.Size(), hdr)
	if err == nil {
		resp.Body.Close()
		// Destination is an absolute URI (RFC 4918 10.3); a MOVE repeated
		// after a lost answer finds no source (404) or the archive (412):
		// the archive in place with its size is the success
		resp, err = d.send(ctx, "MOVE", d.url(tmp), nil, 0, http.Header{"Destination": {d.url(name)}, "Overwrite": {"F"}}, d.stored(name, st.Size()))
	}
	if err != nil {
		if r, derr := d.do(context.WithoutCancel(ctx), http.MethodDelete, d.url(tmp), nil, 0, nil); derr == nil {
			r.Body.Close()
		}
		return err
	}
	return resp.Body.Close()
}

// stored checks that name holds size bytes.
func (d *davStore) stored(name string, size int64) func(context.Context) bool {
	return func(ctx context.Context) bool {
		resp, err := d.do(ctx, http.MethodHead, d.url(name), nil, 0, nil)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.ContentLength == size
	}
}

func (d *davStore) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	resp, err := d.do(ctx, http.MethodGet, d.url(name), nil, 0, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func (d *davStore) Delete(ctx context.Context, name string) error {
	resp, err := d.do(ctx, http.MethodDelete, d.url(name), nil, 0, nil)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// davPropstat is one propstat of a PROPFIND response.
type davPropstat struct {
	Status string `xml:"status"`
	Prop   struct {
		Length   int64  `xml:"getcontentlength"`
		Modified string `xml:"getlastmodified"`
		Type     struct {
			Collection *struct{} `xml:"collection"`
		} `xml:"resourcetype"`
	} `xml:"prop"`
}

// davStatusOK reads the status line of a propstat ("HTTP/1.1 200 OK").
func davStatusOK(line string) bool {
	f := strings.Fields(line)
	return len(f) >= 2 && f[1] == "200"
}

const propfindBody = `<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/><d:getlastmodified/><d:resourcetype/></d:prop></d:propfind>`

// List reads the folder of prefix (one level, as backups and the probe
// are stored).
func (d *davStore) List(ctx context.Context, prefix string) ([]blobInfo, error) {
	dir := path.Dir(prefix + "x")
	if dir == "." {
		dir = ""
	}
	hdr := http.Header{"Depth": {"1"}, "Content-Type": {"application/xml"}}
	resp, err := d.do(ctx, "PROPFIND", d.url(dir)+"/", func() io.Reader { return strings.NewReader(propfindBody) }, int64(len(propfindBody)), hdr)
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var ms struct {
		Responses []struct {
			Href      string        `xml:"href"`
			Propstats []davPropstat `xml:"propstat"`
		} `xml:"response"`
	}
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&ms); err != nil {
		return nil, fmt.Errorf("WebDAV list: %w", err)
	}
	var out []blobInfo
	for _, r := range ms.Responses {
		// a response carries one propstat per status: only the properties
		// of the 200 one exist (RFC 4918 14.22), a 404 propstat lists the
		// properties the server does not have, as empty elements
		i := slices.IndexFunc(r.Propstats, func(p davPropstat) bool { return davStatusOK(p.Status) })
		if i < 0 || r.Propstats[i].Prop.Type.Collection != nil {
			continue
		}
		prop := r.Propstats[i].Prop
		href, err := url.PathUnescape(r.Href)
		if err != nil {
			return nil, err
		}
		name := path.Join(dir, path.Base(href))
		if !strings.HasPrefix(name, prefix) || strings.HasPrefix(path.Base(name), ".put-") {
			continue
		}
		// getlastmodified is an HTTP-date (RFC 4918 15.7, RFC 9110 5.6.7)
		mod, _ := http.ParseTime(prop.Modified)
		out = append(out, blobInfo{Name: name, Size: prop.Length, Modified: mod})
	}
	return out, nil
}
