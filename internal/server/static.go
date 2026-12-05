package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/store"
)

const (
	cacheImmutable = "public, max-age=31536000, immutable"
	cachePage      = "no-cache"
	cacheRootFile  = "public, max-age=3600"
)

// originPlaceholder is written by the frontend build where an absolute URL
// needs the instance origin (canonical, Open Graph, sitemap...), unknown at
// build time. loadStatic replaces it with the configured public URL.
const originPlaceholder = "%%ORIGIN%%"

// versionPlaceholder is written by the frontend build where the server version
// is shown (footer). loadStatic replaces it in root HTML pages.
const versionPlaceholder = "%%VERSION%%"

// extraTypes covers extensions missing from some mime tables.
var extraTypes = map[string]string{
	".ico":         "image/x-icon",
	".webmanifest": "application/manifest+json",
	".xml":         "application/xml; charset=utf-8",
	".txt":         "text/plain; charset=utf-8",
}

// fallbackHTML is served when the frontend has not been built.
const fallbackHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>retyc-paste</title></head>
<body><h1>retyc-paste</h1>
<p>The web frontend is not built. The REST API is available under <code>/api/v1</code>.</p>
<p>Powered by <a href="https://retyc.com/">Retyc</a>.</p></body></html>
`

// variant is one encoding of a file.
type variant struct {
	data []byte
	etag string
}

type asset struct {
	ctype string
	plain variant
	br    *variant
	gz    *variant
}

// static is an in-memory copy of the built frontend with precompressed siblings.
type static struct {
	files map[string]*asset
}

func newVariant(data []byte, suffix string) variant {
	sum := sha256.Sum256(data)
	return variant{data: data, etag: `"` + hex.EncodeToString(sum[:12]) + suffix + `"`}
}

// loadStatic loads the built frontend into memory. origin (for example
// "https://paste.example.com", or "" when the public URL is not configured)
// replaces the origin placeholder in root text files; see withOrigin. version
// replaces the version placeholder in root HTML pages; see withVersion. head,
// when not empty, is inserted before </head> in every root HTML page.
func loadStatic(fsys fs.FS, origin, version, head string) (*static, error) {
	st := &static{files: make(map[string]*asset)}
	if fsys == nil {
		return st, nil
	}
	compressed := make(map[string][]byte)
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasPrefix(path.Base(name), ".") {
			return nil
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		if strings.HasSuffix(name, ".br") || strings.HasSuffix(name, ".gz") {
			compressed[name] = data
			return nil
		}
		ctype := extraTypes[path.Ext(name)]
		if ctype == "" {
			ctype = mime.TypeByExtension(path.Ext(name))
		}
		if ctype == "" {
			ctype = http.DetectContentType(data)
		}
		st.files[name] = &asset{ctype: ctype, plain: newVariant(data, "")}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for name, data := range compressed {
		base, enc := name[:len(name)-3], name[len(name)-2:]
		a, ok := st.files[base]
		if !ok {
			// Orphan archive: serve as a regular file.
			st.files[name] = &asset{ctype: mime.TypeByExtension(path.Ext(name)), plain: newVariant(data, "")}
			continue
		}
		v := newVariant(data, "-"+enc)
		if enc == "br" {
			a.br = &v
		} else {
			a.gz = &v
		}
	}
	if err := st.withOrigin(origin); err != nil {
		return nil, err
	}
	if err := st.withVersion(version); err != nil {
		return nil, err
	}
	if err := st.withHead(head); err != nil {
		return nil, err
	}
	return st, nil
}

// withOrigin replaces the origin placeholder in the root text files (pages,
// sitemap.xml, robots.txt...); see setData for their compressed variants.
//
// Without an origin, absolute URLs become root-relative, the sitemap is not
// served (it requires absolute URLs) and robots.txt loses its Sitemap line.
func (st *static) withOrigin(origin string) error {
	placeholder := []byte(originPlaceholder)
	for name, a := range st.files {
		if strings.HasPrefix(name, "assets/") || !bytes.Contains(a.plain.data, placeholder) {
			continue
		}
		if origin == "" && name == "sitemap.xml" {
			delete(st.files, name)
			continue
		}
		data := a.plain.data
		if origin == "" && name == "robots.txt" {
			data = dropLines(data, placeholder)
		}
		if err := a.setData(bytes.ReplaceAll(data, placeholder, []byte(origin))); err != nil {
			return err
		}
	}
	return nil
}

// withVersion replaces the version placeholder in root HTML pages with the
// display form of version: "v1.2.3" for a release, as is otherwise ("dev").
func (st *static) withVersion(version string) error {
	placeholder := []byte(versionPlaceholder)
	display := []byte(html.EscapeString(displayVersion(version)))
	for name, a := range st.files {
		if strings.HasPrefix(name, "assets/") || !strings.HasPrefix(a.ctype, "text/html") ||
			!bytes.Contains(a.plain.data, placeholder) {
			continue
		}
		if err := a.setData(bytes.ReplaceAll(a.plain.data, placeholder, display)); err != nil {
			return err
		}
	}
	return nil
}

// displayVersion prefixes release versions with "v".
func displayVersion(version string) string {
	switch {
	case version == "":
		return "dev"
	case version[0] >= '0' && version[0] <= '9':
		return "v" + version
	default:
		return version
	}
}

// withHead inserts head before the first </head> of every root HTML page.
func (st *static) withHead(head string) error {
	if head == "" {
		return nil
	}
	end := []byte("</head>")
	for name, a := range st.files {
		if strings.HasPrefix(name, "assets/") || !strings.HasPrefix(a.ctype, "text/html") {
			continue
		}
		i := bytes.Index(a.plain.data, end)
		if i < 0 {
			continue
		}
		data := make([]byte, 0, len(a.plain.data)+len(head))
		data = append(append(append(data, a.plain.data[:i]...), head...), a.plain.data[i:]...)
		if err := a.setData(data); err != nil {
			return err
		}
	}
	return nil
}

// setData replaces the content of a file rewritten at startup. Its build-time
// compressed variants no longer match, so a gzip variant is rebuilt once here
// (fast enough for a few small files, keeps the ETag tied to the served bytes)
// and brotli is dropped.
func (a *asset) setData(data []byte) error {
	a.plain = newVariant(data, "")
	a.br = nil
	a.gz = nil
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(data); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if buf.Len() < len(data) {
		v := newVariant(buf.Bytes(), "-gz")
		a.gz = &v
	}
	return nil
}

// headScript renders the configured head script tag, or "" when disabled.
func headScript(src string, attrs []config.Attr) string {
	if src == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<script defer src="`)
	b.WriteString(html.EscapeString(src))
	b.WriteByte('"')
	for _, at := range attrs {
		b.WriteByte(' ')
		b.WriteString(at.Name)
		b.WriteString(`="`)
		b.WriteString(html.EscapeString(at.Value))
		b.WriteByte('"')
	}
	b.WriteString("></script>")
	return b.String()
}

// dropLines removes the lines of data that contain sub.
func dropLines(data, sub []byte) []byte {
	var out []byte
	for line := range bytes.Lines(data) {
		if !bytes.Contains(line, sub) {
			out = append(out, line...)
		}
	}
	return out
}

func (st *static) has(name string) bool { _, ok := st.files[name]; return ok }

// acceptsEncoding reports whether the Accept-Encoding header allows enc.
func acceptsEncoding(header, enc string) bool {
	for part := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), enc) {
			continue
		}
		params = strings.ReplaceAll(params, " ", "")
		return params != "q=0" && params != "q=0.0" && params != "q=0.00" && params != "q=0.000"
	}
	return false
}

// serve writes a static asset with status, negotiating precompressed variants.
func (st *static) serve(w http.ResponseWriter, r *http.Request, a *asset, status int, cacheControl string) {
	v := &a.plain
	h := w.Header()
	if a.br != nil || a.gz != nil {
		h.Add("Vary", "Accept-Encoding")
		ae := r.Header.Get("Accept-Encoding")
		switch {
		case a.br != nil && acceptsEncoding(ae, "br"):
			v = a.br
			h.Set("Content-Encoding", "br")
		case a.gz != nil && acceptsEncoding(ae, "gzip"):
			v = a.gz
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("Content-Type", a.ctype)
	h.Set("Cache-Control", cacheControl)
	if status != http.StatusOK {
		writeBody(w, r, status, v.data)
		return
	}
	h.Set("ETag", v.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(v.data))
}

func writeBody(w http.ResponseWriter, r *http.Request, status int, data []byte) {
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// servePage serves an HTML page, or the fallback page if the frontend is missing.
func (s *Server) servePage(w http.ResponseWriter, r *http.Request, name string, status int) {
	s.originTrial(w.Header())
	if a, ok := s.static.files[name]; ok {
		s.static.serve(w, r, a, status, cachePage)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", cachePage)
	writeBody(w, r, status, []byte(fallbackHTML))
}

// originTrial adds the configured Origin Trial tokens (WebMCP) to an HTML response.
func (s *Server) originTrial(h http.Header) {
	for _, t := range s.cfg.WebMCPOriginTrial {
		h.Add("Origin-Trial", t)
	}
}

func (s *Server) page(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.servePage(w, r, name, http.StatusOK) }
}

func (s *Server) notFoundPage(w http.ResponseWriter, r *http.Request) {
	if s.static.has("404.html") {
		s.servePage(w, r, "404.html", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writeBody(w, r, http.StatusNotFound, []byte("404 page not found\n"))
}

func (s *Server) handlePastePage(w http.ResponseWriter, r *http.Request) {
	// Paste links must never show up in search results. The header works even when a
	// crawler only follows a shared link, which is why robots.txt does not block /p/.
	w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	if !store.ValidID(r.PathValue("id")) {
		s.notFoundPage(w, r)
		return
	}
	// The page is static: whether the paste exists is checked by the frontend
	// through the API, so a burn-after-reading paste is not consumed here.
	s.servePage(w, r, "paste.html", http.StatusOK)
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if a, ok := s.static.files[name]; ok && strings.HasPrefix(name, "assets/") {
		s.static.serve(w, r, a, http.StatusOK, cacheImmutable)
		return
	}
	s.notFoundPage(w, r)
}

// handleRootFile serves other files of the build (favicon.svg, robots.txt...)
// and the 404 page for anything else.
func (s *Server) handleRootFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if a, ok := s.static.files[name]; ok {
		if strings.HasPrefix(a.ctype, "text/html") {
			s.originTrial(w.Header())
		}
		s.static.serve(w, r, a, http.StatusOK, cacheRootFile)
		return
	}
	s.notFoundPage(w, r)
}
