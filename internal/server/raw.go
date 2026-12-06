package server

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/retyc/retyc-paste/internal/paste"
)

// passwordHeader carries the optional password of a raw text/plain create.
// It is never accepted in the query string, which ends up in proxy logs.
const (
	passwordHeader = "X-Paste-Password"
	titleHeader    = "X-Paste-Title"
	languageHeader = "X-Paste-Language"
)

// handleCreateRaw creates a server-encrypted paste from a text/plain body
// (docs/SPEC.md §4): `curl --data-binary @notes.txt <host>/api/v1/pastes`
// prints the share URL.
func (s *Server) handleCreateRaw(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Accept")
	q := r.URL.Query()
	for name := range q {
		switch name {
		case "expires", "burn":
		case "password":
			badRequest(w, "invalid_request", "send the password in the "+passwordHeader+" header, never in the URL")
			return
		default:
			badRequest(w, "invalid_request", "unknown query parameter "+strconv.Quote(name)+": use expires and burn")
			return
		}
	}
	burn := false
	if v := q.Get("burn"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			badRequest(w, "invalid_request", "burn must be 1, true, 0 or false")
			return
		}
		burn = b
	}
	password := r.Header.Get(passwordHeader)
	if !utf8.ValidString(password) {
		badRequest(w, "invalid_password", passwordHeader+" must be valid UTF-8")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxSize))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "paste exceeds the maximum size of "+
				strconv.FormatInt(s.cfg.MaxSize, 10)+" bytes")
			return
		}
		badRequest(w, "invalid_request", "could not read the request body")
		return
	}
	created, err := s.createPlain(r.Context(), paste.PlainInput{
		Text:             string(body),
		Title:            r.Header.Get(titleHeader),
		Language:         r.Header.Get(languageHeader),
		Password:         password,
		BurnAfterReading: burn,
		ExpiresIn:        q.Get("expires"),
	})
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	resp := s.createdResponse(r, created)
	w.Header().Set("Cache-Control", "no-store")
	if prefersJSON(r.Header.Get("Accept")) {
		writeJSON(w, http.StatusCreated, resp)
		return
	}
	// No Location header: the share URL is useless without its #key, and a
	// fragment in a header only ends up in logs.
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Delete-Token", resp.DeleteToken)
	expires := "never"
	if resp.ExpiresAt != nil {
		expires = resp.ExpiresAt.UTC().Format(time.RFC3339)
	}
	h.Set("X-Expires-At", expires)
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, resp.URL+"\n")
}

// prefersJSON reports whether an Accept header ranks application/json
// strictly above text/plain. Ties (e.g. curl's "*/*" or no header) choose
// text/plain.
func prefersJSON(accept string) bool {
	return acceptQuality(accept, "application", "json") > acceptQuality(accept, "text", "plain")
}

// acceptQuality returns the q-value the Accept header gives to type/sub,
// using the most specific matching range (RFC 9110 §12.5.1). An empty
// header accepts everything.
func acceptQuality(accept, typ, sub string) float64 {
	if strings.TrimSpace(accept) == "" {
		return 1
	}
	best, q := -1, 0.0
	for part := range strings.SplitSeq(accept, ",") {
		mt, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		t, st, _ := strings.Cut(mt, "/")
		spec := 0
		switch {
		case t == typ && st == sub:
			spec = 2
		case t == typ && st == "*":
			spec = 1
		case t == "*" && st == "*":
			spec = 0
		default:
			continue
		}
		if spec <= best {
			continue
		}
		v := 1.0
		if s, ok := params["q"]; ok {
			if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 && f <= 1 {
				v = f
			}
		}
		best, q = spec, v
	}
	return q
}
