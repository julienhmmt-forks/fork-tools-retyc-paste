package server

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/crypto"
)

// raw posts a text/plain body like `curl --data-binary` does.
func (e *env) raw(t *testing.T, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), "POST", target, strings.NewReader(body))
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	return w
}

// readShareURL fetches and decrypts a share URL through the regular API.
func readShareURL(t *testing.T, e *env, shareURL, password string) (string, pasteResponse) {
	t.Helper()
	c, p := readShareContent(t, e, shareURL, password)
	return c.Text, p
}

// readShareContent is readShareURL returning the title and language too.
func readShareContent(t *testing.T, e *env, shareURL, password string) (crypto.Content, pasteResponse) {
	t.Helper()
	id, key, _, err := ParseShareURL(shareURL)
	if err != nil {
		t.Fatalf("share URL %q: %v", shareURL, err)
	}
	w := e.do(t, "GET", "/api/v1/pastes/"+id, nil, nil)
	if w.Code != 200 {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	p := decode[pasteResponse](t, w)
	ct, _ := base64.RawURLEncoding.DecodeString(p.Ciphertext)
	iv, _ := base64.RawURLEncoding.DecodeString(p.IV)
	salt, _ := base64.RawURLEncoding.DecodeString(p.Salt)
	c, err := crypto.DecryptContent(key, &crypto.Sealed{
		Ciphertext: ct, IV: iv, Salt: salt,
		Flags: crypto.Flags{BurnAfterReading: p.BurnAfterReading, Password: p.Password, Version: p.Version},
	}, password, 0)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	return c, p
}

func TestRawCreate(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.PublicURL, _ = url.Parse("https://paste.example.com") }, nil)
	text := "line 1\nnotes 🔐\n"
	w := e.raw(t, "/api/v1/pastes", text, map[string]string{"Accept": "*/*"})
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	h := w.Header()
	if !strings.HasPrefix(h.Get("Content-Type"), "text/plain") || h.Get("Location") != "" ||
		h.Get("Cache-Control") != "no-store" || len(h.Get("X-Delete-Token")) != 43 {
		t.Fatalf("headers: %v", h)
	}
	if _, err := time.Parse(time.RFC3339, h.Get("X-Expires-At")); err != nil {
		t.Fatalf("X-Expires-At = %q", h.Get("X-Expires-At"))
	}
	body := w.Body.String()
	if !strings.HasPrefix(body, "https://paste.example.com/p/") || !strings.Contains(body, "#") ||
		strings.Count(body, "\n") != 1 || !strings.HasSuffix(body, "\n") {
		t.Fatalf("body = %q", body)
	}
	got, p := readShareURL(t, e, strings.TrimSpace(body), "")
	if got != text || p.BurnAfterReading || p.Password {
		t.Fatalf("read back %q %+v", got, p)
	}
	// The delete token works.
	id, _, _, _ := ParseShareURL(strings.TrimSpace(body))
	if w := e.do(t, "DELETE", "/api/v1/pastes/"+id, nil, map[string]string{"X-Delete-Token": h.Get("X-Delete-Token")}); w.Code != 204 {
		t.Fatalf("delete: %d", w.Code)
	}
}

func TestRawCreateOptions(t *testing.T) {
	e := newEnv(t, nil, nil)
	w := e.raw(t, "/api/v1/pastes?expires=5m&burn=1", "secret", map[string]string{"X-Paste-Password": "pw"})
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	exp, err := time.Parse(time.RFC3339, w.Header().Get("X-Expires-At"))
	if err != nil || exp.Sub(*e.clock) > 5*time.Minute+time.Second || exp.Sub(*e.clock) < 4*time.Minute {
		t.Fatalf("expires %v (%v)", exp, err)
	}
	got, p := readShareURL(t, e, strings.TrimSpace(w.Body.String()), "pw")
	if got != "secret" || !p.BurnAfterReading || !p.Password {
		t.Fatalf("read back %q %+v", got, p)
	}
	if w := e.do(t, "GET", "/api/v1/pastes/"+p.ID, nil, nil); w.Code != 404 {
		t.Fatalf("burned paste read twice: %d", w.Code)
	}

	e = newEnv(t, func(c *config.Config) { c.AllowNever = true }, nil)
	w = e.raw(t, "/api/v1/pastes?expires=never&burn=true", "x", nil)
	if w.Code != 201 || w.Header().Get("X-Expires-At") != "never" {
		t.Fatalf("never: %d %v", w.Code, w.Header())
	}
}

func TestRawCreateTitleLanguage(t *testing.T) {
	e := newEnv(t, nil, nil)
	w := e.raw(t, "/api/v1/pastes", "-a\n+b\n", map[string]string{"X-Paste-Title": "fix « é ».patch", "X-Paste-Language": "diff"})
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	c, p := readShareContent(t, e, strings.TrimSpace(w.Body.String()), "")
	if p.Version != 2 || c != (crypto.Content{Text: "-a\n+b\n", Title: "fix « é ».patch", Language: "diff"}) {
		t.Fatalf("read back %+v %+v", c, p)
	}
	for hdr, code := range map[string]string{"X-Paste-Language": "invalid_language", "X-Paste-Title": "invalid_title"} {
		w := e.raw(t, "/api/v1/pastes", "x", map[string]string{hdr: "Bad\tValue"})
		if w.Code != 400 || errCode(t, w) != code {
			t.Fatalf("%s: %d %s", hdr, w.Code, w.Body)
		}
	}
}

// curl --data-binary sends application/x-www-form-urlencoded by default: the
// body must still be stored verbatim (no form decoding).
func TestRawCreateCurlDefaults(t *testing.T) {
	e := newEnv(t, nil, nil)
	text := "a=1&b=%20 + c\n"
	for _, ctype := range []string{"application/x-www-form-urlencoded", ""} {
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/pastes", strings.NewReader(text))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		w := httptest.NewRecorder()
		e.srv.ServeHTTP(w, req)
		if w.Code != 201 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("Content-Type %q: %d %s", ctype, w.Code, w.Body)
		}
		if got, _ := readShareURL(t, e, strings.TrimSpace(w.Body.String()), ""); got != text {
			t.Fatalf("Content-Type %q: read back %q", ctype, got)
		}
	}
}

func TestRawCreateJSONAccept(t *testing.T) {
	e := newEnv(t, nil, nil)
	for _, accept := range []string{"application/json", "text/plain;q=0.5, application/json", "application/*"} {
		w := e.raw(t, "/api/v1/pastes", "hi", map[string]string{"Accept": accept})
		if w.Code != 201 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("Accept %q: %d %v", accept, w.Code, w.Header())
		}
		c := decode[createResponse](t, w)
		if !c.ServerEncrypted || !strings.Contains(c.URL, "#") || c.DeleteToken == "" {
			t.Fatalf("Accept %q: %+v", accept, c)
		}
		if got, _ := readShareURL(t, e, c.URL, ""); got != "hi" {
			t.Fatalf("read back %q", got)
		}
	}
	for _, accept := range []string{"", "*/*", "text/plain", "application/json;q=0.5, text/*"} {
		w := e.raw(t, "/api/v1/pastes", "hi", map[string]string{"Accept": accept})
		if w.Code != 201 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("Accept %q: %d %v", accept, w.Code, w.Header())
		}
	}
}

func TestRawCreateErrors(t *testing.T) {
	tests := []struct {
		name   string
		target string
		body   string
		hdr    map[string]string
		mutate func(*config.Config)
		status int
		code   string
	}{
		{"too large", "/api/v1/pastes", strings.Repeat("a", 1001), nil, func(c *config.Config) { c.MaxSize = 1000 }, 413, "too_large"},
		{"max size ok", "/api/v1/pastes", strings.Repeat("a", 1000), nil, func(c *config.Config) { c.MaxSize = 1000 }, 201, ""},
		{"invalid utf8", "/api/v1/pastes", "ok \xff\xfe", nil, nil, 400, "invalid_text"},
		{"empty", "/api/v1/pastes", "", nil, nil, 400, "invalid_text"},
		{"bad expiry", "/api/v1/pastes?expires=2d", "x", nil, nil, 400, "invalid_expiration"},
		{"bad burn", "/api/v1/pastes?burn=yes", "x", nil, nil, 400, "invalid_request"},
		{"password in query", "/api/v1/pastes?password=x", "x", nil, nil, 400, "invalid_request"},
		{"unknown param", "/api/v1/pastes?expires_in=1h", "x", nil, nil, 400, "invalid_request"},
		{"server encryption disabled", "/api/v1/pastes", "x", nil, func(c *config.Config) { c.AllowServerEncryption = false }, 403, "server_encryption_disabled"},
		{"cross-site browser", "/api/v1/pastes", "x", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, nil, 403, "cross_origin"},
		{"cross-origin legacy browser", "/api/v1/pastes", "x", map[string]string{"Origin": "https://evil.example"}, nil, 403, "cross_origin"},
		{"same-origin browser", "/api/v1/pastes", "x", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://example.com"}, nil, 201, ""},
		{"direct navigation", "/api/v1/pastes", "x", map[string]string{"Sec-Fetch-Site": "none"}, nil, 201, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, tt.mutate, nil)
			w := e.raw(t, tt.target, tt.body, tt.hdr)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.status, w.Body)
			}
			if tt.code != "" {
				if got := errCode(t, w); got != tt.code {
					t.Fatalf("code = %s, want %s", got, tt.code)
				}
			}
		})
	}
}

func TestCrossOriginProtectionAPI(t *testing.T) {
	e := newEnv(t, nil, nil)
	cross := map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}
	// JSON creates and deletes are protected as well.
	if w := e.do(t, "POST", "/api/v1/pastes", map[string]any{"text": "hi"}, cross); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site JSON create: %d", w.Code)
	}
	if w := e.do(t, "DELETE", "/api/v1/pastes/AbC123xYz789", nil, cross); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site delete: %d", w.Code)
	}
	// Safe methods are not affected (reads stay possible from anywhere).
	if w := e.do(t, "GET", "/api/v1/config", nil, cross); w.Code != 200 {
		t.Fatalf("cross-site config: %d", w.Code)
	}
	// The same-origin web UI keeps working.
	same := map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://example.com"}
	if w := e.do(t, "POST", "/api/v1/pastes", map[string]any{"text": "hi"}, same); w.Code != 201 {
		t.Fatalf("same-origin create: %d %s", w.Code, w.Body)
	}
	// MCP: server-to-server connectors send no browser headers and pass;
	// cross-site browsers are refused.
	if w := e.do(t, "POST", "/mcp", `{}`, cross); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site mcp: %d", w.Code)
	}
}

func TestAcceptQuality(t *testing.T) {
	for accept, want := range map[string]bool{
		"":                                     false,
		"*/*":                                  false,
		"application/json":                     true,
		"application/json, text/plain":         false,
		"text/plain;q=0.9, application/json":   true,
		"application/json;q=0, */*":            false,
		"text/html, application/json;q=0.9":    true,
		"text/*;q=0.1, application/json;q=0.2": true,
		"garbage;;;":                           false,
	} {
		if got := prefersJSON(accept); got != want {
			t.Errorf("prefersJSON(%q) = %v, want %v", accept, got, want)
		}
	}
}
