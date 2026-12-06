package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/crypto"
	"github.com/retyc/retyc-paste/internal/metrics"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/store"
	"github.com/retyc/retyc-paste/internal/store/local"
)

type env struct {
	srv     *Server
	svc     *paste.Service
	store   store.Store
	metrics *metrics.Metrics
	clock   *time.Time
}

func newEnv(t *testing.T, mutate func(*config.Config), static fstest.MapFS) *env {
	t.Helper()
	cfg := config.Default()
	cfg.RateCreate = config.Rate{} // unlimited unless a test enables it
	cfg.RateRead = config.Rate{}
	cfg.RateMCP = config.Rate{}
	if mutate != nil {
		mutate(cfg)
	}
	st, err := local.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New(metrics.Options{Version: "1.2.3", Storage: "local", MaxSize: cfg.MaxSize})
	svc := paste.NewService(m.InstrumentStore(st), cfg, nil)
	svc.SetMetrics(m)
	now := time.Now()
	e := &env{svc: svc, store: st, metrics: m, clock: &now}
	svc.SetClock(func() time.Time { return *e.clock })
	var fsys fstest.MapFS
	if static != nil {
		fsys = static
	}
	srv, err := New(svc, Options{Version: "1.2.3", Static: fsys, Metrics: e.metrics})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	return e
}

func (e *env) do(t *testing.T, method, target string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(data)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, target, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	return decode[apiError](t, w).Error.Code
}

var b64 = base64.RawURLEncoding.EncodeToString

// encrypted returns a valid client-encrypted create body.
func encrypted(t *testing.T, text, password string, burn bool, expires string) (map[string]any, []byte) {
	t.Helper()
	key, _ := crypto.NewKey()
	s, err := crypto.Encrypt(key, text, password, burn)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"ciphertext": b64(s.Ciphertext), "iv": b64(s.IV), "salt": b64(s.Salt),
		"password": password != "", "burn_after_reading": burn, "expires_in": expires,
	}, key
}

func TestConfigEndpoint(t *testing.T) {
	e := newEnv(t, nil, nil)
	w := e.do(t, "GET", "/api/v1/config", nil, nil)
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	c := decode[configResponse](t, w)
	if c.Version != "1.2.3" || c.MaxSize != 128<<10 || c.DefaultExpiration != "1d" || c.AllowNever ||
		!c.AllowServerEncryption || strings.Join(c.Expirations, ",") != "5m,1h,1d,1w,1mo" {
		t.Fatalf("config = %+v", c)
	}
}

func TestCreateGetDeleteEncrypted(t *testing.T) {
	e := newEnv(t, nil, nil)
	body, key := encrypted(t, "hello world", "", false, "1h")
	w := e.do(t, "POST", "/api/v1/pastes", body, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	c := decode[createResponse](t, w)
	if !store.ValidID(c.ID) || c.URL != "http://example.com/p/"+c.ID || c.ServerEncrypted || c.DeleteToken == "" || c.ExpiresAt == nil {
		t.Fatalf("create response = %+v", c)
	}
	if d := time.Until(*c.ExpiresAt); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("expires_at = %v", c.ExpiresAt)
	}

	w = e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("get: %d %v", w.Code, w.Header())
	}
	p := decode[pasteResponse](t, w)
	if p.ID != c.ID || p.Version != 1 || p.Ciphertext != body["ciphertext"] || p.IV != body["iv"] || p.Salt != body["salt"] {
		t.Fatalf("get = %+v", p)
	}
	ct, _ := base64.RawURLEncoding.DecodeString(p.Ciphertext)
	iv, _ := base64.RawURLEncoding.DecodeString(p.IV)
	salt, _ := base64.RawURLEncoding.DecodeString(p.Salt)
	text, err := crypto.Decrypt(key, &crypto.Sealed{Ciphertext: ct, IV: iv, Salt: salt}, "", 0)
	if err != nil || text != "hello world" {
		t.Fatalf("decrypt: %q %v", text, err)
	}
	// Non-burn pastes can be read again.
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil); w.Code != 200 {
		t.Fatalf("second get: %d", w.Code)
	}

	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{"no token", "", 404},
		{"bad token", "nope", 404},
		{"good token", c.DeleteToken, 204},
		{"already deleted", c.DeleteToken, 404},
	} {
		hdr := map[string]string{}
		if tc.token != "" {
			hdr["X-Delete-Token"] = tc.token
		}
		if w := e.do(t, "DELETE", "/api/v1/pastes/"+c.ID, nil, hdr); w.Code != tc.want {
			t.Fatalf("%s: delete = %d, want %d", tc.name, w.Code, tc.want)
		}
	}
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil); w.Code != 404 || errCode(t, w) != "not_found" {
		t.Fatalf("get after delete: %d", w.Code)
	}
}

func TestCreateValidation(t *testing.T) {
	valid, _ := encrypted(t, "x", "", false, "")
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range valid {
			m[kk] = vv
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	big := b64(make([]byte, 2048))
	tests := []struct {
		name   string
		body   any
		ctype  string
		mutate func(*config.Config)
		status int
		code   string
	}{
		{"valid default expiry", valid, "", nil, 201, ""},
		{"content type", valid, "application/xml", nil, 415, "unsupported_media_type"},
		{"json with charset", valid, "application/json; charset=utf-8", nil, 201, ""},
		{"bad json", "{", "", nil, 400, "invalid_json"},
		{"trailing data", `{"text":"a"} {}`, "", nil, 400, "invalid_json"},
		{"unknown field", with("extra", 1), "", nil, 400, "invalid_json"},
		{"empty object", map[string]any{}, "", nil, 400, "invalid_request"},
		{"both modes", with("text", "hi"), "", nil, 400, "invalid_request"},
		{"bad iv size", with("iv", b64(make([]byte, 11))), "", nil, 400, "invalid_iv"},
		{"bad salt size", with("salt", b64(make([]byte, 15))), "", nil, 400, "invalid_salt"},
		{"missing iv", with("iv", nil), "", nil, 400, "invalid_iv"},
		{"padded b64", with("iv", base64.URLEncoding.EncodeToString(make([]byte, 13))), "", nil, 400, "invalid_encoding"},
		{"std b64", with("ciphertext", "ab+/"), "", nil, 400, "invalid_encoding"},
		{"short ciphertext", with("ciphertext", b64(make([]byte, 8))), "", nil, 400, "invalid_ciphertext"},
		{"bad expiry", with("expires_in", "2d"), "", nil, 400, "invalid_expiration"},
		{"never disallowed", with("expires_in", "never"), "", nil, 400, "invalid_expiration"},
		{"never allowed", with("expires_in", "never"), "", func(c *config.Config) { c.AllowNever = true }, 201, ""},
		{"password string in encrypted mode", with("password", "x"), "", nil, 400, "invalid_password"},
		{"ciphertext too large", with("ciphertext", big), "", func(c *config.Config) { c.MaxSize = 1024 }, 413, "too_large"},
		{"body too large", with("ciphertext", b64(make([]byte, 8192))), "", func(c *config.Config) { c.MaxSize = 16 }, 413, "too_large"},
		{"version 1", with("version", 1), "", nil, 201, ""},
		{"version 2", with("version", 2), "", nil, 201, ""},
		{"version 0", with("version", 0), "", nil, 400, "invalid_version"},
		{"version 3", with("version", 3), "", nil, 400, "invalid_version"},
		{"title in clear with ciphertext", with("title", "x.go"), "", nil, 400, "invalid_request"},
		{"language in clear with ciphertext", with("language", "go"), "", nil, 400, "invalid_request"},
		{"text ok", map[string]any{"text": "hi"}, "", nil, 201, ""},
		{"text title and language", map[string]any{"text": "hi", "title": "a.go", "language": "go"}, "", nil, 201, ""},
		{"text with version", map[string]any{"text": "hi", "version": 2}, "", nil, 400, "invalid_request"},
		{"text bad title", map[string]any{"text": "hi", "title": "a\nb"}, "", nil, 400, "invalid_title"},
		{"text long title", map[string]any{"text": "hi", "title": strings.Repeat("a", 257)}, "", nil, 400, "invalid_title"},
		{"text bad language", map[string]any{"text": "hi", "language": "Go"}, "", nil, 400, "invalid_language"},
		{"text empty", map[string]any{"text": ""}, "", nil, 400, "invalid_text"},
		{"text password bool", map[string]any{"text": "hi", "password": true}, "", nil, 400, "invalid_password"},
		{"text with iv", map[string]any{"text": "hi", "iv": "AAAA"}, "", nil, 400, "invalid_request"},
		{"text too large", map[string]any{"text": strings.Repeat("a", 2000)}, "", func(c *config.Config) { c.MaxSize = 1000 }, 413, "too_large"},
		{"text bad expiry", map[string]any{"text": "hi", "expires_in": "3h"}, "", nil, 400, "invalid_expiration"},
		{"server encryption disabled", map[string]any{"text": "hi"}, "", func(c *config.Config) { c.AllowServerEncryption = false }, 403, "server_encryption_disabled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, tt.mutate, nil)
			hdr := map[string]string{}
			if tt.ctype != "" {
				hdr["Content-Type"] = tt.ctype
			}
			w := e.do(t, "POST", "/api/v1/pastes", tt.body, hdr)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tt.status, w.Body)
			}
			if tt.code != "" {
				if got := errCode(t, w); got != tt.code {
					t.Fatalf("code = %s, want %s", got, tt.code)
				}
			}
			if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("content type = %s", w.Header().Get("Content-Type"))
			}
		})
	}
}

func TestPlaintextMode(t *testing.T) {
	for _, password := range []string{"", "s3cret"} {
		t.Run("password="+password, func(t *testing.T) {
			e := newEnv(t, func(c *config.Config) {
				c.PublicURL, _ = url.Parse("https://paste.example.com")
			}, nil)
			body := map[string]any{"text": "server side 🔐", "burn_after_reading": true, "expires_in": "5m"}
			if password != "" {
				body["password"] = password
			}
			w := e.do(t, "POST", "/api/v1/pastes", body, nil)
			if w.Code != 201 {
				t.Fatalf("create: %d %s", w.Code, w.Body)
			}
			c := decode[createResponse](t, w)
			prefix := "https://paste.example.com/p/" + c.ID + "#"
			if !c.ServerEncrypted || !strings.HasPrefix(c.URL, prefix) {
				t.Fatalf("create = %+v", c)
			}
			key, err := crypto.DecodeKey(strings.TrimPrefix(c.URL, prefix))
			if err != nil {
				t.Fatal(err)
			}
			p := decode[pasteResponse](t, e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil))
			if !p.BurnAfterReading || p.Password != (password != "") {
				t.Fatalf("flags = %+v", p)
			}
			ct, _ := base64.RawURLEncoding.DecodeString(p.Ciphertext)
			iv, _ := base64.RawURLEncoding.DecodeString(p.IV)
			salt, _ := base64.RawURLEncoding.DecodeString(p.Salt)
			text, err := crypto.Decrypt(key, &crypto.Sealed{
				Ciphertext: ct, IV: iv, Salt: salt,
				Flags: crypto.Flags{BurnAfterReading: true, Password: p.Password},
			}, password, 0)
			if err != nil || text != "server side 🔐" {
				t.Fatalf("decrypt: %q %v", text, err)
			}
		})
	}
}

func TestBurnAfterReadingConcurrent(t *testing.T) {
	e := newEnv(t, nil, nil)
	for range 10 {
		body, _ := encrypted(t, "burn", "", true, "")
		c := decode[createResponse](t, e.do(t, "POST", "/api/v1/pastes", body, nil))
		codes := make([]int, 2)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range codes {
			wg.Go(func() {
				<-start
				codes[i] = e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil).Code
			})
		}
		close(start)
		wg.Wait()
		if codes[0]+codes[1] != 200+404 || codes[0] == codes[1] {
			t.Fatalf("codes = %v, want one 200 and one 404", codes)
		}
	}
}

func TestExpiry(t *testing.T) {
	e := newEnv(t, nil, nil)
	body, _ := encrypted(t, "x", "", false, "5m")
	c := decode[createResponse](t, e.do(t, "POST", "/api/v1/pastes", body, nil))
	*e.clock = e.clock.Add(4 * time.Minute)
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil); w.Code != 200 {
		t.Fatalf("before expiry: %d", w.Code)
	}
	*e.clock = e.clock.Add(2 * time.Minute)
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil); w.Code != 404 {
		t.Fatalf("after expiry: %d", w.Code)
	}
	// Lazily deleted.
	if _, err := e.store.Get(context.Background(), c.ID); err == nil {
		t.Fatal("expired paste not deleted")
	}

	// Purge removes expired pastes without reads.
	body, _ = encrypted(t, "y", "", false, "5m")
	c = decode[createResponse](t, e.do(t, "POST", "/api/v1/pastes", body, nil))
	*e.clock = e.clock.Add(10 * time.Minute)
	if n, err := e.svc.Purge(context.Background()); err != nil || n != 1 {
		t.Fatalf("purge = %d, %v", n, err)
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.RateCreate = config.Rate{Events: 1, Every: time.Minute, Burst: 2}
		c.RateRead = config.Rate{Events: 1, Every: time.Minute, Burst: 1}
	}, nil)
	body, _ := encrypted(t, "x", "", false, "")
	var id string
	for i, want := range []int{201, 201, 429} {
		w := e.do(t, "POST", "/api/v1/pastes", body, nil)
		if w.Code != want {
			t.Fatalf("create %d: %d, want %d", i, w.Code, want)
		}
		if want == 429 {
			if errCode(t, w) != "rate_limited" || w.Header().Get("Retry-After") == "" {
				t.Fatalf("429 without Retry-After: %v", w.Header())
			}
		} else {
			id = decode[createResponse](t, w).ID
		}
	}
	// Another client is not limited.
	other := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/pastes", bytes.NewReader(mustJSON(t, body)))
	other.RemoteAddr = "198.51.100.7:1234"
	other.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, other)
	if rec.Code != 201 {
		t.Fatalf("other client: %d", rec.Code)
	}
	// Read bucket is separate.
	if w := e.do(t, "GET", "/api/v1/pastes/"+id, nil, nil); w.Code != 200 {
		t.Fatalf("first read: %d", w.Code)
	}
	if w := e.do(t, "GET", "/api/v1/pastes/"+id, nil, nil); w.Code != 429 {
		t.Fatalf("second read: %d", w.Code)
	}
	assertMetrics(t, e.scrape(t),
		`retyc_paste_ratelimit_rejected_total{limiter="create"} 1`,
		`retyc_paste_ratelimit_rejected_total{limiter="read"} 1`,
		`retyc_paste_ratelimit_rejected_total{limiter="mcp"} 0`,
		`retyc_paste_ratelimit_tracked_clients{limiter="create"} 2`,
		`retyc_paste_ratelimit_tracked_clients{limiter="read"} 1`,
	)
}

// assertMetrics fails for each wanted line missing from a /metrics page.
func assertMetrics(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w+"\n") {
			t.Errorf("/metrics lacks %q", w)
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNotFoundAndMethods(t *testing.T) {
	e := newEnv(t, nil, nil)
	tests := []struct {
		method, path string
		status       int
		code         string
	}{
		{"GET", "/api/v1/pastes/AbC123xYz789", 404, "not_found"},
		{"GET", "/api/v1/pastes/bad-id", 404, "not_found"},
		{"GET", "/api/v1/pastes/" + strings.Repeat("a", 13), 404, "not_found"},
		{"GET", "/api/v1/nope", 404, "not_found"},
		{"PUT", "/api/v1/pastes/AbC123xYz789", 405, "method_not_allowed"},
		{"GET", "/api/v1/pastes", 405, "method_not_allowed"},
		{"POST", "/api/v1/config", 405, "method_not_allowed"},
	}
	for _, tt := range tests {
		w := e.do(t, tt.method, tt.path, nil, nil)
		if w.Code != tt.status || errCode(t, w) != tt.code {
			t.Errorf("%s %s = %d %s", tt.method, tt.path, w.Code, w.Body)
		}
	}
	if w := e.do(t, "PUT", "/api/v1/pastes/AbC123xYz789", nil, nil); w.Header().Get("Allow") == "" {
		t.Error("405 without Allow")
	}
}

func TestHealth(t *testing.T) {
	e := newEnv(t, nil, nil)
	metrics := e.srv.MetricsHandler()
	get := func(h http.Handler, p string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", p, nil))
		return w.Code
	}
	for _, p := range []string{"/healthz", "/readyz"} {
		if c := get(metrics, p); c != 200 {
			t.Errorf("metrics %s = %d", p, c)
		}
		// Probes live on the private listener only.
		if c := get(e.srv, p); c != 404 {
			t.Errorf("public %s = %d, want 404", p, c)
		}
	}
	e.srv.Drain()
	if c := get(metrics, "/readyz"); c != 503 {
		t.Errorf("readyz while draining = %d, want 503", c)
	}
	if c := get(metrics, "/healthz"); c != 200 {
		t.Errorf("healthz while draining = %d, want 200", c)
	}
}

// scrape returns the /metrics page of the private listener.
func (e *env) scrape(t *testing.T) string {
	t.Helper()
	w := httptest.NewRecorder()
	e.srv.MetricsHandler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d", w.Code)
	}
	return w.Body.String()
}

func TestMetricsEndpoint(t *testing.T) {
	e := newEnv(t, nil, nil)
	body := e.scrape(t)
	for _, want := range []string{
		"go_goroutines ",
		"process_start_time_seconds ",
		`retyc_paste_build_info{goversion="` + runtime.Version() + `",storage="local",version="1.2.3"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	// Metrics live on the private listener only.
	if w := e.do(t, "GET", "/metrics", nil, nil); w.Code != http.StatusNotFound {
		t.Errorf("public /metrics = %d, want 404", w.Code)
	}
	// No Metrics option: no /metrics route.
	srv, err := New(e.svc, Options{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.MetricsHandler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("/metrics without Metrics = %d, want 404", w.Code)
	}
}

func TestMetricsHTTP(t *testing.T) {
	e := newEnv(t, nil, nil)
	e.do(t, "GET", "/api/v1/config", nil, nil)
	e.do(t, "GET", "/api/v1/pastes/AbC123xYz789", nil, nil)
	e.do(t, "GET", "/api/v1/pastes/ZZZ123xYz789", nil, nil)
	e.do(t, "BREW", "/api/v1/config", nil, nil)
	body := e.scrape(t)
	for _, want := range []string{
		`retyc_paste_http_requests_total{code="200",method="GET",route="/api/v1/config"} 1`,
		// The route label is the pattern, never the paste id.
		`retyc_paste_http_requests_total{code="404",method="GET",route="/api/v1/pastes/{id}"} 2`,
		`retyc_paste_http_requests_total{code="405",method="other",route="/api/v1/config"} 1`,
		`retyc_paste_http_request_duration_seconds_count{method="GET",route="/api/v1/config"} 1`,
		"retyc_paste_http_requests_in_flight 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	if strings.Contains(body, "AbC123xYz789") || strings.Contains(body, "BREW") {
		t.Error("/metrics leaks a client-chosen value")
	}
}

func TestMetricsPastes(t *testing.T) {
	e := newEnv(t, nil, nil)
	create := func(burn bool, expires string) createResponse {
		t.Helper()
		body, _ := encrypted(t, "x", "", burn, expires)
		return decode[createResponse](t, e.do(t, "POST", "/api/v1/pastes", body, nil))
	}
	kept := create(false, "1h")
	e.do(t, "GET", "/api/v1/pastes/"+kept.ID, nil, nil)
	e.do(t, "GET", "/api/v1/pastes/"+create(true, "1h").ID, nil, nil)
	e.do(t, "DELETE", "/api/v1/pastes/"+kept.ID, nil, map[string]string{"X-Delete-Token": kept.DeleteToken})
	e.do(t, "GET", "/api/v1/pastes/"+kept.ID, nil, nil)

	// Server-side encryption with the default expiration, then a wrong key.
	w := e.do(t, "POST", "/api/v1/pastes", "secret", map[string]string{"Content-Type": "text/plain", "Accept": "application/json"})
	plain := decode[createResponse](t, w)
	p, err := e.svc.Peek(t.Context(), plain.ID)
	if err != nil {
		t.Fatal(err)
	}
	wrong, _ := crypto.NewKey()
	if _, err := e.svc.Decrypt(p, wrong, ""); err == nil {
		t.Fatal("decrypt with a wrong key succeeded")
	}

	// One expired paste removed on access, one by the purge.
	lazy := create(false, "5m")
	create(false, "5m")
	*e.clock = e.clock.Add(10 * time.Minute)
	e.do(t, "GET", "/api/v1/pastes/"+lazy.ID, nil, nil)
	if _, err := e.svc.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}

	body := e.scrape(t)
	for _, want := range []string{
		`retyc_paste_pastes_created_total{burn="false",encryption="client",expires="1h"} 1`,
		`retyc_paste_pastes_created_total{burn="true",encryption="client",expires="1h"} 1`,
		`retyc_paste_pastes_created_total{burn="false",encryption="client",expires="5m"} 2`,
		`retyc_paste_pastes_created_total{burn="false",encryption="server",expires="1d"} 1`,
		"retyc_paste_paste_size_bytes_count 5",
		`retyc_paste_pastes_read_total{result="ok"} 1`,
		`retyc_paste_pastes_read_total{result="burned"} 1`,
		`retyc_paste_pastes_read_total{result="not_found"} 2`,
		`retyc_paste_pastes_read_total{result="error"} 0`,
		`retyc_paste_pastes_deleted_total{reason="token"} 1`,
		`retyc_paste_pastes_deleted_total{reason="burn"} 1`,
		`retyc_paste_pastes_deleted_total{reason="expired"} 1`,
		`retyc_paste_pastes_deleted_total{reason="purge"} 1`,
		`retyc_paste_decrypt_failures_total{reason="decryption_failed"} 1`,
		`retyc_paste_purge_runs_total{result="ok"} 1`,
		"retyc_paste_purge_duration_seconds_count 1",
		`retyc_paste_store_operation_duration_seconds_count{op="purge",result="ok"} 1`,
		`retyc_paste_store_operation_duration_seconds_count{op="take",result="ok"} 1`,
		`retyc_paste_store_operation_duration_seconds_count{op="delete",result="ok"} 2`,
		`retyc_paste_store_operation_duration_seconds_count{op="get",result="not_found"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	if strings.Contains(body, "retyc_paste_purge_last_success_timestamp_seconds 0\n") {
		t.Error("purge_last_success_timestamp_seconds not set")
	}
}

func TestCustomCSP(t *testing.T) {
	const csp = "default-src 'self'; script-src 'self' https://stats.example.com"
	e := newEnv(t, func(c *config.Config) { c.CSP = csp }, nil)
	if got := e.do(t, "GET", "/", nil, nil).Header().Get("Content-Security-Policy"); got != csp {
		t.Errorf("CSP = %q, want %q", got, csp)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t, nil, nil)
	for _, p := range []string{"/", "/api/v1/config", "/nope"} {
		w := e.do(t, "GET", p, nil, nil)
		h := w.Header()
		if h.Get("Content-Security-Policy") != config.DefaultCSP || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" ||
			h.Get("Permissions-Policy") == "" {
			t.Errorf("%s: missing security headers: %v", p, h)
		}
		if h.Get("Strict-Transport-Security") != "" {
			t.Errorf("%s: HSTS without https public URL", p)
		}
	}
	e = newEnv(t, func(c *config.Config) { c.PublicURL, _ = url.Parse("https://p.example") }, nil)
	if e.do(t, "GET", "/", nil, nil).Header().Get("Strict-Transport-Security") == "" {
		t.Error("HSTS missing with https public URL")
	}
}

func TestBaseURLFromTrustedProxy(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.TrustedProxies, _ = config.ParsePrefixes("192.0.2.0/24")
	}, nil)
	body, _ := encrypted(t, "x", "", false, "")
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/pastes", bytes.NewReader(mustJSON(t, body)))
	req.RemoteAddr = "192.0.2.1:5555"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "paste.example.org")
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, req)
	c := decode[createResponse](t, w)
	if !strings.HasPrefix(c.URL, "https://paste.example.org/p/") {
		t.Fatalf("url = %s", c.URL)
	}
}

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":       {Data: []byte("<html>index</html>")},
		"paste.html":       {Data: []byte("<html>paste</html>")},
		"about.html":       {Data: []byte("<html>about</html>")},
		"docs.html":        {Data: []byte("<html>docs</html>")},
		"404.html":         {Data: []byte("<html>404</html>")},
		"favicon.svg":      {Data: []byte("<svg/>")},
		"robots.txt":       {Data: []byte("User-agent: *")},
		"assets/app.js":    {Data: []byte("console.log(1)")},
		"assets/app.js.br": {Data: []byte("BR")},
		"assets/app.js.gz": {Data: []byte("GZ")},
		".gitkeep":         {Data: nil},
	}
}

func TestStatic(t *testing.T) {
	e := newEnv(t, nil, testFS())
	tests := []struct {
		path, ae string
		status   int
		body     string
		cache    string
		encoding string
	}{
		{"/", "", 200, "<html>index</html>", cachePage, ""},
		{"/p/AbC123xYz789", "", 200, "<html>paste</html>", cachePage, ""},
		{"/p/bad", "", 404, "<html>404</html>", cachePage, ""},
		{"/about", "", 200, "<html>about</html>", cachePage, ""},
		{"/docs", "", 200, "<html>docs</html>", cachePage, ""},
		{"/favicon.svg", "", 200, "<svg/>", cacheRootFile, ""},
		{"/robots.txt", "", 200, "User-agent: *", cacheRootFile, ""},
		{"/assets/app.js", "", 200, "console.log(1)", cacheImmutable, ""},
		{"/assets/app.js", "gzip, br", 200, "BR", cacheImmutable, "br"},
		{"/assets/app.js", "gzip", 200, "GZ", cacheImmutable, "gzip"},
		{"/assets/app.js", "br;q=0, gzip", 200, "GZ", cacheImmutable, "gzip"},
		{"/assets/missing.js", "", 404, "<html>404</html>", cachePage, ""},
		{"/nope", "", 404, "<html>404</html>", cachePage, ""},
		{"/.gitkeep", "", 404, "<html>404</html>", cachePage, ""},
		{"/index.html", "", 200, "<html>index</html>", cacheRootFile, ""},
	}
	for _, tt := range tests {
		t.Run(tt.path+" "+tt.ae, func(t *testing.T) {
			hdr := map[string]string{}
			if tt.ae != "" {
				hdr["Accept-Encoding"] = tt.ae
			}
			w := e.do(t, "GET", tt.path, nil, hdr)
			if w.Code != tt.status || w.Body.String() != tt.body {
				t.Fatalf("got %d %q", w.Code, w.Body)
			}
			if got := w.Header().Get("Cache-Control"); got != tt.cache {
				t.Errorf("cache-control = %q, want %q", got, tt.cache)
			}
			if got := w.Header().Get("Content-Encoding"); got != tt.encoding {
				t.Errorf("content-encoding = %q, want %q", got, tt.encoding)
			}
			wantRobots := ""
			if strings.HasPrefix(tt.path, "/p/") {
				wantRobots = "noindex, nofollow, noarchive"
			}
			if got := w.Header().Get("X-Robots-Tag"); got != wantRobots {
				t.Errorf("x-robots-tag = %q, want %q", got, wantRobots)
			}
		})
	}
	// Conditional request.
	w := e.do(t, "GET", "/assets/app.js", nil, nil)
	etag := w.Header().Get("ETag")
	if w := e.do(t, "GET", "/assets/app.js", nil, map[string]string{"If-None-Match": etag}); w.Code != 304 {
		t.Errorf("If-None-Match: %d", w.Code)
	}
	if w := e.do(t, "POST", "/about", nil, nil); w.Code != 405 {
		t.Errorf("POST /about: %d", w.Code)
	}
}

func originFS() fstest.MapFS {
	page := []byte(`<link rel="canonical" href="%%ORIGIN%%/about"><meta property="og:url" content="%%ORIGIN%%/about">`)
	return fstest.MapFS{
		"index.html":       {Data: []byte("<html>index</html>")},
		"about.html":       {Data: page},
		"about.html.br":    {Data: []byte("stale br")},
		"about.html.gz":    {Data: []byte("stale gz")},
		"sitemap.xml":      {Data: []byte("<urlset><url><loc>%%ORIGIN%%/</loc></url></urlset>")},
		"robots.txt":       {Data: []byte("User-agent: *\nDisallow: /p/\n\nSitemap: %%ORIGIN%%/sitemap.xml\n")},
		"site.webmanifest": {Data: []byte(`{"name":"retyc-paste"}`)},
		"assets/app.js":    {Data: []byte("x = '%%ORIGIN%%'")},
	}
}

func TestHeadHTML(t *testing.T) {
	// Inserted as is: several tags, no escaping.
	const tag = `<script defer src="https://stats.example.com/s.js?a=1&b=2" data-website-id="x"></script>` +
		`<meta name="verify" content="abc">`
	fsys := fstest.MapFS{
		"index.html":    {Data: []byte("<html><head><title>x</title></head><body></body></html>")},
		"index.html.br": {Data: []byte("stale br")},
		"paste.html":    {Data: []byte("<html><head></head><body>paste</body></html>")},
		"assets/app.js": {Data: []byte("x = '</head>'")},
		"robots.txt":    {Data: []byte("User-agent: *\n</head>\n")},
	}
	e := newEnv(t, func(c *config.Config) {
		c.HeadHTML = tag
	}, fsys)
	if w := e.do(t, "GET", "/", nil, map[string]string{"Accept-Encoding": "br"}); w.Body.String() !=
		"<html><head><title>x</title>"+tag+"</head><body></body></html>" || w.Header().Get("Content-Encoding") != "" {
		t.Errorf("index: %q (%s)", w.Body, w.Header().Get("Content-Encoding"))
	}
	if w := e.do(t, "GET", "/p/"+strings.Repeat("a", 12), nil, nil); !strings.Contains(w.Body.String(), tag+"</head>") {
		t.Errorf("paste page: %q", w.Body)
	}
	for _, p := range []string{"/assets/app.js", "/robots.txt"} {
		if w := e.do(t, "GET", p, nil, nil); strings.Contains(w.Body.String(), "<script") {
			t.Errorf("%s rewritten: %q", p, w.Body)
		}
	}
}

func TestStaticVersion(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html":    {Data: []byte("<footer>%%VERSION%%</footer>")},
		"index.html.br": {Data: []byte("stale br")},
		"robots.txt":    {Data: []byte("%%VERSION%%")},
		"assets/app.js": {Data: []byte("x = '%%VERSION%%'")},
	}
	e := newEnv(t, nil, fsys)
	if w := e.do(t, "GET", "/", nil, map[string]string{"Accept-Encoding": "br"}); w.Body.String() != "<footer>v1.2.3</footer>" ||
		w.Header().Get("Content-Encoding") != "" {
		t.Errorf("index: %q (%s)", w.Body, w.Header().Get("Content-Encoding"))
	}
	for _, p := range []string{"/robots.txt", "/assets/app.js"} {
		if w := e.do(t, "GET", p, nil, nil); !strings.Contains(w.Body.String(), "%%VERSION%%") {
			t.Errorf("%s rewritten: %q", p, w.Body)
		}
	}
	for in, want := range map[string]string{"1.2.3": "v1.2.3", "dev": "dev", "": "dev", "0.1.0-SNAPSHOT-abc": "v0.1.0-SNAPSHOT-abc"} {
		if got := displayVersion(in); got != want {
			t.Errorf("displayVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStaticOrigin(t *testing.T) {
	get := func(t *testing.T, e *env, path, ae string) *httptest.ResponseRecorder {
		t.Helper()
		hdr := map[string]string{}
		if ae != "" {
			hdr["Accept-Encoding"] = ae
		}
		return e.do(t, "GET", path, nil, hdr)
	}
	gunzip := func(t *testing.T, b []byte) string {
		t.Helper()
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	t.Run("public url", func(t *testing.T) {
		e := newEnv(t, func(c *config.Config) { c.PublicURL, _ = url.Parse("https://paste.example.com") }, originFS())
		want := `<link rel="canonical" href="https://paste.example.com/about"><meta property="og:url" content="https://paste.example.com/about">`
		w := get(t, e, "/about", "")
		if w.Code != 200 || w.Body.String() != want {
			t.Fatalf("about: %d %q", w.Code, w.Body)
		}
		plainETag := w.Header().Get("ETag")
		if plainETag != newVariant([]byte(want), "").etag {
			t.Errorf("etag %s does not match the rewritten content", plainETag)
		}
		// The stale build-time variants are not served: gzip is rebuilt, brotli dropped.
		w = get(t, e, "/about", "br, gzip")
		if w.Header().Get("Content-Encoding") != "gzip" || gunzip(t, w.Body.Bytes()) != want {
			t.Fatalf("about gzip: %q %q", w.Header().Get("Content-Encoding"), w.Body)
		}
		if etag := w.Header().Get("ETag"); etag == plainETag || etag == "" {
			t.Errorf("gzip etag = %s", etag)
		}
		if w := e.do(t, "GET", "/about", nil, map[string]string{"If-None-Match": plainETag}); w.Code != 304 {
			t.Errorf("If-None-Match: %d", w.Code)
		}
		w = get(t, e, "/sitemap.xml", "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "<loc>https://paste.example.com/</loc>") ||
			!strings.HasPrefix(w.Header().Get("Content-Type"), "application/xml") {
			t.Fatalf("sitemap: %d %q %s", w.Code, w.Body, w.Header().Get("Content-Type"))
		}
		w = get(t, e, "/robots.txt", "")
		if !strings.Contains(w.Body.String(), "Sitemap: https://paste.example.com/sitemap.xml\n") {
			t.Fatalf("robots: %q", w.Body)
		}
		if w := get(t, e, "/site.webmanifest", ""); w.Header().Get("Content-Type") != "application/manifest+json" {
			t.Errorf("manifest type: %s", w.Header().Get("Content-Type"))
		}
		// Hashed assets are never rewritten.
		if w := get(t, e, "/assets/app.js", ""); w.Body.String() != "x = '%%ORIGIN%%'" {
			t.Errorf("asset rewritten: %q", w.Body)
		}
	})

	t.Run("no public url", func(t *testing.T) {
		e := newEnv(t, nil, originFS())
		w := get(t, e, "/about", "")
		if want := `<link rel="canonical" href="/about"><meta property="og:url" content="/about">`; w.Body.String() != want {
			t.Fatalf("about: %q", w.Body)
		}
		if w := get(t, e, "/sitemap.xml", ""); w.Code != 404 {
			t.Errorf("sitemap: %d", w.Code)
		}
		w = get(t, e, "/robots.txt", "")
		if w.Body.String() != "User-agent: *\nDisallow: /p/\n\n" {
			t.Fatalf("robots: %q", w.Body)
		}
	})
}

func TestStaticFallback(t *testing.T) {
	e := newEnv(t, nil, fstest.MapFS{".gitkeep": {}})
	w := e.do(t, "GET", "/", nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "retyc-paste") {
		t.Fatalf("fallback: %d %s", w.Code, w.Body)
	}
	if w := e.do(t, "GET", "/nope", nil, nil); w.Code != 404 {
		t.Fatalf("404: %d", w.Code)
	}
}

func TestMCP(t *testing.T) {
	e := newEnv(t, nil, nil)
	ts := httptest.NewServer(e.srv)
	defer ts.Close()
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	call := func(name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	text := func(r *mcp.CallToolResult) string {
		var sb strings.Builder
		for _, c := range r.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				sb.WriteString(tc.Text)
			}
		}
		return sb.String()
	}

	res := call("create_paste", map[string]any{"text": "via mcp", "password": "pw", "burn_after_reading": true})
	if res.IsError {
		t.Fatalf("create_paste: %s", text(res))
	}
	sc, _ := json.Marshal(res.StructuredContent)
	var out struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(sc, &out)
	if !strings.HasPrefix(out.URL, ts.URL+"/p/") || !strings.Contains(out.URL, "#") || !strings.Contains(text(res), out.URL) {
		t.Fatalf("create output: %s / %s", sc, text(res))
	}

	// Wrong password does not burn the paste.
	if res := call("get_paste", map[string]any{"url": out.URL, "password": "bad"}); !res.IsError {
		t.Fatal("expected wrong password error")
	}
	if res := call("get_paste", map[string]any{"url": out.URL}); !res.IsError || !strings.Contains(text(res), "password") {
		t.Fatalf("expected password required: %s", text(res))
	}
	res = call("get_paste", map[string]any{"url": out.URL, "password": "pw"})
	if res.IsError || text(res) != "via mcp" {
		t.Fatalf("get_paste: %s", text(res))
	}
	if res := call("get_paste", map[string]any{"url": out.URL, "password": "pw"}); !res.IsError {
		t.Fatal("burned paste read twice")
	}
	if res := call("get_paste", map[string]any{"url": ts.URL + "/p/AbC123xYz789"}); !res.IsError {
		t.Fatal("expected missing key error")
	}
	assertMetrics(t, e.scrape(t),
		`retyc_paste_mcp_tool_calls_total{result="ok",tool="create_paste"} 1`,
		`retyc_paste_mcp_tool_calls_total{result="ok",tool="get_paste"} 1`,
		`retyc_paste_mcp_tool_calls_total{result="decryption_failed",tool="get_paste"} 1`,
		`retyc_paste_mcp_tool_calls_total{result="password_required",tool="get_paste"} 1`,
		`retyc_paste_mcp_tool_calls_total{result="not_found",tool="get_paste"} 1`,
		`retyc_paste_mcp_tool_calls_total{result="invalid_url",tool="get_paste"} 1`,
		`retyc_paste_mcp_tool_call_duration_seconds_count{tool="get_paste"} 5`,
		`retyc_paste_pastes_created_total{burn="true",encryption="server",expires="1d"} 1`,
		`retyc_paste_pastes_read_total{result="rejected"} 2`,
		`retyc_paste_pastes_read_total{result="burned"} 1`,
		`retyc_paste_decrypt_failures_total{reason="decryption_failed"} 1`,
		`retyc_paste_decrypt_failures_total{reason="password_required"} 1`,
	)

	// Title and language round-trip through the encrypted v2 header.
	res = call("create_paste", map[string]any{"text": "print(1)", "title": "a.py", "language": "python"})
	if res.IsError {
		t.Fatalf("create_paste with title: %s", text(res))
	}
	sc, _ = json.Marshal(res.StructuredContent)
	_ = json.Unmarshal(sc, &out)
	res = call("get_paste", map[string]any{"url": out.URL})
	sc, _ = json.Marshal(res.StructuredContent)
	var got struct {
		Title    string `json:"title"`
		Language string `json:"language"`
	}
	_ = json.Unmarshal(sc, &got)
	if res.IsError || text(res) != "print(1)" || got.Title != "a.py" || got.Language != "python" {
		t.Fatalf("get_paste with title: %s / %s", sc, text(res))
	}
	if res := call("create_paste", map[string]any{"text": "x", "language": "Not Valid"}); !res.IsError {
		t.Fatal("invalid language accepted")
	}
}

func TestMCPDisabled(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MCPEnabled = false }, nil)
	if w := e.do(t, "POST", "/mcp", "{}", nil); w.Code != 404 || errCode(t, w) != "mcp_disabled" {
		t.Fatalf("mcp disabled: %d %s", w.Code, w.Body)
	}
}

func TestMCPRateLimited(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RateCreate = config.Rate{Events: 1, Every: time.Hour, Burst: 1} }, nil)
	ts := httptest.NewServer(e.srv)
	defer ts.Close()
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).
		Connect(ctx, &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	for i, wantErr := range []bool{false, true} {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "x"}})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError != wantErr {
			t.Fatalf("call %d: IsError = %v", i, res.IsError)
		}
	}
	assertMetrics(t, e.scrape(t),
		`retyc_paste_mcp_tool_calls_total{result="rate_limited",tool="create_paste"} 1`,
		`retyc_paste_ratelimit_rejected_total{limiter="create"} 1`,
	)
}

func TestOpenAPIEndpoint(t *testing.T) {
	e := newEnv(t, nil, nil)
	w := e.do(t, "GET", "/api/v1/openapi.json", nil, nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("openapi: %d %v", w.Code, w.Header())
	}
	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Info.Version != "1.2.3" {
		t.Errorf("served info.version = %q, want the build version", doc.Info.Version)
	}
	// Every documented operation is routed by the mux to a real handler (not
	// the API 404 catch-all nor a 405), and every route is documented.
	ops := 0
	for p, methods := range doc.Paths {
		for m := range methods {
			ops++
			target := strings.ReplaceAll(p, "{id}", "AbC123xYz789")
			w := e.do(t, strings.ToUpper(m), target, nil, nil)
			if w.Code == http.StatusMethodNotAllowed || (w.Code == 404 && errCode(t, w) != "not_found") ||
				strings.Contains(w.Body.String(), "unknown API endpoint") {
				t.Errorf("%s %s is documented but not routed: %d %s", m, p, w.Code, w.Body)
			}
		}
	}
	if ops != len(APIRoutes()) {
		t.Errorf("spec has %d operations, route table has %d", ops, len(APIRoutes()))
	}
}

func mcpSession(t *testing.T, e *env) (*mcp.ClientSession, string) {
	t.Helper()
	ts := httptest.NewServer(e.srv)
	t.Cleanup(ts.Close)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).
		Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp", MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs, ts.URL
}

func toolText(r *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

// storeBomb stores a client-encrypted paste whose ciphertext is small but
// decompresses to size bytes, and returns its share URL.
func storeBomb(t *testing.T, e *env, base string, size int) string {
	t.Helper()
	key, _ := crypto.NewKey()
	sealed, err := crypto.Encrypt(key, strings.Repeat("A", size), "", false)
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.CreateEncrypted(t.Context(), paste.EncryptedInput{Ciphertext: sealed.Ciphertext, IV: sealed.IV, Salt: sealed.Salt})
	if err != nil {
		t.Fatal(err)
	}
	return base + "/p/" + c.ID + "#" + crypto.EncodeKey(key)
}

func TestMCPGetPasteLimits(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MaxSize = 64 << 10 }, nil)
	cs, base := mcpSession(t, e)
	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_paste", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// A decompression bomb is refused at max_size.
	bomb := storeBomb(t, e, base, 32<<20)
	if res := call(map[string]any{"url": bomb}); !res.IsError || !strings.Contains(toolText(res), "maximum size") {
		t.Fatalf("bomb: %s", toolText(res))
	}

	// The text is returned once: as content, not again in the structured output.
	ok := storeBomb(t, e, base, 1000)
	res := call(map[string]any{"url": ok})
	if res.IsError || toolText(res) != strings.Repeat("A", 1000) {
		t.Fatalf("get_paste: %s", toolText(res))
	}
	sc, _ := json.Marshal(res.StructuredContent)
	if strings.Contains(string(sc), "AAAA") || !strings.Contains(string(sc), `"id"`) {
		t.Fatalf("structured output repeats the text: %s", sc)
	}

	// Every decryption slot busy: fail fast.
	for range cap(e.srv.kdfSem) {
		e.srv.kdfSem <- struct{}{}
	}
	if res := call(map[string]any{"url": ok}); !res.IsError || !strings.Contains(toolText(res), "busy") {
		t.Fatalf("saturated: %s", toolText(res))
	}
	// So do creations that derive a key from a password, on /mcp and the
	// REST API; those without a password do not need a slot.
	busy, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "x", "password": "pw"}})
	if err != nil || !busy.IsError || !strings.Contains(toolText(busy), "busy") {
		t.Fatalf("saturated mcp create: %v %s", err, toolText(busy))
	}
	if w := e.do(t, "POST", "/api/v1/pastes", map[string]any{"text": "x", "password": "pw"}, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated create with password = %d", w.Code)
	}
	if w := e.do(t, "POST", "/api/v1/pastes", map[string]any{"text": "x"}, nil); w.Code != http.StatusCreated {
		t.Fatalf("saturated create without password = %d", w.Code)
	}
	for range cap(e.srv.kdfSem) {
		<-e.srv.kdfSem
	}
}

func TestMCPGetPasteRateLimited(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RateMCP = config.Rate{Events: 1, Every: time.Hour, Burst: 1} }, nil)
	cs, base := mcpSession(t, e)
	u := storeBomb(t, e, base, 10)
	for i, wantErr := range []bool{false, true} {
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_paste", Arguments: map[string]any{"url": u}})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError != wantErr || (wantErr && !strings.Contains(toolText(res), "rate limited")) {
			t.Fatalf("call %d: IsError = %v %s", i, res.IsError, toolText(res))
		}
	}
}

// The global budget is shared by every client, on the REST API and /mcp alike.
func TestCreateGlobalRate(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.RateCreateGlobal = config.Rate{Events: 2, Every: time.Hour, Burst: 2} }, nil)
	body, _ := encrypted(t, "x", "", false, "")
	for i, want := range []int{201, 201, 429} {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v1/pastes", bytes.NewReader(mustJSON(t, body)))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "198.51.100." + strconv.Itoa(i+1) + ":1234" // a new client each time
		w := httptest.NewRecorder()
		e.srv.ServeHTTP(w, r)
		if w.Code != want || (want == 429 && w.Header().Get("Retry-After") == "") {
			t.Fatalf("create %d = %d, want %d", i, w.Code, want)
		}
	}
	cs, _ := mcpSession(t, e)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "hi"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(toolText(res), "rate limited") {
		t.Fatalf("mcp create over the global budget: %s", toolText(res))
	}
	// Reads are not creations.
	if w := e.do(t, "GET", "/api/v1/config", nil, nil); w.Code != 200 {
		t.Fatalf("config = %d", w.Code)
	}
}

func TestHeadDoesNotBurn(t *testing.T) {
	e := newEnv(t, nil, nil)
	body, _ := encrypted(t, "secret", "", true, "")
	c := decode[createResponse](t, e.do(t, "POST", "/api/v1/pastes", body, nil))
	w := e.do(t, "HEAD", "/api/v1/pastes/"+c.ID, nil, nil)
	if w.Code != http.StatusMethodNotAllowed || strings.Contains(w.Header().Get("Allow"), "HEAD") ||
		!strings.Contains(w.Header().Get("Allow"), "GET") {
		t.Fatalf("HEAD = %d, Allow %q", w.Code, w.Header().Get("Allow"))
	}
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil); w.Code != 200 {
		t.Fatalf("paste consumed by HEAD: GET = %d", w.Code)
	}
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil); w.Code != 404 {
		t.Fatalf("burn paste read twice: %d", w.Code)
	}
	// HEAD stays allowed on side-effect-free GET routes.
	if w := e.do(t, "HEAD", "/api/v1/config", nil, nil); w.Code != 200 {
		t.Fatalf("HEAD /api/v1/config = %d", w.Code)
	}
}

func TestMetaDoesNotConsume(t *testing.T) {
	e := newEnv(t, nil, nil)
	body, _ := encrypted(t, "secret", "pw", true, "1h")
	c := decode[createResponse](t, e.do(t, "POST", "/api/v1/pastes", body, nil))
	for range 3 {
		w := e.do(t, "GET", "/api/v1/pastes/"+c.ID+"/meta", nil, nil)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("meta = %d %v", w.Code, w.Header())
		}
		m := decode[map[string]any](t, w)
		if m["id"] != c.ID || m["burn_after_reading"] != true || m["password"] != true || m["version"] != 1.0 ||
			m["expires_at"] == nil || m["created_at"] == nil {
			t.Fatalf("meta body = %v", m)
		}
		if _, ok := m["ciphertext"]; ok {
			t.Fatal("meta exposes the ciphertext")
		}
	}
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID, nil, nil); w.Code != 200 {
		t.Fatalf("paste consumed by meta: GET = %d", w.Code)
	}
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID+"/meta", nil, nil); w.Code != 404 || errCode(t, w) != "not_found" {
		t.Fatalf("meta after burn = %d %s", w.Code, w.Body)
	}
	*e.clock = e.clock.Add(2 * time.Hour)
	body, _ = encrypted(t, "x", "", false, "1h")
	c = decode[createResponse](t, e.do(t, "POST", "/api/v1/pastes", body, nil))
	*e.clock = e.clock.Add(2 * time.Hour)
	if w := e.do(t, "GET", "/api/v1/pastes/"+c.ID+"/meta", nil, nil); w.Code != 404 {
		t.Fatalf("meta of expired paste = %d", w.Code)
	}
}

type countingStore struct {
	store.Store
	pings atomic.Int32
}

func (c *countingStore) Ping(ctx context.Context) error {
	c.pings.Add(1)
	return c.Store.Ping(ctx)
}

func TestReadyzCachesPing(t *testing.T) {
	st, err := local.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cs := &countingStore{Store: st}
	srv, err := New(paste.NewService(cs, config.Default(), nil), Options{})
	if err != nil {
		t.Fatal(err)
	}
	metrics := srv.MetricsHandler()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			metrics.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/readyz", nil))
			if w.Code != 200 {
				t.Errorf("readyz = %d", w.Code)
			}
		})
	}
	wg.Wait()
	if n := cs.pings.Load(); n != 1 {
		t.Fatalf("storage pinged %d times, want 1", n)
	}
}

// Addresses appear in the access log at debug level only.
func TestAccessLogAddresses(t *testing.T) {
	for _, tc := range []struct {
		level slog.Level
		want  bool
	}{{slog.LevelInfo, false}, {slog.LevelDebug, true}} {
		var buf bytes.Buffer
		st, err := local.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.TrustedProxies, _ = config.ParsePrefixes("127.0.0.1")
		srv, err := New(paste.NewService(st, cfg, nil), Options{
			Logger: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: tc.level})),
		})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/config", nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		srv.ServeHTTP(httptest.NewRecorder(), r)
		got := strings.Contains(buf.String(), "client=203.0.113.7 peer=127.0.0.1")
		if got != tc.want || !strings.Contains(buf.String(), "path=/api/v1/config") {
			t.Fatalf("level %v: addresses logged = %v, want %v: %s", tc.level, got, tc.want, buf.String())
		}
	}
}

func TestWarnUntrustedForwarding(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	log := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), &slog.HandlerOptions{Level: slog.LevelWarn}))
	newSrv := func(trusted string) *Server {
		st, err := local.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.TrustedProxies, _ = config.ParsePrefixes(trusted)
		srv, err := New(paste.NewService(st, cfg, nil), Options{Logger: log})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	get := func(srv *Server, remote, xff string) {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/pastes/AbC123xYz789", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		srv.ServeHTTP(httptest.NewRecorder(), r)
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return strings.Count(buf.String(), "TRUSTED_PROXIES")
	}

	srv := newSrv("")
	get(srv, "203.0.113.1:1", "9.9.9.9") // public peer: a client, not a proxy
	get(srv, "127.0.0.1:1", "")          // no header
	if n := count(); n != 0 {
		t.Fatalf("unexpected warning (%d)", n)
	}
	get(srv, "127.0.0.1:1", "9.9.9.9")
	get(srv, "10.0.0.1:1", "9.9.9.9")
	if n := count(); n != 1 {
		t.Fatalf("warnings = %d, want exactly 1", n)
	}
	get(newSrv("127.0.0.1"), "127.0.0.1:1", "9.9.9.9") // trusted proxy
	if n := count(); n != 1 {
		t.Fatalf("warning for a trusted proxy (%d)", n)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestCreateTextNeedingJSONEscapes(t *testing.T) {
	const maxSize = 200 << 10 // above bodyOverhead, so the escaping allowance matters
	e := newEnv(t, func(c *config.Config) { c.MaxSize = maxSize }, nil)
	// Control characters are escaped as \u00XX: 6 bytes of JSON per byte of text.
	text := strings.Repeat("\x01", maxSize)
	if w := e.do(t, "POST", "/api/v1/pastes", map[string]any{"text": text}, nil); w.Code != http.StatusCreated {
		t.Fatalf("max_size text with escapes = %d %s", w.Code, w.Body)
	}
	if w := e.do(t, "POST", "/api/v1/pastes", map[string]any{"text": text + "\x01"}, nil); w.Code != 413 || errCode(t, w) != "too_large" {
		t.Fatalf("text over max_size = %d %s", w.Code, w.Body)
	}
}

func TestMCPToolMetadata(t *testing.T) {
	e := newEnv(t, nil, nil)
	cs, base := mcpSession(t, e)
	init := cs.InitializeResult()
	if init == nil || !strings.Contains(init.Instructions, "create_paste") {
		t.Fatalf("instructions: %+v", init)
	}
	tools := map[string]*mcp.Tool{}
	for tool, err := range cs.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		tools[tool.Name] = tool
	}
	create, get := tools["create_paste"], tools["get_paste"]
	if create == nil || get == nil {
		t.Fatalf("tools = %v", tools)
	}
	if a := create.Annotations; a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint ||
		a.OpenWorldHint == nil || !*a.OpenWorldHint {
		t.Fatalf("create_paste annotations: %+v", create.Annotations)
	}
	if a := get.Annotations; a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint {
		t.Fatalf("get_paste annotations: %+v", get.Annotations)
	}
	// The hosted server lists its real expirations.
	if !strings.Contains(create.Description, "5m, 1h, 1d, 1w, 1mo") || !strings.Contains(create.Description, "default 1d") {
		t.Fatalf("create_paste description: %s", create.Description)
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "x"}})
	if err != nil || res.IsError {
		t.Fatalf("create: %v %+v", err, res)
	}
	if !strings.HasPrefix(toolText(res), base+"/p/") {
		t.Fatalf("result must start with the URL: %q", toolText(res))
	}

	req := tools["request_secret_link"]
	if a := req.Annotations; req == nil || a == nil || !a.ReadOnlyHint || !a.IdempotentHint {
		t.Fatalf("request_secret_link: %+v", req)
	}
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      "request_secret_link",
		Arguments: map[string]any{"expires_in": "1h", "burn_after_reading": true, "require_password": true},
	})
	if err != nil || res.IsError || !strings.HasPrefix(toolText(res), base+"/?burn=1&expires=1h&password=1\n") {
		t.Fatalf("request_secret_link: %v %q", err, toolText(res))
	}
	res, err = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "request_secret_link", Arguments: map[string]any{"expires_in": "never"}})
	if err != nil || !res.IsError || !strings.Contains(toolText(res), "1mo") {
		t.Fatalf("never must be refused when not allowed: %v %q", err, toolText(res))
	}
}

func TestOriginTrialHeader(t *testing.T) {
	e := newEnv(t, nil, testFS())
	if h := e.do(t, "GET", "/", nil, nil).Header().Values("Origin-Trial"); len(h) != 0 {
		t.Fatalf("unexpected Origin-Trial without tokens: %q", h)
	}
	e = newEnv(t, func(c *config.Config) { c.WebMCPOriginTrial = []string{"QUJD", "REVG"} }, testFS())
	for _, p := range []string{"/", "/about", "/docs", "/p/AbC123xYz789", "/nope", "/index.html"} {
		if got := strings.Join(e.do(t, "GET", p, nil, nil).Header().Values("Origin-Trial"), ","); got != "QUJD,REVG" {
			t.Errorf("%s: Origin-Trial = %q", p, got)
		}
	}
	for _, p := range []string{"/api/v1/config", "/assets/app.js", "/favicon.svg", "/robots.txt"} {
		if h := e.do(t, "GET", p, nil, nil).Header().Values("Origin-Trial"); len(h) != 0 {
			t.Errorf("%s: unexpected Origin-Trial %q", p, h)
		}
	}
	// Fallback page (frontend not built).
	e = newEnv(t, func(c *config.Config) { c.WebMCPOriginTrial = []string{"QUJD"} }, nil)
	if got := e.do(t, "GET", "/", nil, nil).Header().Get("Origin-Trial"); got != "QUJD" {
		t.Errorf("fallback: Origin-Trial = %q", got)
	}
}
