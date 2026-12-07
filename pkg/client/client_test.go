package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/server"
	"github.com/retyc/retyc-paste/internal/store/local"
	"github.com/retyc/retyc-paste/pkg/client"
)

func newServer(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := local.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.RateCreate = config.Rate{} // tests create pastes in a row
	srv, err := server.New(paste.NewService(st, cfg, nil), server.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

func TestRoundTrip(t *testing.T) {
	ts := newServer(t)
	ctx := context.Background()
	c, err := client.New(ts.URL+"/", client.WithUserAgent("retyc-paste/test"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := c.Config(ctx)
	if err != nil || cfg.Version != "test" || cfg.DefaultExpiration != "1d" {
		t.Fatalf("config: %+v %v", cfg, err)
	}

	created, err := c.Create(ctx, "hello from the client", client.CreateOptions{ExpiresIn: "1h", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.URL, ts.URL+"/p/"+created.ID+"#") {
		t.Fatalf("url = %s", created.URL)
	}
	if _, _, err := c.Get(ctx, created.URL, ""); !errors.Is(err, client.ErrPasswordRequired) {
		t.Fatalf("no password: %v", err)
	}
	if _, _, err := c.Get(ctx, created.URL, "bad"); !errors.Is(err, client.ErrDecrypt) {
		t.Fatalf("bad password: %v", err)
	}
	text, p, err := c.Get(ctx, created.URL, "pw")
	if err != nil || text != "hello from the client" || !p.Password {
		t.Fatalf("get: %q %+v %v", text, p, err)
	}

	if err := c.Delete(ctx, created.ID, "wrong"); !client.IsNotFound(err) {
		t.Fatalf("delete wrong token: %v", err)
	}
	if err := c.Delete(ctx, created.ID, created.DeleteToken); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Get(ctx, created.URL, "pw"); !client.IsNotFound(err) {
		t.Fatalf("get after delete: %v", err)
	}
}

func TestCreateTooLarge(t *testing.T) {
	ts := newServer(t)
	c := mustClient(t, ts.URL)
	ctx := context.Background()
	// Compresses far below max_size, but the text itself is over it.
	text := strings.Repeat("a", int(config.Default().MaxSize)+1)
	if _, err := c.Create(ctx, text, client.CreateOptions{}); !errors.Is(err, client.ErrTooLarge) {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := c.Create(ctx, text[1:], client.CreateOptions{}); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
}

func TestTitleLanguage(t *testing.T) {
	ts := newServer(t)
	ctx := context.Background()
	c, _ := client.New(ts.URL)
	created, err := c.Create(ctx, "SELECT 1;\n", client.CreateOptions{Title: "q.sql", Language: "sql"})
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := c.Get(ctx, created.URL, "")
	if err != nil || p.Version != 2 {
		t.Fatalf("get: %+v %v", p, err)
	}
	got, err := p.DecryptContent(mustKey(t, created.URL), "")
	if err != nil || got != (client.Content{Text: "SELECT 1;\n", Title: "q.sql", Language: "sql"}) {
		t.Fatalf("content: %+v %v", got, err)
	}
	// Without metadata the paste stays in format v1.
	created, _ = c.Create(ctx, "plain", client.CreateOptions{})
	if _, p, err := c.Get(ctx, created.URL, ""); err != nil || p.Version != 1 {
		t.Fatalf("v1: %+v %v", p, err)
	}
	if _, err := c.Create(ctx, "x", client.CreateOptions{Language: "Bad Lang"}); err == nil {
		t.Fatal("invalid language accepted")
	}
}

func mustKey(t *testing.T, u string) []byte {
	t.Helper()
	su, err := client.ParseShareURL(u)
	if err != nil {
		t.Fatal(err)
	}
	return su.Key
}

func TestBurn(t *testing.T) {
	ts := newServer(t)
	ctx := context.Background()
	c, _ := client.New(ts.URL)
	created, err := c.Create(ctx, "once", client.CreateOptions{BurnAfterReading: true})
	if err != nil {
		t.Fatal(err)
	}
	if text, _, err := c.Get(ctx, created.URL, ""); err != nil || text != "once" {
		t.Fatalf("first read: %q %v", text, err)
	}
	if _, _, err := c.Get(ctx, created.URL, ""); !client.IsNotFound(err) {
		t.Fatalf("second read: %v", err)
	}
}

func TestAPIError(t *testing.T) {
	ts := newServer(t)
	c, _ := client.New(ts.URL)
	_, err := c.Create(context.Background(), "x", client.CreateOptions{ExpiresIn: "99y"})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 400 || apiErr.Code != "invalid_expiration" {
		t.Fatalf("err = %v", err)
	}
}

func TestParseShareURL(t *testing.T) {
	key := strings.Repeat("A", 43)
	tests := []struct {
		in     string
		server string
		ok     bool
	}{
		{"https://paste.example.com/p/AbC123xYz789#" + key, "https://paste.example.com", true},
		{"https://example.com/paste/p/AbC123xYz789#" + key, "https://example.com/paste", true},
		{"https://paste.example.com/p/AbC123xYz789", "", false},
		{"https://paste.example.com/p/short#" + key, "", false},
		{"https://paste.example.com/x/AbC123xYz789#" + key, "", false},
		{"ftp://paste.example.com/p/AbC123xYz789#" + key, "", false},
		{"https://paste.example.com/p/AbC123xYz789#bad", "", false},
	}
	for _, tt := range tests {
		su, err := client.ParseShareURL(tt.in)
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v", tt.in, err)
			continue
		}
		if tt.ok && (su.Server != tt.server || su.ID != "AbC123xYz789" || len(su.Key) != 32) {
			t.Errorf("%s: %+v", tt.in, su)
		}
	}
}

func TestShareURLFromBaseNotServer(t *testing.T) {
	var key string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"AbC123xYz789","url":"https://evil.example/p/AbC123xYz789","delete_token":"t"}`))
	}))
	defer ts.Close()
	c, _ := client.New(ts.URL + "/")
	created, err := c.Create(context.Background(), "x", client.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	key = strings.SplitN(created.URL, "#", 2)[0]
	if key != ts.URL+"/p/AbC123xYz789" {
		t.Fatalf("share URL not built from base: %q", created.URL)
	}
}

func TestGetRejectsForeignServer(t *testing.T) {
	c, _ := client.New("https://paste.example.com")
	k := strings.Repeat("A", 43)
	for _, u := range []string{
		"https://evil.example/p/AbC123xYz789#" + k,
		"http://paste.example.com/p/AbC123xYz789#" + k,
		"https://paste.example.com:8443/p/AbC123xYz789#" + k,
		"https://paste.example.com/sub/p/AbC123xYz789#" + k,
	} {
		if _, _, err := c.Get(context.Background(), u, ""); !errors.Is(err, client.ErrForeignServer) {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestRedirectsNotFollowed(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/x", http.StatusFound)
	}))
	defer ts.Close()
	for name, c := range map[string]*client.Client{
		"default": mustClient(t, ts.URL),
		"custom":  mustClient(t, ts.URL, client.WithHTTPClient(&http.Client{})),
	} {
		if _, err := c.Meta(context.Background(), "AbC123xYz789"); err == nil || hits.Load() != 0 {
			t.Errorf("%s: err=%v hits=%d", name, err, hits.Load())
		}
	}
}

func mustClient(t *testing.T, u string, opts ...client.Option) *client.Client {
	t.Helper()
	c, err := client.New(u, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParseShareURLErrorHidesKey(t *testing.T) {
	key := strings.Repeat("A", 43)
	for _, raw := range []string{
		"paste.retyc.com/p/AbC123xYz789#" + key,
		"https://paste.retyc.com/p/AbC123xYz789%23" + key, // # percent-encoded by a chat or mail client
	} {
		_, err := client.ParseShareURL(raw)
		if err == nil || strings.Contains(err.Error(), key) {
			t.Fatalf("%s: err=%v", raw, err)
		}
	}
}
