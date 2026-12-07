package mcptools_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/retyc/retyc-paste/internal/mcptools"
	"github.com/retyc/retyc-paste/pkg/client"
)

func TestLocalGetRejectsOtherHosts(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	c, err := client.New("https://paste.example.com")
	if err != nil {
		t.Fatal(err)
	}
	b := &mcptools.LocalBackend{Client: c}
	_, err = b.Get(context.Background(), nil, mcptools.GetInput{URL: other.URL + "/p/AbC123xYz789#" + strings.Repeat("A", 43)})
	if !errors.Is(err, client.ErrForeignServer) || hits.Load() != 0 {
		t.Fatalf("err=%v hits=%d", err, hits.Load())
	}
}

// An unreadable burn-after-reading paste must not be consumed: the version is
// checked on the metadata, before the read.
func TestLocalGetUnsupportedVersionKeepsPaste(t *testing.T) {
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/meta") {
			_, _ = w.Write([]byte(`{"id":"AbC123xYz789","version":3,"password":false,"burn_after_reading":true,"created_at":"2026-01-01T00:00:00Z","expires_at":null}`))
			return
		}
		reads.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := &mcptools.LocalBackend{Client: c}
	_, err = b.Get(context.Background(), nil, mcptools.GetInput{URL: srv.URL + "/p/AbC123xYz789#" + strings.Repeat("A", 43)})
	if err == nil || !strings.Contains(err.Error(), "unsupported paste version 3") || reads.Load() != 0 {
		t.Fatalf("err=%v reads=%d", err, reads.Load())
	}
}
