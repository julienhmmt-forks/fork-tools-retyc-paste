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
