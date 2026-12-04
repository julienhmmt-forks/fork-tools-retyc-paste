package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/retyc/retyc-paste/pkg/client"
)

func TestSanitizeForTerminal(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain text\n\tindented é 日本", "plain text\n\tindented é 日本"},
		{"\x1b[31mred\x1b[0m", "^[[31mred^[[0m"},
		{"a\rb\x07\x00", "a^Mb^G^@"},
		{"\x7f", "^?"},
		{"\u009b2J", "\\x9b2J"},
		{"\u202eevil", "\\u202eevil"},
		{"bad\xffutf8", "bad\\xffutf8"},
		{"\x1b]0;title\x07", "^[]0;title^G"},
	}
	for _, tt := range tests {
		if got := sanitizeForTerminal(tt.in); got != tt.want {
			t.Errorf("sanitizeForTerminal(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestGetRestrictedToServer(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer other.Close()
	key := strings.Repeat("A", 43)
	url := other.URL + "/p/AbC123xYz789#" + key

	var out, errb bytes.Buffer
	err := run(context.Background(), []string{"get", "--server", "http://127.0.0.1:1", url}, nil, &out, &errb)
	if !errors.Is(err, client.ErrForeignServer) || hits.Load() != 0 {
		t.Fatalf("foreign host: err=%v hits=%d", err, hits.Load())
	}
	// Explicit opt-in reaches the other host.
	_ = run(context.Background(), []string{"get", "--allow-any-host", "--server", "http://127.0.0.1:1", url}, nil, &out, &errb)
	if hits.Load() != 1 {
		t.Fatalf("allow-any-host: hits=%d", hits.Load())
	}
}
