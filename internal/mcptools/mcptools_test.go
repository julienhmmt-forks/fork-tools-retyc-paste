package mcptools_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/mcptools"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/server"
	"github.com/retyc/retyc-paste/internal/store/local"
	"github.com/retyc/retyc-paste/pkg/client"
)

func TestLocalBackend(t *testing.T) {
	st, err := local.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.AllowServerEncryption = false // the local backend never needs it
	cfg.RateCreate = config.Rate{}    // tests create pastes in a row
	srv, err := server.New(paste.NewService(st, cfg, nil), server.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	c, err := client.New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := mcptools.NewServer(&mcptools.LocalBackend{Client: c}, mcptools.Options{Version: "test"})
	st1, st2 := mcp.NewInMemoryTransports()
	if _, err := s.Connect(ctx, st1, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil).Connect(ctx, st2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	var names []string
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, tool.Name)
		if tool.Description == "" {
			t.Errorf("tool %s has no description", tool.Name)
		}
	}
	if strings.Join(names, ",") != "create_paste,get_paste,request_secret_link" {
		t.Fatalf("tools = %v", names)
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "local zk", "expires_in": "1h", "title": "notes.md", "language": "markdown"}})
	if err != nil || res.IsError {
		t.Fatalf("create: %v %+v", err, res)
	}
	var out mcptools.CreateOutput
	data, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(data, &out); err != nil || !out.ZeroKnowledge || !strings.HasPrefix(out.URL, ts.URL+"/p/") {
		t.Fatalf("create output: %s", data)
	}
	if !strings.Contains(res.Content[0].(*mcp.TextContent).Text, out.URL) {
		t.Fatal("text result does not include the share URL")
	}

	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "get_paste", Arguments: map[string]any{"url": out.URL}})
	if err != nil || res.IsError || res.Content[0].(*mcp.TextContent).Text != "local zk" {
		t.Fatalf("get: %v %+v", err, res)
	}
	var got mcptools.GetOutput
	data, _ = json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(data, &got); err != nil || got.Title != "notes.md" || got.Language != "markdown" {
		t.Fatalf("get output: %s", data)
	}

	// A burn-after-reading paste is not destroyed by a call without its password.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "once", "password": "pw", "burn_after_reading": true}})
	if err != nil || res.IsError {
		t.Fatalf("create burn: %v %+v", err, res)
	}
	data, _ = json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "get_paste", Arguments: map[string]any{"url": out.URL}})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "password required") {
		t.Fatalf("get without password: %v %+v", err, res)
	}
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "get_paste", Arguments: map[string]any{"url": out.URL, "password": "pw"}})
	if err != nil || res.IsError || res.Content[0].(*mcp.TextContent).Text != "once" {
		t.Fatalf("get with password after a refused call: %v %+v", err, res)
	}

	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "x", "expires_in": "42y"}})
	if err != nil || !res.IsError {
		t.Fatalf("expected tool error: %v %+v", err, res)
	}

	// The local server reads the expirations from the server it talks to.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "request_secret_link", Arguments: map[string]any{"expires_in": "1w", "burn_after_reading": true}})
	if err != nil || res.IsError {
		t.Fatalf("request_secret_link: %v %+v", err, res)
	}
	var link mcptools.RequestLinkOutput
	data, _ = json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(data, &link); err != nil || link.URL != ts.URL+"/?burn=1&expires=1w" {
		t.Fatalf("request_secret_link output: %s", data)
	}
}

func TestRequestLink(t *testing.T) {
	ls := &mcptools.LinkSettings{BaseURL: "https://paste.retyc.com/", Expirations: []string{"1h", "1d"}}
	for _, tc := range []struct {
		in   mcptools.RequestLinkInput
		want string
	}{
		{mcptools.RequestLinkInput{}, "https://paste.retyc.com/"},
		{mcptools.RequestLinkInput{ExpiresIn: "1h"}, "https://paste.retyc.com/?expires=1h"},
		{mcptools.RequestLinkInput{BurnAfterReading: true, RequirePassword: true}, "https://paste.retyc.com/?burn=1&password=1"},
	} {
		out, err := mcptools.RequestLink(ls, tc.in)
		if err != nil || out.URL != tc.want {
			t.Errorf("%+v: %v %v, want %s", tc.in, out, err, tc.want)
		}
	}
	for _, exp := range []string{"never", "1H", "1h&password=secret"} {
		if _, err := mcptools.RequestLink(ls, mcptools.RequestLinkInput{ExpiresIn: exp}); err == nil {
			t.Errorf("expires_in %q accepted", exp)
		}
	}
	if _, err := mcptools.RequestLink(&mcptools.LinkSettings{}, mcptools.RequestLinkInput{}); err == nil {
		t.Error("empty base URL accepted")
	}
}
