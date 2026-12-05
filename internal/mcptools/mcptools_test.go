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
	if strings.Join(names, ",") != "create_paste,get_paste" {
		t.Fatalf("tools = %v", names)
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_paste", Arguments: map[string]any{"text": "local zk", "expires_in": "1h"}})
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
}
