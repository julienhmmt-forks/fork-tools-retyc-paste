package openapi

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/retyc/retyc-paste/api"
	"github.com/retyc/retyc-paste/internal/server"
)

func TestCommittedSpecUpToDate(t *testing.T) {
	got, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, api.OpenAPI) {
		t.Fatal("api/openapi.json is out of date: run go generate ./...")
	}
	again, err := Generate()
	if err != nil || !bytes.Equal(got, again) {
		t.Fatal("generation is not deterministic")
	}
}

func TestSpecShape(t *testing.T) {
	var doc struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			Title   string `json:"title"`
			License struct {
				Identifier string `json:"identifier"`
			} `json:"license"`
		} `json:"info"`
		Paths map[string]map[string]struct {
			OperationID string                     `json:"operationId"`
			Responses   map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(api.OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI != "3.1.0" || doc.Info.Title != "retyc-paste" || doc.Info.License.Identifier != "AGPL-3.0-only" {
		t.Fatalf("unexpected header: %+v", doc)
	}
	seen := map[string]bool{}
	for _, rt := range server.APIRoutes() {
		op, ok := doc.Paths[rt.Pattern][strings.ToLower(rt.Method)]
		if !ok {
			t.Errorf("%s %s missing from the spec", rt.Method, rt.Pattern)
			continue
		}
		if op.OperationID != rt.OperationID || seen[op.OperationID] {
			t.Errorf("%s %s: bad or duplicate operationId %q", rt.Method, rt.Pattern, op.OperationID)
		}
		seen[op.OperationID] = true
		for _, r := range rt.Responses {
			if _, ok := op.Responses[strconv.Itoa(r.Status)]; !ok {
				t.Errorf("%s %s: response %d missing", rt.Method, rt.Pattern, r.Status)
			}
		}
	}
}
