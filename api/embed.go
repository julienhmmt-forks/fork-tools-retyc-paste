// Package api embeds the generated OpenAPI 3.1 document of the REST API.
//
// openapi.json is generated from the route table in internal/server: never
// edit it by hand, run "go generate ./api" (or "go generate ./...").
package api

import (
	_ "embed"
	"encoding/json"
)

//go:generate go run ../cmd/openapi-gen -o openapi.json

// OpenAPI is the OpenAPI 3.1 document (JSON).
//
//go:embed openapi.json
var OpenAPI []byte

// WithVersion returns the document with info.version set to version (the
// committed file carries the API contract version; servers report their build).
func WithVersion(version string) ([]byte, error) {
	if version == "" {
		return OpenAPI, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(OpenAPI, &doc); err != nil {
		return nil, err
	}
	var info map[string]any
	if raw, ok := doc["info"]; ok {
		if err := json.Unmarshal(raw, &info); err != nil {
			return nil, err
		}
	} else {
		info = map[string]any{}
	}
	info["version"] = version
	raw, err := json.Marshal(info)
	if err != nil {
		return nil, err
	}
	doc["info"] = raw
	out, err := json.MarshalIndent(doc, "", "  ")
	return append(out, '\n'), err
}
