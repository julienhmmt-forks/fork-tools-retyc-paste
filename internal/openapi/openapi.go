// Package openapi generates the OpenAPI 3.1 document of the REST API from the
// route table of internal/server (code-first). It is used by go generate and
// tests only; the server binary embeds the generated file (package api).
package openapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/swaggest/jsonschema-go"
	oapi "github.com/swaggest/openapi-go"
	"github.com/swaggest/openapi-go/openapi31"

	"github.com/retyc/retyc-paste/internal/server"
)

// APIVersion is the REST API contract version (docs/SPEC.md v1). Servers
// report their build version in the document they serve.
const APIVersion = "1.0.0"

const description = "Zero-knowledge, encrypted, expiring pastes.\n\n" +
	"Clients encrypt text locally (AES-256-GCM, crypto format v1, see docs/SPEC.md) and only upload ciphertext; " +
	"the key travels in the share URL fragment (`#...`), which is never sent to the server. " +
	"A plaintext mode lets the server encrypt instead (not zero-knowledge, can be disabled).\n\n" +
	"Errors use the body `{\"error\": {\"code\": \"...\", \"message\": \"...\"}}`."

func ptr[T any](v T) *T { return &v }

// Generate returns the OpenAPI document as indented, deterministic JSON.
func Generate() ([]byte, error) {
	r := openapi31.NewReflector()
	r.DefaultOptions = append(r.DefaultOptions,
		jsonschema.InterceptDefName(func(_ reflect.Type, name string) string {
			name = strings.TrimPrefix(name, "Server")
			return strings.ToUpper(name[:1]) + name[1:]
		}),
	)
	r.Spec.Info.
		WithTitle("retyc-paste").
		WithVersion(APIVersion).
		WithDescription(description).
		WithContact(openapi31.Contact{Name: ptr("Retyc"), URL: ptr("https://retyc.com/")}).
		WithLicense(openapi31.License{Name: "AGPL-3.0-only", Identifier: ptr("AGPL-3.0-only")})
	r.Spec.WithServers(openapi31.Server{URL: "/"})
	r.Spec.WithExternalDocs(openapi31.ExternalDocumentation{
		Description: ptr("Source code and specification"),
		URL:         "https://github.com/retyc/retyc-paste",
	})
	r.Spec.WithTags(
		openapi31.Tag{Name: "pastes", Description: ptr("Create, read and delete encrypted pastes.")},
		openapi31.Tag{Name: "meta", Description: ptr("Health checks and API description.")},
	)

	for _, rt := range server.APIRoutes() {
		oc, err := r.NewOperationContext(rt.Method, rt.Pattern)
		if err != nil {
			return nil, fmt.Errorf("openapi: %s %s: %w", rt.Method, rt.Pattern, err)
		}
		oc.SetID(rt.OperationID)
		oc.SetSummary(rt.Summary)
		oc.SetDescription(rt.Description)
		oc.SetTags(rt.Tags...)
		if rt.Request != nil {
			oc.AddReqStructure(rt.Request)
		}
		if len(rt.BodyOneOf) > 0 {
			oc.AddReqStructure(jsonschema.OneOf(rt.BodyOneOf...), func(cu *oapi.ContentUnit) {
				cu.Description = "Client-encrypted body, or plaintext body (server-side encryption)."
			})
		}
		if rt.TextBody {
			oc.AddReqStructure(nil, oapi.WithContentType("text/plain"), func(cu *oapi.ContentUnit) {
				cu.Description = "JSON: client-encrypted body, or plaintext body (server-side encryption). " +
					"text/plain: the raw UTF-8 text, encrypted server-side."
			})
		}
		for _, resp := range rt.Responses {
			oc.AddRespStructure(resp.Body, oapi.WithHTTPStatus(resp.Status), func(cu *oapi.ContentUnit) {
				cu.Description = resp.Description
			})
		}
		for _, resp := range rt.TextResponses {
			oc.AddRespStructure(resp.Body, oapi.WithHTTPStatus(resp.Status), oapi.WithContentType("text/plain"))
		}
		if err := r.AddOperation(oc); err != nil {
			return nil, fmt.Errorf("openapi: %s %s: %w", rt.Method, rt.Pattern, err)
		}
	}

	raw, err := json.Marshal(r.Spec)
	if err != nil {
		return nil, fmt.Errorf("openapi: marshal: %w", err)
	}
	// Re-indent: map keys are sorted by encoding/json, so output is stable.
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return nil, fmt.Errorf("openapi: indent: %w", err)
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}
