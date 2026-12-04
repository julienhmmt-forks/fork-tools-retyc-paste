package server

import (
	"net/http"
	"slices"
	"strings"
)

// Route documents and registers one API endpoint. The same table drives the
// ServeMux and the generated OpenAPI document (internal/openapi), so the two
// cannot drift apart.
type Route struct {
	Method      string
	Pattern     string // ServeMux path pattern, also the OpenAPI path
	OperationID string
	Summary     string
	Description string
	Tags        []string
	// Request is a pointer to a struct describing path/header parameters
	// (`path`, `header` tags) and/or the JSON body; nil if none.
	Request any
	// BodyOneOf lists the alternative JSON body shapes (documented as oneOf).
	BodyOneOf []any
	// TextBody, if set, documents an alternative text/plain request body.
	TextBody  bool
	Responses []Response
	// TextResponses are responses documented with a text/plain body (and
	// their `header` fields); a status may appear in both lists.
	TextResponses []Response
	// NoHead refuses HEAD (405) on a GET route with side effects: ServeMux
	// otherwise routes HEAD to GET handlers, and a HEAD (link previews,
	// scanners) must never consume a burn-after-reading paste.
	NoHead bool

	handler func(*Server, http.ResponseWriter, *http.Request)
}

// Response documents one response of a Route.
type Response struct {
	Status      int
	Description string
	Body        any // pointer to the body type (may carry `header` fields); nil for no body
}

// Error responses shared by routes.
var (
	errBadRequest       = Response{http.StatusBadRequest, "Invalid request.", new(apiError)}
	errCreateForbidden  = Response{http.StatusForbidden, "Server-side encryption is disabled (`server_encryption_disabled`), or cross-site browser request (`cross_origin`).", new(apiError)}
	errNotFound         = Response{http.StatusNotFound, "Paste missing, expired, already burned, or invalid delete token (`not_found`).", new(apiError)}
	errMethodNotAllowed = Response{http.StatusMethodNotAllowed, "Method not allowed on this path (`method_not_allowed`); see the `Allow` header.", new(apiError)}
	errTooLarge         = Response{http.StatusRequestEntityTooLarge, "Paste or request body larger than `max_size` (`too_large`).", new(apiError)}
	errMediaType        = Response{http.StatusUnsupportedMediaType, "Unsupported Content-Type (`unsupported_media_type`).", new(apiError)}
	errRateLimited      = Response{http.StatusTooManyRequests, "Rate limit exceeded for this client IP (`rate_limited`).", new(rateLimitedError)}
	errInternal         = Response{http.StatusInternalServerError, "Unexpected server error (`internal`).", new(apiError)}
)

// APIRoutes returns the documented API routes.
func APIRoutes() []Route {
	return []Route{
		{
			Method: http.MethodGet, Pattern: "/api/v1/config", OperationID: "getConfig", Tags: []string{"pastes"},
			Summary:     "Get the instance configuration",
			Description: "Limits and options a client needs before creating a paste.",
			Responses: []Response{
				{http.StatusOK, "Instance configuration.", new(configResponse)},
				errMethodNotAllowed,
			},
			handler: (*Server).handleConfig,
		},
		{
			Method: http.MethodPost, Pattern: "/api/v1/pastes", OperationID: "createPaste", Tags: []string{"pastes"},
			Summary: "Create a paste",
			Description: "Three body shapes are accepted.\n\n" +
				"**Raw text** (`Content-Type: text/plain`, simplest): the body is the UTF-8 text, taken verbatim. A missing " +
				"Content-Type or `application/x-www-form-urlencoded` (curl's default for `--data-binary`) is treated the same " +
				"way, never form-decoded. Options go in the query " +
				"string (`expires`, `burn`) and the optional password in the `X-Paste-Password` header (never in the URL). " +
				"The server encrypts it and answers with the share URL (including `#<key>`) as a `text/plain` line, plus the " +
				"`X-Delete-Token` and `X-Expires-At` headers; send `Accept: application/json` to get the JSON response instead. " +
				"Example: `curl --data-binary @notes.txt https://paste.retyc.com/api/v1/pastes`.\n\n" +
				"**Client-encrypted** JSON (zero-knowledge): send `ciphertext`, `iv` and `salt` produced with the " +
				"v1 crypto format (AES-256-GCM, key in the URL fragment). The returned `url` has no key: append `#<key>` yourself.\n\n" +
				"**Plaintext** JSON (server-side encryption, detected by the `text` field): the server encrypts the text and returns " +
				"a `url` that includes `#<key>`, with `server_encrypted: true`.\n\n" +
				"Raw text and plaintext JSON are **not** zero-knowledge (the server sees the text while encrypting it) and can be " +
				"disabled by the operator (403). Cross-site browser requests are refused (403 `cross_origin`).",
			Request:   new(rawCreateParams),
			BodyOneOf: []any{new(encryptedCreateBody), new(plaintextCreateBody)},
			TextBody:  true,
			Responses: []Response{
				{http.StatusCreated, "Paste created; the delete token is returned only once. JSON requests get the JSON body. " +
					"Raw text requests get the share URL followed by a newline as `text/plain`, with the `X-Delete-Token` and " +
					"`X-Expires-At` headers, unless they send `Accept: application/json`.", new(createResponse)},
				errBadRequest, errCreateForbidden, errMethodNotAllowed, errTooLarge, errMediaType, errRateLimited, errInternal,
			},
			TextResponses: []Response{
				{http.StatusCreated, "", new(rawCreatedHeaders)},
			},
			handler: (*Server).handleCreate,
		},
		{
			Method: http.MethodGet, Pattern: "/api/v1/pastes/{id}", OperationID: "getPaste", Tags: []string{"pastes"},
			Summary: "Get an encrypted paste",
			Description: "Returns the encrypted paste; decrypt it client-side with the key from the URL fragment. " +
				"If `burn_after_reading` is true, this read atomically deletes the paste: only one reader ever gets it. " +
				"Responses carry `Cache-Control: no-store`. `HEAD` is refused (405): only an explicit `GET` consumes a paste.",
			Request: new(pasteIDParam),
			Responses: []Response{
				{http.StatusOK, "The encrypted paste.", new(pasteResponse)},
				errNotFound, errMethodNotAllowed, errRateLimited, errInternal,
			},
			NoHead:  true,
			handler: (*Server).handleGet,
		},
		{
			Method: http.MethodGet, Pattern: "/api/v1/pastes/{id}/meta", OperationID: "getPasteMeta", Tags: []string{"pastes"},
			Summary: "Get paste metadata without consuming it",
			Description: "Returns the flags and dates of a paste but not its ciphertext, and never consumes it, even with " +
				"`burn_after_reading`. Clients use it to ask for confirmation (or a password) before the consuming `GET`, so " +
				"that link scanners and previews cannot burn pastes. Rate-limited with the read bucket; responses carry " +
				"`Cache-Control: no-store`.",
			Request: new(pasteIDParam),
			Responses: []Response{
				{http.StatusOK, "The paste metadata.", new(pasteMetaResponse)},
				errNotFound, errMethodNotAllowed, errRateLimited, errInternal,
			},
			handler: (*Server).handleMeta,
		},
		{
			Method: http.MethodDelete, Pattern: "/api/v1/pastes/{id}", OperationID: "deletePaste", Tags: []string{"pastes"},
			Summary: "Delete a paste",
			Description: "Deletes a paste with the delete token returned at creation. A missing paste and a wrong token both yield 404. " +
				"Rate-limited with the create bucket (`RATE_CREATE`), not the read bucket: deletions are writes, and the " +
				"stricter bucket also bounds delete token guessing.",
			Request: new(deletePasteParams),
			Responses: []Response{
				{http.StatusNoContent, "Paste deleted.", nil},
				errNotFound, errMethodNotAllowed, errRateLimited, errInternal,
			},
			handler: (*Server).handleDelete,
		},
		{
			Method: http.MethodGet, Pattern: "/api/v1/openapi.json", OperationID: "getOpenAPI", Tags: []string{"meta"},
			Summary: "Get this OpenAPI document",
			Responses: []Response{
				{http.StatusOK, "OpenAPI 3.1 document.", new(map[string]any)},
			},
			handler: (*Server).handleOpenAPI,
		},
		{
			Method: http.MethodGet, Pattern: "/healthz", OperationID: "healthz", Tags: []string{"meta"},
			Summary:   "Liveness probe",
			Responses: []Response{{http.StatusOK, "The process is alive.", new(statusResponse)}},
			handler:   (*Server).handleHealth,
		},
		{
			Method: http.MethodGet, Pattern: "/readyz", OperationID: "readyz", Tags: []string{"meta"},
			Summary: "Readiness probe",
			Responses: []Response{
				{http.StatusOK, "Storage is reachable.", new(statusResponse)},
				{http.StatusServiceUnavailable, "Storage is unreachable (`unavailable`).", new(apiError)},
			},
			handler: (*Server).handleReady,
		},
	}
}

// registerAPI registers the API routes plus, for each path, a JSON 405
// handler for the other methods.
func (s *Server) registerAPI(mux *http.ServeMux) {
	allowed := map[string][]string{}
	noHead := map[string]bool{}
	var paths []string
	cop := newCrossOriginProtection()
	for _, rt := range APIRoutes() {
		h := rt.handler
		mux.Handle(rt.Method+" "+rt.Pattern, cop.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h(s, w, r) })))
		if _, ok := allowed[rt.Pattern]; !ok {
			paths = append(paths, rt.Pattern)
		}
		allowed[rt.Pattern] = append(allowed[rt.Pattern], rt.Method)
		if rt.Method == http.MethodGet {
			if rt.NoHead {
				noHead[rt.Pattern] = true
			} else {
				allowed[rt.Pattern] = append(allowed[rt.Pattern], http.MethodHead)
			}
		}
	}
	for _, p := range paths {
		methods := allowed[p]
		slices.Sort(methods)
		h := methodNotAllowed(strings.Join(methods, ", "))
		mux.Handle(p, h)
		if noHead[p] {
			// More specific than "GET p", which also matches HEAD.
			mux.Handle(http.MethodHead+" "+p, h)
		}
	}
}

// newCrossOriginProtection rejects cross-site browser requests on unsafe
// methods (Sec-Fetch-Site / Origin based). A text/plain POST is a CORS
// "simple request": without this, any website could make its visitors'
// browsers create pastes. Same-origin pages and non-browser clients (curl,
// AI tools, server-to-server MCP connectors) send no cross-site signal and
// pass.
func newCrossOriginProtection() *http.CrossOriginProtection {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusForbidden, "cross_origin", "cross-origin browser requests are not allowed")
	}))
	return cop
}
