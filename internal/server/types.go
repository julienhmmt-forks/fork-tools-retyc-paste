package server

import "time"

// API wire types. Struct tags other than `json` only feed the generated
// OpenAPI document (internal/openapi); they cost nothing at runtime.

type apiError struct {
	Error errorBody `json:"error" required:"true"`
}

type errorBody struct {
	Code    string `json:"code" required:"true" description:"Stable snake_case error code." example:"not_found"`
	Message string `json:"message" required:"true" description:"Human-readable message." example:"paste not found or expired"`
}

// rateLimitedError documents the 429 response.
type rateLimitedError struct {
	RetryAfter int `header:"Retry-After" description:"Seconds to wait before retrying." example:"6"`
	apiError
}

type statusResponse struct {
	Status string `json:"status" required:"true" example:"ok"`
}

type configResponse struct {
	Version               string   `json:"version" required:"true" description:"Server version." example:"1.0.0"`
	MaxSize               int64    `json:"max_size" required:"true" description:"Maximum paste size in bytes (decoded ciphertext, or UTF-8 text in plaintext mode)." example:"131072"`
	Expirations           []string `json:"expirations" required:"true" description:"Accepted values for expires_in (besides never, see allow_never)." example:"[\"5m\",\"1h\",\"1d\",\"1w\",\"1mo\"]"`
	DefaultExpiration     string   `json:"default_expiration" required:"true" description:"Expiration used when expires_in is omitted." example:"1d"`
	AllowNever            bool     `json:"allow_never" required:"true" description:"Whether expires_in may be \"never\"."`
	AllowServerEncryption bool     `json:"allow_server_encryption" required:"true" description:"Whether the plaintext (server-side encryption) mode is enabled."`
	MCPEnabled            bool     `json:"mcp_enabled" required:"true" description:"Whether the hosted MCP endpoint /mcp is enabled."`
}

// encryptedCreateBody and plaintextCreateBody document the two shapes of the
// create request; the handler decodes both through createRequest.
type encryptedCreateBody struct {
	_                struct{} `additionalProperties:"false"`
	Version          int      `json:"version,omitempty" enum:"1,2" description:"Crypto format of the ciphertext: 1 (text only) or 2 (encrypted title and language header). Omitted: 1." example:"1"`
	Ciphertext       string   `json:"ciphertext" required:"true" pattern:"^[A-Za-z0-9_-]+$" minLength:"22" description:"base64url (no padding) of the AES-256-GCM ciphertext with its 16-byte tag appended. Decoded size at most max_size." example:"q83vEjRWeJA_Ilk8ZrLm1nGTPQ"`
	IV               string   `json:"iv" required:"true" pattern:"^[A-Za-z0-9_-]{16}$" description:"base64url (no padding) of the 12-byte IV." example:"yMnKy8zNzs_Q0dLT"`
	Salt             string   `json:"salt" required:"true" pattern:"^[A-Za-z0-9_-]{22}$" description:"base64url (no padding) of the 16-byte salt." example:"ZGVmZ2hpamtsbW5vcHFycw"`
	Password         bool     `json:"password" description:"True if the key is derived with a password (bound in the AAD)."`
	BurnAfterReading bool     `json:"burn_after_reading" description:"Delete the paste on its first read (bound in the AAD)."`
	ExpiresIn        string   `json:"expires_in,omitempty" description:"One of the configured expirations (GET /api/v1/config), or \"never\" if allowed. Omitted: default expiration." example:"1d"`
}

type plaintextCreateBody struct {
	_                struct{} `additionalProperties:"false"`
	Text             string   `json:"text" required:"true" minLength:"1" description:"UTF-8 text to encrypt server-side (not zero-knowledge). At most max_size bytes." example:"hello"`
	Password         string   `json:"password,omitempty" description:"Optional password."`
	Title            string   `json:"title,omitempty" maxLength:"256" description:"Optional title or file name (at most 256 bytes of UTF-8, no control or bidirectional control characters), encrypted with the text." example:"main.go"`
	Language         string   `json:"language,omitempty" pattern:"^[a-z0-9][a-z0-9+#._-]{0,31}$" description:"Optional syntax of the text for highlighting, e.g. go, python, diff, markdown; plaintext for none. Encrypted with the text." example:"go"`
	BurnAfterReading bool     `json:"burn_after_reading" description:"Delete the paste on its first read."`
	ExpiresIn        string   `json:"expires_in,omitempty" description:"One of the configured expirations (GET /api/v1/config), or \"never\" if allowed. Omitted: default expiration." example:"1d"`
}

type createResponse struct {
	ID              string     `json:"id" required:"true" pattern:"^[0-9A-Za-z]{12}$" example:"AbC123xYz789"`
	URL             string     `json:"url" required:"true" format:"uri" description:"Share URL. Includes #<key> only when server_encrypted is true." example:"https://paste.retyc.com/p/AbC123xYz789"`
	DeleteToken     string     `json:"delete_token" required:"true" pattern:"^[A-Za-z0-9_-]{43}$" description:"Secret token for DELETE (X-Delete-Token header). Returned only once."`
	ExpiresAt       *time.Time `json:"expires_at" required:"true" description:"Expiry time, null if the paste never expires."`
	ServerEncrypted bool       `json:"server_encrypted" required:"true" description:"True if the server encrypted the text (plaintext mode): not zero-knowledge."`
}

type pasteResponse struct {
	ID               string     `json:"id" required:"true" pattern:"^[0-9A-Za-z]{12}$" example:"AbC123xYz789"`
	Version          int        `json:"version" required:"true" enum:"1,2" description:"Crypto format version."`
	Ciphertext       string     `json:"ciphertext" required:"true" pattern:"^[A-Za-z0-9_-]+$" description:"base64url (no padding) ciphertext with the GCM tag appended."`
	IV               string     `json:"iv" required:"true" pattern:"^[A-Za-z0-9_-]{16}$" description:"base64url (no padding) 12-byte IV."`
	Salt             string     `json:"salt" required:"true" pattern:"^[A-Za-z0-9_-]{22}$" description:"base64url (no padding) 16-byte salt."`
	Password         bool       `json:"password" required:"true" description:"A password is needed to decrypt."`
	BurnAfterReading bool       `json:"burn_after_reading" required:"true" description:"The paste was deleted by this read."`
	CreatedAt        time.Time  `json:"created_at" required:"true"`
	ExpiresAt        *time.Time `json:"expires_at" required:"true" description:"Expiry time, null if the paste never expires."`
}

type pasteMetaResponse struct {
	ID               string     `json:"id" required:"true" pattern:"^[0-9A-Za-z]{12}$" example:"AbC123xYz789"`
	Version          int        `json:"version" required:"true" enum:"1,2" description:"Crypto format version."`
	Password         bool       `json:"password" required:"true" description:"A password is needed to decrypt."`
	BurnAfterReading bool       `json:"burn_after_reading" required:"true" description:"The paste will be deleted by its first GET /api/v1/pastes/{id}."`
	CreatedAt        time.Time  `json:"created_at" required:"true"`
	ExpiresAt        *time.Time `json:"expires_at" required:"true" description:"Expiry time, null if the paste never expires."`
}

type pasteIDParam struct {
	ID string `path:"id" pattern:"^[0-9A-Za-z]{12}$" description:"Paste identifier." example:"AbC123xYz789"`
}

type deletePasteParams struct {
	ID          string `path:"id" pattern:"^[0-9A-Za-z]{12}$" description:"Paste identifier." example:"AbC123xYz789"`
	DeleteToken string `header:"X-Delete-Token" required:"true" description:"Delete token returned at creation."`
}

// rawCreateParams documents the query and header parameters of a raw
// text/plain create; JSON bodies carry these options in the body instead.
type rawCreateParams struct {
	Expires  string `query:"expires" description:"text/plain body only: one of the configured expirations (GET /api/v1/config), or \"never\" if allowed. Omitted: default expiration." example:"1d"`
	Burn     string `query:"burn" enum:"1,true,0,false" description:"text/plain body only: 1 or true to delete the paste on its first read."`
	Password string `header:"X-Paste-Password" description:"text/plain body only: optional password, also needed to read the paste. Never put it in the URL."`
	Title    string `header:"X-Paste-Title" description:"text/plain body only: optional title or file name (UTF-8, at most 256 bytes), encrypted with the text." example:"main.go"`
	Language string `header:"X-Paste-Language" description:"text/plain body only: optional syntax for highlighting, e.g. go, diff, markdown." example:"go"`
}

// rawCreatedHeaders documents the text/plain 201 response of a raw create.
type rawCreatedHeaders struct {
	DeleteToken string `header:"X-Delete-Token" description:"text/plain response only: secret token for DELETE. Returned only once."`
	ExpiresAt   string `header:"X-Expires-At" description:"text/plain response only: RFC 3339 expiry time, or never." example:"2026-12-05T10:00:00Z"`
}
