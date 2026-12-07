// Package client is a Go client for the retyc-paste REST API (docs/SPEC.md §4).
//
// Pastes are encrypted and decrypted locally: the key never leaves the
// process (it only appears in the share URL fragment, which is never sent).
package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/retyc/retyc-paste/internal/crypto"
)

// DefaultUserAgent is sent when no user agent is configured.
const DefaultUserAgent = "retyc-paste-go-client"

// maxResponse caps API response bodies.
const maxResponse = 64 << 20

// maxPlaintext caps decompressed paste text (decompression bomb guard).
const maxPlaintext = 16 << 20

// Client talks to one retyc-paste server.
type Client struct {
	base      *url.URL
	http      *http.Client
	userAgent string

	mu      sync.Mutex
	maxSize int64 // server max_size, 0 until fetched
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient sets the HTTP client (default: 30s timeout). Redirects are
// never followed, even with a custom client: the server never redirects its
// API, and following one could leak the request to another host.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		cp := *h
		cp.CheckRedirect = noRedirect
		c.http = &cp
	}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// WithUserAgent sets the User-Agent header, e.g. "retyc-paste/1.0.0".
func WithUserAgent(ua string) Option { return func(c *Client) { c.userAgent = ua } }

// New returns a client for the server at baseURL (e.g. https://paste.example.com).
func New(baseURL string, opts ...Option) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("client: invalid server URL (expected http(s)://host)")
	}
	u.RawQuery, u.Fragment = "", ""
	c := &Client{base: u, http: &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}, userAgent: DefaultUserAgent}
	for _, o := range opts {
		o(c)
	}
	return c, nil
}

// BaseURL returns the server base URL.
func (c *Client) BaseURL() string { return c.base.String() }

// APIError is an error response from the server.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration // set for 429
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s (%d %s)", e.Message, e.Status, e.Code)
}

// IsNotFound reports whether err is a 404 from the server.
func IsNotFound(err error) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// ErrPasswordRequired is returned by Decrypt when the paste needs a password.
var ErrPasswordRequired = errors.New("password required")

// ErrDecrypt is returned when decryption fails (wrong key or password).
var ErrDecrypt = errors.New("decryption failed (wrong key or password)")

// ErrTooLarge is returned by Create when the text exceeds the server's max_size.
var ErrTooLarge = errors.New("paste is too large")

func (c *Client) do(ctx context.Context, method, path string, body any, hdr http.Header, out any) error {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("client: encode: %w", err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, r)
	if err != nil {
		return fmt.Errorf("client: %w", err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("client: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("client: read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		apiErr := &APIError{Status: resp.StatusCode, Code: "http_error", Message: http.StatusText(resp.StatusCode)}
		var env struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error.Code != "" {
			apiErr.Code, apiErr.Message = env.Error.Code, env.Error.Message
		}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
			apiErr.RetryAfter = time.Duration(s) * time.Second
		}
		return apiErr
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("client: decode response: %w", err)
	}
	return nil
}

// ServerConfig is the public server configuration.
type ServerConfig struct {
	Version               string   `json:"version"`
	MaxSize               int64    `json:"max_size"`
	Expirations           []string `json:"expirations"`
	DefaultExpiration     string   `json:"default_expiration"`
	AllowNever            bool     `json:"allow_never"`
	AllowServerEncryption bool     `json:"allow_server_encryption"`
}

// Config fetches the server configuration.
func (c *Client) Config(ctx context.Context) (*ServerConfig, error) {
	var cfg ServerConfig
	if err := c.do(ctx, http.MethodGet, "/api/v1/config", nil, nil, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// CreateOptions are the paste options.
type CreateOptions struct {
	ExpiresIn        string // e.g. "1d"; empty: server default
	BurnAfterReading bool
	Password         string // empty: no password
	// Title and Language are optional (docs/SPEC.md §2): encrypted with the
	// text, they need a server that accepts format v2.
	Title    string // title or file name, e.g. "main.go"
	Language string // syntax for highlighting, e.g. "go", "diff", "plaintext"
}

// Content is a decrypted paste.
type Content struct {
	Text     string
	Title    string // empty if none
	Language string // empty if none
}

// Created is a newly created paste.
type Created struct {
	ID          string
	URL         string // share URL including the #key fragment
	DeleteToken string
	ExpiresAt   *time.Time
}

type createRequest struct {
	Version          int    `json:"version,omitempty"` // omitted for v1: older servers refuse the field
	Ciphertext       string `json:"ciphertext"`
	IV               string `json:"iv"`
	Salt             string `json:"salt"`
	Password         bool   `json:"password"`
	BurnAfterReading bool   `json:"burn_after_reading"`
	ExpiresIn        string `json:"expires_in,omitempty"`
}

type createResponse struct {
	ID              string     `json:"id"`
	URL             string     `json:"url"`
	DeleteToken     string     `json:"delete_token"`
	ExpiresAt       *time.Time `json:"expires_at"`
	ServerEncrypted bool       `json:"server_encrypted"`
}

var b64 = base64.RawURLEncoding

// serverMaxSize returns the server's max_size, fetched once. It returns 0 when
// the configuration cannot be read: the server still enforces its limit.
func (c *Client) serverMaxSize(ctx context.Context) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.maxSize <= 0 {
		if cfg, err := c.Config(ctx); err == nil {
			c.maxSize = cfg.MaxSize
		}
	}
	return c.maxSize
}

// Create encrypts text locally and uploads it. Text over the server's max_size
// in UTF-8 bytes is refused with ErrTooLarge, like the web UI: the server only
// bounds the ciphertext, so the limit would otherwise depend on how well the
// text compresses.
func (c *Client) Create(ctx context.Context, text string, opts CreateOptions) (*Created, error) {
	if limit := c.serverMaxSize(ctx); limit > 0 && int64(len(text)) > limit {
		return nil, fmt.Errorf("%w: %d bytes, the server limit is %d bytes", ErrTooLarge, len(text), limit)
	}
	key, err := crypto.NewKey()
	if err != nil {
		return nil, fmt.Errorf("client: %w", err)
	}
	sealed, err := crypto.EncryptContent(key, crypto.Content{Text: text, Title: opts.Title, Language: opts.Language},
		opts.Password, opts.BurnAfterReading)
	if err != nil {
		return nil, fmt.Errorf("client: encrypt: %w", err)
	}
	version := 0
	if sealed.Flags.Version != crypto.Version {
		version = sealed.Flags.Version
	}
	var resp createResponse
	err = c.do(ctx, http.MethodPost, "/api/v1/pastes", createRequest{
		Version:          version,
		Ciphertext:       b64.EncodeToString(sealed.Ciphertext),
		IV:               b64.EncodeToString(sealed.IV),
		Salt:             b64.EncodeToString(sealed.Salt),
		Password:         sealed.Flags.Password,
		BurnAfterReading: sealed.Flags.BurnAfterReading,
		ExpiresIn:        opts.ExpiresIn,
	}, nil, &resp)
	if err != nil {
		return nil, err
	}
	if !validID(resp.ID) {
		return nil, errors.New("client: invalid create response")
	}
	// The share URL is built from the configured base URL, never from the
	// server-supplied "url": a hostile or misconfigured server must not be
	// able to point users (or the key) elsewhere.
	return &Created{
		ID:          resp.ID,
		URL:         c.base.String() + "/p/" + resp.ID + "#" + crypto.EncodeKey(key),
		DeleteToken: resp.DeleteToken,
		ExpiresAt:   resp.ExpiresAt,
	}, nil
}

// Encrypted is a paste as returned by the server, still encrypted.
type Encrypted struct {
	ID               string     `json:"id"`
	Version          int        `json:"version"`
	Ciphertext       string     `json:"ciphertext"`
	IV               string     `json:"iv"`
	Salt             string     `json:"salt"`
	Password         bool       `json:"password"`
	BurnAfterReading bool       `json:"burn_after_reading"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        *time.Time `json:"expires_at"`
}

// Decrypt decrypts the paste with the key from the share URL and the password
// (empty if none) and returns its text. The AAD is rebuilt from the flags
// returned by the server.
func (e *Encrypted) Decrypt(key []byte, password string) (string, error) {
	c, err := e.DecryptContent(key, password)
	return c.Text, err
}

// DecryptContent is Decrypt returning the title and language too.
func (e *Encrypted) DecryptContent(key []byte, password string) (Content, error) {
	if !crypto.SupportedVersion(e.Version) {
		return Content{}, fmt.Errorf("client: unsupported paste version %d", e.Version)
	}
	if e.Password && password == "" {
		return Content{}, ErrPasswordRequired
	}
	ct, err1 := b64.DecodeString(e.Ciphertext)
	iv, err2 := b64.DecodeString(e.IV)
	salt, err3 := b64.DecodeString(e.Salt)
	if err := errors.Join(err1, err2, err3); err != nil {
		return Content{}, fmt.Errorf("client: invalid paste encoding: %w", err)
	}
	c, err := crypto.DecryptContent(key, &crypto.Sealed{
		Ciphertext: ct, IV: iv, Salt: salt,
		Flags: crypto.Flags{BurnAfterReading: e.BurnAfterReading, Password: e.Password, Version: e.Version},
	}, password, maxPlaintext)
	if err != nil {
		if errors.Is(err, crypto.ErrDecrypt) {
			return Content{}, ErrDecrypt
		}
		return Content{}, fmt.Errorf("client: %w", err)
	}
	return Content(c), nil
}

func validID(id string) bool {
	return len(id) == 12 && strings.Trim(id, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") == ""
}

// Fetch downloads an encrypted paste. Burn-after-reading pastes are destroyed
// on the server by this call: use Meta first to ask for user intent.
func (c *Client) Fetch(ctx context.Context, id string) (*Encrypted, error) {
	var p Encrypted
	if err := c.do(ctx, http.MethodGet, "/api/v1/pastes/"+url.PathEscape(id), nil, nil, &p); err != nil {
		return nil, err
	}
	if p.ID != id {
		return nil, errors.New("client: the server returned another paste")
	}
	return &p, nil
}

// Meta is the public metadata of a paste.
type Meta struct {
	ID               string     `json:"id"`
	Version          int        `json:"version"`
	Password         bool       `json:"password"`
	BurnAfterReading bool       `json:"burn_after_reading"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        *time.Time `json:"expires_at"`
}

// Meta fetches the metadata of a paste. It never consumes the paste.
func (c *Client) Meta(ctx context.Context, id string) (*Meta, error) {
	var m Meta
	if err := c.do(ctx, http.MethodGet, "/api/v1/pastes/"+url.PathEscape(id)+"/meta", nil, nil, &m); err != nil {
		return nil, err
	}
	if m.ID != id {
		return nil, errors.New("client: the server returned another paste")
	}
	return &m, nil
}

// ErrForeignServer is returned when a share URL points to another server than
// the client's: fetching it would send a request to an arbitrary host.
var ErrForeignServer = errors.New("share URL does not point to the configured server")

// SameServer reports whether the share URL points to this client's server
// (same scheme, host and path prefix).
func (c *Client) SameServer(su *ShareURL) bool {
	u, err := url.Parse(su.Server)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, c.base.Scheme) && strings.EqualFold(u.Host, c.base.Host) &&
		strings.TrimRight(u.Path, "/") == strings.TrimRight(c.base.Path, "/")
}

// ShareURL is a parsed share URL.
type ShareURL struct {
	Server string // base URL, e.g. https://paste.example.com
	ID     string
	Key    []byte
}

// ParseShareURL parses https://host/p/<id>#<key>. A prefix path before /p/ is
// kept in Server, for instances served under a sub-path.
func ParseShareURL(raw string) (*ShareURL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("client: invalid share URL (expected https://host/p/<id>#<key>)") // never echo it: it holds the key
	}
	i := strings.LastIndex(u.Path, "/p/")
	if i < 0 {
		return nil, errors.New("client: not a paste URL (expected https://host/p/<id>#<key>)")
	}
	id := u.Path[i+3:]
	if !validID(id) {
		return nil, errors.New("client: invalid paste id (expected 12 letters or digits)") // the path may hold the key
	}
	if u.Fragment == "" {
		return nil, errors.New("client: the share URL has no #key fragment")
	}
	key, err := crypto.DecodeKey(u.Fragment)
	if err != nil {
		return nil, errors.New("client: invalid key in the share URL fragment")
	}
	return &ShareURL{Server: u.Scheme + "://" + u.Host + u.Path[:i], ID: id, Key: key}, nil
}

// Get fetches and decrypts the paste at shareURL from this client's server.
// A URL pointing to another server fails with ErrForeignServer; callers that
// really want it must opt in explicitly with ParseShareURL and New.
func (c *Client) Get(ctx context.Context, shareURL, password string) (string, *Encrypted, error) {
	su, err := ParseShareURL(shareURL)
	if err != nil {
		return "", nil, err
	}
	if !c.SameServer(su) {
		return "", nil, fmt.Errorf("%w (%s)", ErrForeignServer, su.Server)
	}
	p, err := c.Fetch(ctx, su.ID)
	if err != nil {
		return "", nil, err
	}
	text, err := p.Decrypt(su.Key, password)
	return text, p, err
}

// Delete deletes a paste with its delete token.
func (c *Client) Delete(ctx context.Context, id, deleteToken string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/pastes/"+url.PathEscape(id), nil,
		http.Header{"X-Delete-Token": {deleteToken}}, nil)
}
