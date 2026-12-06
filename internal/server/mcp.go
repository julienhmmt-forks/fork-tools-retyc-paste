package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/retyc/retyc-paste/internal/crypto"
	"github.com/retyc/retyc-paste/internal/mcptools"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/ratelimit"
	"github.com/retyc/retyc-paste/internal/store"
)

// Internal headers set by the /mcp middleware so that tool handlers (which
// only see request headers) know the client address and the public base URL.
// Values sent by clients are always overwritten.
const (
	hdrClientAddr = "X-Retyc-Paste-Internal-Client"
	hdrBaseURL    = "X-Retyc-Paste-Internal-Base"
)

func (s *Server) mcpHandler() http.Handler {
	expirations := s.cfg.ExpirationLabels()
	if s.cfg.AllowNever {
		expirations = append(expirations, "never")
	}
	srv := mcptools.NewServer(&hostedBackend{s: s}, mcptools.Options{
		Version: s.version, Hosted: true,
		Expirations: expirations, DefaultExpiration: s.cfg.DefaultExpiration,
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: maxBodyBytes(s.cfg.MaxSize),
		// The server usually runs behind a reverse proxy on localhost with a
		// public Host header; browser cross-origin requests are blocked below.
		DisableLocalhostProtection: true,
	})
	cop := newCrossOriginProtection()
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(hdrClientAddr, s.clientAddr(r).String())
		r.Header.Set(hdrBaseURL, s.baseURL(r))
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
	return cop.Handler(inner)
}

type hostedBackend struct{ s *Server }

// toolError converts internal errors into safe tool errors.
func (b *hostedBackend) toolError(ctx context.Context, err error) error {
	var pe *paste.Error
	if errors.As(err, &pe) {
		return pe
	}
	b.s.log.ErrorContext(ctx, "mcp tool failed", "err", err)
	return errors.New("internal server error")
}

func (b *hostedBackend) limit(req *mcp.CallToolRequest, lim *ratelimit.Limiter) error {
	if ok, retry := lim.AllowAddr(clientOf(req)); !ok {
		return b.tooMany(lim, retry)
	}
	return nil
}

func (b *hostedBackend) tooMany(lim *ratelimit.Limiter, retry time.Duration) error {
	b.s.metrics.RateLimited(b.s.limiterName(lim))
	return &paste.Error{
		Status: http.StatusTooManyRequests, Code: "rate_limited",
		Message: "rate limited: retry in " + retryAfter(retry) + "s",
	}
}

// clientOf returns the client address the /mcp middleware resolved, or the
// zero Addr (rate-limited as one "unknown" client) when it is missing.
func clientOf(req *mcp.CallToolRequest) netip.Addr {
	if req == nil || req.Extra == nil || req.Extra.Header == nil {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(req.Extra.Header.Get(hdrClientAddr))
	return a
}

// observe records a tool call that started at start and returned err.
func (b *hostedBackend) observe(tool string, start time.Time, err error) {
	result := "ok"
	if err != nil {
		result = "internal"
		var pe *paste.Error
		if errors.As(err, &pe) {
			result = pe.Code
		}
	}
	b.s.metrics.MCPToolCall(tool, result, time.Since(start))
}

func (b *hostedBackend) base(req *mcp.CallToolRequest) string {
	if b.s.cfg.PublicURL != nil {
		return b.s.cfg.PublicURL.String()
	}
	if req != nil && req.Extra != nil && req.Extra.Header != nil {
		return req.Extra.Header.Get(hdrBaseURL)
	}
	return ""
}

func formatTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (b *hostedBackend) Create(ctx context.Context, req *mcp.CallToolRequest, in mcptools.CreateInput) (out *mcptools.CreateOutput, err error) {
	defer func(start time.Time) { b.observe("create_paste", start, err) }(time.Now())
	if lim, retry := b.s.takeCreate(clientOf(req)); lim != nil {
		return nil, b.tooMany(lim, retry)
	}
	c, err := b.s.createPlain(ctx, paste.PlainInput{
		Text:             in.Text,
		Title:            in.Title,
		Language:         in.Language,
		Password:         in.Password,
		BurnAfterReading: in.BurnAfterReading,
		ExpiresIn:        in.ExpiresIn,
	})
	if err != nil {
		return nil, b.toolError(ctx, err)
	}
	return &mcptools.CreateOutput{
		URL:         b.base(req) + "/p/" + c.ID + "#" + crypto.EncodeKey(c.Key),
		ID:          c.ID,
		DeleteToken: c.DeleteToken,
		ExpiresAt:   formatTime(c.ExpiresAt),
	}, nil
}

// ParseShareURL extracts the paste id and key from a share URL.
func ParseShareURL(raw string) (id string, key []byte, u *url.URL, err error) {
	u, err = url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", nil, nil, errors.New("invalid URL")
	}
	id, ok := strings.CutPrefix(u.Path, "/p/")
	if !ok || !store.ValidID(id) {
		return "", nil, nil, errors.New("not a paste URL: expected https://<host>/p/<id>#<key>")
	}
	if u.Fragment == "" {
		return "", nil, nil, errors.New("the URL has no #key fragment: the full share URL is required")
	}
	key, err = crypto.DecodeKey(u.Fragment)
	if err != nil {
		return "", nil, nil, errors.New("invalid key in the URL fragment")
	}
	return id, key, u, nil
}

func (b *hostedBackend) LinkSettings(_ context.Context, req *mcp.CallToolRequest) (out *mcptools.LinkSettings, err error) {
	defer func(start time.Time) { b.observe("request_secret_link", start, err) }(time.Now())
	exp := b.s.cfg.ExpirationLabels()
	if b.s.cfg.AllowNever {
		exp = append(exp, "never")
	}
	return &mcptools.LinkSettings{BaseURL: b.base(req), Expirations: exp}, nil
}

func (b *hostedBackend) Get(ctx context.Context, req *mcp.CallToolRequest, in mcptools.GetInput) (out *mcptools.GetOutput, err error) {
	defer func(start time.Time) { b.observe("get_paste", start, err) }(time.Now())
	// Server-side decryption is the most expensive call (PBKDF2, output up
	// to max_size): it has its own, stricter bucket.
	if err := b.limit(req, b.s.mcpLim); err != nil {
		return nil, err
	}
	id, key, u, err := ParseShareURL(in.URL)
	if err != nil {
		return nil, &paste.Error{Status: http.StatusBadRequest, Code: "invalid_url", Message: err.Error()}
	}
	if pub := b.s.cfg.PublicURL; pub != nil && !strings.EqualFold(u.Host, pub.Host) {
		return nil, &paste.Error{
			Status: http.StatusBadRequest, Code: "invalid_url",
			Message: "this URL belongs to another server (" + u.Host + "); this server is " + pub.Host,
		}
	}
	select {
	case b.s.kdfSem <- struct{}{}:
		defer func() { <-b.s.kdfSem }()
	default:
		return nil, errBusy
	}
	var content crypto.Content
	p, err := b.s.svc.GetChecked(ctx, id, func(p *store.Paste) error {
		// Decrypt before a burn-after-reading paste is consumed, so that a
		// wrong password does not destroy it.
		var err error
		content, err = b.s.svc.Decrypt(p, key, in.Password)
		return err
	})
	if err != nil {
		return nil, b.toolError(ctx, err)
	}
	return &mcptools.GetOutput{
		ID:               p.ID,
		Text:             content.Text,
		Title:            content.Title,
		Language:         content.Language,
		BurnAfterReading: p.BurnAfterRead,
		CreatedAt:        formatTime(&p.CreatedAt),
		ExpiresAt:        formatTime(p.ExpiresAt),
	}, nil
}
