// Package server implements the retyc-paste HTTP server: REST API, hosted MCP
// endpoint and embedded frontend (docs/SPEC.md §4).
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/retyc/retyc-paste/api"
	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/metrics"
	"github.com/retyc/retyc-paste/internal/paste"
	"github.com/retyc/retyc-paste/internal/ratelimit"
)

// Options configures a Server.
type Options struct {
	Version string
	Logger  *slog.Logger
	// Static is the built frontend (the content of web/dist). May be nil.
	Static fs.FS
	// Metrics, if set, is served at /metrics on the private listener and
	// records the request metrics.
	Metrics *metrics.Metrics
}

// Server is the retyc-paste HTTP handler.
type Server struct {
	cfg       *config.Config
	svc       *paste.Service
	log       *slog.Logger
	metrics   *metrics.Metrics // nil: no metrics
	version   string
	resolver  *ratelimit.Resolver
	createLim *ratelimit.Limiter
	globalLim *ratelimit.Limiter // creations of all clients together (one bucket)
	readLim   *ratelimit.Limiter
	mcpLim    *ratelimit.Limiter // hosted MCP get_paste (server-side decryption)
	// kdfSem bounds the expensive server-side crypto running at once: hosted
	// MCP decryptions (PBKDF2 + up to max_size of output each) and creations
	// that derive a key from a password. A full semaphore fails fast (busy)
	// instead of queueing.
	kdfSem  chan struct{}
	static  *static
	handler http.Handler

	openapi     []byte
	openapiETag string

	forwardWarned atomic.Bool
	draining      atomic.Bool // set by Drain: /readyz answers 503

	// /readyz caches the storage ping: the endpoint is unauthenticated and
	// not rate-limited. Holding readyMu during the ping makes concurrent
	// probes wait for one shared result (single flight).
	readyMu  sync.Mutex
	readyAt  time.Time
	readyErr error
}

// readyTTL is how long a /readyz storage ping result is reused.
const readyTTL = 2 * time.Second

// New builds the server and its routes.
func New(svc *paste.Service, opts Options) (*Server, error) {
	cfg := svc.Config()
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	origin := ""
	if cfg.PublicURL != nil {
		origin = cfg.PublicURL.String()
	}
	st, err := loadStatic(opts.Static, origin, opts.Version, headScript(cfg.HeadScript, cfg.HeadScriptAttrs))
	if err != nil {
		return nil, fmt.Errorf("server: load frontend: %w", err)
	}
	if !st.has("index.html") {
		log.Warn("frontend not built (no index.html in web/dist): serving a fallback page")
	}
	s := &Server{
		cfg:       cfg,
		svc:       svc,
		log:       log,
		metrics:   opts.Metrics,
		version:   opts.Version,
		resolver:  ratelimit.NewResolver(cfg.TrustedProxies),
		createLim: ratelimit.New(cfg.RateCreate.PerSecond(), cfg.RateCreate.Burst),
		globalLim: ratelimit.New(cfg.RateCreateGlobal.PerSecond(), cfg.RateCreateGlobal.Burst),
		readLim:   ratelimit.New(cfg.RateRead.PerSecond(), cfg.RateRead.Burst),
		mcpLim:    ratelimit.New(cfg.RateMCP.PerSecond(), cfg.RateMCP.Burst),
		static:    st,

		kdfSem: make(chan struct{}, max(cfg.MCPMaxConcurrent, 1)),
	}
	if s.openapi, err = api.WithVersion(opts.Version); err != nil {
		return nil, fmt.Errorf("server: openapi: %w", err)
	}
	s.openapiETag = newVariant(s.openapi, "").etag
	for _, lim := range []*ratelimit.Limiter{s.createLim, s.globalLim, s.readLim, s.mcpLim} {
		s.metrics.TrackLimiter(s.limiterName(lim), lim.Len)
	}
	mux := http.NewServeMux()
	s.routes(mux)
	s.handler = s.recoverer(s.securityHeaders(s.accessLog(mux)))
	return s, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

func (s *Server) routes(mux *http.ServeMux) {
	s.registerAPI(mux)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "unknown API endpoint")
	})

	if s.cfg.MCPEnabled {
		mux.Handle("/mcp", s.mcpHandler())
	} else {
		mux.HandleFunc("/mcp", func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusNotFound, "mcp_disabled", "the MCP endpoint is disabled on this instance")
		})
	}

	mux.HandleFunc("GET /{$}", s.page("index.html"))
	mux.HandleFunc("GET /about", s.page("about.html"))
	mux.HandleFunc("GET /docs", s.page("docs.html"))
	mux.HandleFunc("GET /p/{id}", s.handlePastePage)
	mux.HandleFunc("GET /assets/", s.handleAsset)
	mux.HandleFunc("/", s.handleRootFile)
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("ETag", s.openapiETag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(s.openapi))
}

// ready pings the storage at most once per readyTTL.
func (s *Server) ready(ctx context.Context) error {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if !s.readyAt.IsZero() && time.Since(s.readyAt) < readyTTL {
		return s.readyErr
	}
	// Detached from the request: the result is shared with other probes.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	s.readyErr = s.svc.Store().Ping(ctx)
	s.readyAt = time.Now()
	if s.readyErr != nil {
		s.log.WarnContext(ctx, "readiness check failed", "err", s.readyErr)
	}
	return s.readyErr
}

// clientAddr returns the address the request's client is rate-limited by.
func (s *Server) clientAddr(r *http.Request) netip.Addr {
	s.warnUntrustedForwarding(r)
	return s.resolver.ClientIP(r)
}

// warnUntrustedForwarding logs once when a loopback or private peer sends
// forwarding headers without being a trusted proxy: the server most likely
// runs behind a reverse proxy that is not configured, so every client is
// rate-limited as the proxy's address.
func (s *Server) warnUntrustedForwarding(r *http.Request) {
	if s.forwardWarned.Load() || (r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("X-Real-IP") == "") {
		return
	}
	peer, ok := peerAddr(r)
	if !ok || (!peer.IsLoopback() && !peer.IsPrivate()) || s.isTrustedProxy(peer) {
		return
	}
	if s.forwardWarned.CompareAndSwap(false, true) {
		s.log.WarnContext(r.Context(), "request with X-Forwarded-For / X-Real-IP from a local peer that is not a trusted proxy: "+
			"configure RETYC_PASTE_TRUSTED_PROXIES, all clients share one rate-limit bucket", "peer", peer.String())
	}
}

func peerAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

func (s *Server) isTrustedProxy(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// limiterName is the metrics label of one of the server's rate limiters.
func (s *Server) limiterName(lim *ratelimit.Limiter) string {
	switch lim {
	case s.createLim:
		return "create"
	case s.globalLim:
		return "create_global"
	case s.readLim:
		return "read"
	case s.mcpLim:
		return "mcp"
	default:
		return "other"
	}
}

// allow applies a rate limiter and writes a 429 response when exhausted.
func (s *Server) allow(w http.ResponseWriter, lim *ratelimit.Limiter, client netip.Addr) bool {
	ok, retry := lim.AllowAddr(client)
	if !ok {
		s.tooMany(w, lim, retry)
	}
	return ok
}

func (s *Server) tooMany(w http.ResponseWriter, lim *ratelimit.Limiter, retry time.Duration) {
	s.metrics.RateLimited(s.limiterName(lim))
	w.Header().Set("Retry-After", retryAfter(retry))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests, retry later")
}

// errBusy is returned when every kdfSem slot is in use.
var errBusy = &paste.Error{
	Status: http.StatusServiceUnavailable, Code: "busy",
	Message: "the server is busy encrypting or decrypting other pastes: retry in a few seconds",
}

// createPlain is svc.CreatePlain, taking a kdfSem slot when a password has
// to be derived (PBKDF2, 600 000 iterations): rate limits bound how often a
// client asks for it, not how many run at the same time.
func (s *Server) createPlain(ctx context.Context, in paste.PlainInput) (*paste.Created, error) {
	if in.Password != "" {
		select {
		case s.kdfSem <- struct{}{}:
			defer func() { <-s.kdfSem }()
		default:
			return nil, errBusy
		}
	}
	return s.svc.CreatePlain(ctx, in)
}

// globalKey is the single bucket of globalLim.
const globalKey = "all"

// takeCreate consumes a creation for client: one token of its own bucket,
// then one of the global budget shared by every client, which caps how fast
// the storage can grow whatever the number of addresses used. The client
// bucket comes first, so a client over its own limit does not eat the global
// budget. It returns the limiter that refused, nil when the creation may go on.
func (s *Server) takeCreate(client netip.Addr) (*ratelimit.Limiter, time.Duration) {
	if ok, retry := s.createLim.AllowAddr(client); !ok {
		return s.createLim, retry
	}
	if ok, retry := s.globalLim.Allow(globalKey); !ok {
		return s.globalLim, retry
	}
	return nil, 0
}

func retryAfter(d time.Duration) string {
	secs := int64((d + time.Second - 1) / time.Second)
	return strconv.FormatInt(max(secs, 1), 10)
}

// baseURL returns the public base URL (no trailing slash).
func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.PublicURL != nil {
		return s.cfg.PublicURL.String()
	}
	scheme, host := "http", r.Host
	if r.TLS != nil {
		scheme = "https"
	}
	if s.fromTrustedProxy(r) {
		if p := r.Header.Get("X-Forwarded-Proto"); p == "https" || p == "http" {
			scheme = p
		}
		if h := r.Header.Get("X-Forwarded-Host"); h != "" && validHost(h) {
			host = h
		}
	}
	return scheme + "://" + host
}

func (s *Server) fromTrustedProxy(r *http.Request) bool {
	a, ok := peerAddr(r)
	return ok && s.isTrustedProxy(a)
}

func validHost(h string) bool {
	return !strings.ContainsAny(h, "/\\@?#, \t\r\n")
}

// --- middleware ---

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	hsts := s.cfg.PublicURL != nil && s.cfg.PublicURL.Scheme == "https"
	csp := s.cfg.CSP
	if csp == "" {
		csp = config.DefaultCSP
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Flush supports streaming responses (MCP).
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs one line per request and records the request metrics. It
// never logs query strings, bodies, URL fragments (never sent anyway), keys
// or delete tokens. Addresses are only added when the log level is debug, to
// check the reverse proxy setup: "client" is the address rate limits apply
// to, "peer" the one that connected. It must wrap the ServeMux directly: the route label is
// read from r.Pattern, which the mux sets while routing.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		done := s.metrics.RequestStarted()
		defer done()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		s.metrics.ObserveRequest(r.Pattern, r.Method, sw.status, time.Since(start))
		level := slog.LevelInfo
		if sw.status >= 500 {
			level = slog.LevelError
		}
		attrs := []slog.Attr{
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", sw.status),
			slog.Int64("bytes", sw.bytes),
			slog.Duration("duration", time.Since(start)),
		}
		if s.log.Enabled(r.Context(), slog.LevelDebug) {
			peer, _ := peerAddr(r)
			attrs = append(attrs,
				slog.String("client", s.resolver.ClientIP(r).String()),
				slog.String("peer", peer.String()))
		}
		s.log.LogAttrs(r.Context(), level, "request", attrs...)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity, as net/http does
					panic(v)
				}
				s.log.ErrorContext(r.Context(), "panic serving request", "path", r.URL.Path, "panic", v)
				writeError(w, http.StatusInternalServerError, "internal", "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// internalError logs err and writes a generic 500, or the client-facing
// error if err is a *paste.Error.
func (s *Server) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var pe *paste.Error
	if errors.As(err, &pe) {
		writeError(w, pe.Status, pe.Code, pe.Message)
		return
	}
	s.log.ErrorContext(r.Context(), "request failed", "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal", "internal server error")
}
