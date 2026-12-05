// Package metrics exposes the Prometheus metrics of retyc-paste on the private
// listener (docs/SPEC.md §4). Labels only ever carry bounded, aggregate
// values: never a paste id, a client address, a key or a token.
//
// A nil *Metrics is valid and records nothing, so commands and tests that do
// not serve metrics need no special casing.
package metrics

import (
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// namespace prefixes every application metric.
const namespace = "retyc_paste"

// Options describes the instance, for the build info metric.
type Options struct {
	Version string
	Storage string // storage backend: local or s3
	MaxSize int64  // max_size, the upper bound of the paste size histogram
}

// Metrics holds the registry and the application collectors.
type Metrics struct {
	reg *prometheus.Registry

	httpRequests *prometheus.CounterVec
	httpDuration *prometheus.HistogramVec
	httpInFlight prometheus.Gauge

	pastesCreated   *prometheus.CounterVec
	pasteSize       prometheus.Histogram
	pastesRead      *prometheus.CounterVec
	pastesDeleted   *prometheus.CounterVec
	decryptFailures *prometheus.CounterVec
	purgeRuns       *prometheus.CounterVec
	purgeDuration   prometheus.Histogram
	purgeLastOK     prometheus.Gauge
	storeDuration   *prometheus.HistogramVec
	rateLimited     *prometheus.CounterVec
	mcpCalls        *prometheus.CounterVec
	mcpDuration     *prometheus.HistogramVec
}

// Read results (PasteRead).
const (
	ReadOK       = "ok"        // paste returned
	ReadBurned   = "burned"    // burn-after-reading paste returned and destroyed
	ReadNotFound = "not_found" // missing, expired or already burned
	ReadRejected = "rejected"  // refused by the caller's check (e.g. wrong password)
	ReadError    = "error"     // storage failure
)

// Deletion reasons (PasteDeleted).
const (
	DeleteToken   = "token"   // DELETE with the delete token
	DeleteBurn    = "burn"    // burn after reading
	DeleteExpired = "expired" // expired paste removed lazily on access
	DeletePurge   = "purge"   // expired paste removed by the purge
)

// New returns a Metrics with its own registry (never the global one), holding
// the Go runtime and process collectors and the build info.
func New(opts Options) *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(collectors.WithGoCollectorRuntimeMetrics(collectors.MetricsScheduler, collectors.MetricsGC)),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	buildInfo := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Name: "build_info",
		Help: "Build and runtime information, always 1.",
		ConstLabels: prometheus.Labels{
			"version": opts.Version, "goversion": runtime.Version(), "storage": opts.Storage,
		},
	})
	buildInfo.Set(1)
	m := &Metrics{
		reg: reg,
		httpRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "http", Name: "requests_total",
			Help: "Requests on the public listener, by route pattern, method and status code.",
		}, []string{"route", "method", "code"}),
		httpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace, Subsystem: "http", Name: "request_duration_seconds",
			Help:    "Time to serve a request on the public listener, by route pattern and method.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route", "method"}),
		httpInFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "http", Name: "requests_in_flight",
			Help: "Requests being served on the public listener.",
		}),
	}
	m.pastesCreated = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "pastes_created_total",
		Help: "Pastes created, by encryption side (client or server), expiration label and burn after reading.",
	}, []string{"encryption", "expires", "burn"})
	m.pasteSize = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace, Name: "paste_size_bytes",
		Help:    "Size of the stored ciphertext of created pastes.",
		Buckets: sizeBuckets(opts.MaxSize),
	})
	m.pastesRead = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "pastes_read_total",
		Help: "Paste content reads, by result (ok, burned, not_found, rejected, error).",
	}, []string{"result"})
	m.pastesDeleted = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "pastes_deleted_total",
		Help: "Pastes removed, by reason (token, burn, expired, purge).",
	}, []string{"reason"})
	m.decryptFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Name: "decrypt_failures_total",
		Help: "Failed server-side decryptions (hosted MCP), by error code.",
	}, []string{"reason"})
	m.purgeRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: "purge", Name: "runs_total",
		Help: "Purge passes, by result (ok, error).",
	}, []string{"result"})
	m.purgeDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: "purge", Name: "duration_seconds",
		Help:    "Duration of a purge pass.",
		Buckets: prometheus.ExponentialBuckets(0.01, 4, 8), // 10ms to ~164s
	})
	m.purgeLastOK = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "purge", Name: "last_success_timestamp_seconds",
		Help: "Unix time of the last successful purge pass (0: none yet).",
	})
	// Initialize the bounded label values so that rate() and absence
	// alerts work before the first event.
	for _, r := range []string{ReadOK, ReadBurned, ReadNotFound, ReadRejected, ReadError} {
		m.pastesRead.WithLabelValues(r)
	}
	for _, r := range []string{DeleteToken, DeleteBurn, DeleteExpired, DeletePurge} {
		m.pastesDeleted.WithLabelValues(r)
	}
	for _, r := range []string{"ok", "error"} {
		m.purgeRuns.WithLabelValues(r)
	}
	m.rateLimited = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: "ratelimit", Name: "rejected_total",
		Help: "Requests refused by a rate limiter (create, create_global, read, mcp).",
	}, []string{"limiter"})
	m.mcpCalls = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: "mcp", Name: "tool_calls_total",
		Help: "Hosted MCP tool calls, by tool and result (ok, an error code, or internal).",
	}, []string{"tool", "result"})
	m.mcpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: "mcp", Name: "tool_call_duration_seconds",
		Help:    "Duration of hosted MCP tool calls (server-side encryption or decryption included).",
		Buckets: prometheus.DefBuckets,
	}, []string{"tool"})
	m.storeDuration = newStoreDuration()
	for _, op := range storeOps {
		m.storeDuration.WithLabelValues(op, "ok")
	}
	reg.MustRegister(buildInfo, m.httpRequests, m.httpDuration, m.httpInFlight,
		m.pastesCreated, m.pasteSize, m.pastesRead, m.pastesDeleted, m.decryptFailures,
		m.purgeRuns, m.purgeDuration, m.purgeLastOK, m.storeDuration,
		m.rateLimited, m.mcpCalls, m.mcpDuration)
	return m
}

// sizeBuckets returns 10 exponential buckets from 256 bytes to maxSize.
func sizeBuckets(maxSize int64) []float64 {
	const lowest = 256
	if maxSize <= lowest*4 {
		return prometheus.ExponentialBuckets(lowest, 4, 6)
	}
	return prometheus.ExponentialBucketsRange(lowest, float64(maxSize), 10)
}

// Handler serves the metrics in the Prometheus exposition formats.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{Registry: m.reg})
}

// RequestStarted counts a request in flight; call the returned function when
// it is done.
func (m *Metrics) RequestStarted() (done func()) {
	if m == nil {
		return func() {}
	}
	m.httpInFlight.Inc()
	return m.httpInFlight.Dec
}

// ObserveRequest records a served request. pattern is the ServeMux pattern
// that matched (http.Request.Pattern, "" if none): the route label is its
// path part, so its cardinality is bounded by the route table.
func (m *Metrics) ObserveRequest(pattern, method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	route := "unmatched"
	if pattern != "" {
		_, path, ok := strings.Cut(pattern, " ")
		if !ok {
			path = pattern
		}
		route = path
	}
	method = normalizeMethod(method)
	m.httpRequests.WithLabelValues(route, method, strconv.Itoa(status)).Inc()
	m.httpDuration.WithLabelValues(route, method).Observe(d.Seconds())
}

// normalizeMethod maps client-chosen methods outside the standard set to
// "other", so that clients cannot create label values.
func normalizeMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions:
		return m
	default:
		return "other"
	}
}

// PasteCreated records a created paste. expires is the validated expiration
// label (bounded by the configuration), size the ciphertext size.
func (m *Metrics) PasteCreated(serverSide bool, expires string, burn bool, size int) {
	if m == nil {
		return
	}
	enc := "client"
	if serverSide {
		enc = "server"
	}
	m.pastesCreated.WithLabelValues(enc, expires, strconv.FormatBool(burn)).Inc()
	m.pasteSize.Observe(float64(size))
}

// PasteRead records a paste content read with one of the Read* results.
func (m *Metrics) PasteRead(result string) {
	if m == nil {
		return
	}
	m.pastesRead.WithLabelValues(result).Inc()
}

// PasteDeleted records n pastes removed for one of the Delete* reasons.
func (m *Metrics) PasteDeleted(reason string, n int) {
	if m == nil || n <= 0 {
		return
	}
	m.pastesDeleted.WithLabelValues(reason).Add(float64(n))
}

// DecryptFailed records a failed server-side decryption; code is the stable
// client-facing error code.
func (m *Metrics) DecryptFailed(code string) {
	if m == nil {
		return
	}
	m.decryptFailures.WithLabelValues(code).Inc()
}

// PurgeDone records a purge pass that removed n pastes (even on error).
func (m *Metrics) PurgeDone(d time.Duration, n int, err error) {
	if m == nil {
		return
	}
	m.purgeDuration.Observe(d.Seconds())
	m.PasteDeleted(DeletePurge, n)
	if err != nil {
		m.purgeRuns.WithLabelValues("error").Inc()
		return
	}
	m.purgeRuns.WithLabelValues("ok").Inc()
	m.purgeLastOK.SetToCurrentTime()
}

// TrackLimiter exposes the number of clients a rate limiter currently tracks
// (its memory use), read at scrape time. Call it once per limiter name.
func (m *Metrics) TrackLimiter(limiter string, size func() int) {
	if m == nil {
		return
	}
	m.rateLimited.WithLabelValues(limiter)
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "ratelimit", Name: "tracked_clients",
		Help:        "Clients currently tracked by a rate limiter.",
		ConstLabels: prometheus.Labels{"limiter": limiter},
	}, func() float64 { return float64(size()) }))
}

// RateLimited records a request refused by a rate limiter.
func (m *Metrics) RateLimited(limiter string) {
	if m == nil {
		return
	}
	m.rateLimited.WithLabelValues(limiter).Inc()
}

// MCPToolCall records a hosted MCP tool call. result is "ok", a stable
// client-facing error code, or "internal".
func (m *Metrics) MCPToolCall(tool, result string, d time.Duration) {
	if m == nil {
		return
	}
	m.mcpCalls.WithLabelValues(tool, result).Inc()
	m.mcpDuration.WithLabelValues(tool).Observe(d.Seconds())
}
