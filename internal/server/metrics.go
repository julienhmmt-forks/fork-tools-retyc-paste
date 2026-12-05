package server

import "net/http"

// MetricsHandler serves the operational endpoints on the private listener
// (metrics_listen, docs/SPEC.md §4): liveness, readiness and, when
// Options.Metrics is set, Prometheus metrics. They are never routed on the
// public handler.
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	if s.metrics != nil {
		mux.Handle("GET /metrics", s.metrics.Handler())
	}
	return s.recoverer(mux)
}

// Drain makes /readyz fail from now on, so load balancers stop routing new
// requests to this instance while it shuts down gracefully.
func (s *Server) Drain() { s.draining.Store(true) }

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		writeError(w, http.StatusServiceUnavailable, "draining", "shutting down")
		return
	}
	if err := s.ready(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "storage unreachable")
		return
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok"})
}
