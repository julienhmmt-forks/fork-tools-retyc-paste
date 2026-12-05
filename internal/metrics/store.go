package metrics

import (
	"context"
	"errors"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/retyc/retyc-paste/internal/store"
)

// storeOps are the instrumented store.Store methods.
var storeOps = []string{"create", "get", "take", "delete", "purge", "ping"}

func newStoreDuration() *prometheus.HistogramVec {
	return prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace, Subsystem: "store", Name: "operation_duration_seconds",
		Help:    "Duration of storage operations, by operation and result (ok, not_found, exists, canceled, error).",
		Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30},
	}, []string{"op", "result"})
}

// InstrumentStore returns st wrapped so that every operation is timed. With
// a nil Metrics it returns st unchanged.
func (m *Metrics) InstrumentStore(st store.Store) store.Store {
	if m == nil {
		return st
	}
	return &instrumentedStore{next: st, m: m}
}

type instrumentedStore struct {
	next store.Store
	m    *Metrics
}

func (s *instrumentedStore) observe(op string, start time.Time, err error) {
	s.m.storeDuration.WithLabelValues(op, storeResult(err)).Observe(time.Since(start).Seconds())
}

func storeResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, store.ErrNotFound):
		return "not_found"
	case errors.Is(err, store.ErrExists):
		return "exists"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	default:
		return "error"
	}
}

func (s *instrumentedStore) Create(ctx context.Context, p *store.Paste) error {
	start := time.Now()
	err := s.next.Create(ctx, p)
	s.observe("create", start, err)
	return err
}

func (s *instrumentedStore) Get(ctx context.Context, id string) (*store.Paste, error) {
	start := time.Now()
	p, err := s.next.Get(ctx, id)
	s.observe("get", start, err)
	return p, err
}

func (s *instrumentedStore) Take(ctx context.Context, id string, seen *store.Paste) (*store.Paste, error) {
	start := time.Now()
	p, err := s.next.Take(ctx, id, seen)
	s.observe("take", start, err)
	return p, err
}

func (s *instrumentedStore) Delete(ctx context.Context, id string) error {
	start := time.Now()
	err := s.next.Delete(ctx, id)
	s.observe("delete", start, err)
	return err
}

func (s *instrumentedStore) Purge(ctx context.Context, now time.Time) (int, error) {
	start := time.Now()
	n, err := s.next.Purge(ctx, now)
	s.observe("purge", start, err)
	return n, err
}

func (s *instrumentedStore) Ping(ctx context.Context) error {
	start := time.Now()
	err := s.next.Ping(ctx)
	s.observe("ping", start, err)
	return err
}
