package metrics

import (
	"testing"

	"github.com/retyc/retyc-paste/internal/store"
	"github.com/retyc/retyc-paste/internal/store/local"
	"github.com/retyc/retyc-paste/internal/store/storetest"
)

// The decorator must keep the store contract (errors, atomic Take...).
func TestInstrumentedStoreConformance(t *testing.T) {
	m := New(Options{})
	storetest.Run(t, func(t *testing.T) store.Store {
		s, err := local.New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return m.InstrumentStore(s)
	})
}

func TestInstrumentStoreNil(t *testing.T) {
	s, err := local.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var m *Metrics
	if got := m.InstrumentStore(s); got != s {
		t.Error("nil Metrics wrapped the store")
	}
}
