// Package storetest is a conformance test suite for store.Store implementations.
package storetest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/retyc/retyc-paste/internal/store"
)

// RandomID returns a random valid paste id (tests only).
func RandomID() string {
	return rand.Text()[:store.IDLength] // rand.Text is base32 [A-Z2-7], a subset of the id alphabet
}

func newPaste(expiresIn time.Duration, burn bool) *store.Paste {
	now := time.Now().UTC().Truncate(time.Second)
	p := &store.Paste{
		ID:              RandomID(),
		Version:         1,
		Ciphertext:      []byte("ciphertext-bytes-0123456789"),
		IV:              bytes.Repeat([]byte{1}, 12),
		Salt:            bytes.Repeat([]byte{2}, 16),
		BurnAfterRead:   burn,
		CreatedAt:       now,
		DeleteTokenHash: "abc",
	}
	if expiresIn != 0 {
		t := now.Add(expiresIn)
		p.ExpiresAt = &t
	}
	return p
}

// Run runs the conformance suite. newStore must return an empty, isolated store.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	ctx := context.Background()

	t.Run("CreateGet", func(t *testing.T) {
		s := newStore(t)
		p := newPaste(time.Hour, false)
		p.Password = true
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != p.ID || !bytes.Equal(got.Ciphertext, p.Ciphertext) || !bytes.Equal(got.IV, p.IV) ||
			!bytes.Equal(got.Salt, p.Salt) || got.Password != p.Password || got.Version != 1 ||
			!got.CreatedAt.Equal(p.CreatedAt) || got.ExpiresAt == nil || !got.ExpiresAt.Equal(*p.ExpiresAt) ||
			got.DeleteTokenHash != p.DeleteTokenHash {
			t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, p)
		}
	})

	t.Run("CreateExists", func(t *testing.T) {
		s := newStore(t)
		p := newPaste(time.Hour, false)
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := s.Create(ctx, p); !errors.Is(err, store.ErrExists) {
			t.Fatalf("second create: %v, want ErrExists", err)
		}
	})

	t.Run("NeverExpires", func(t *testing.T) {
		s := newStore(t)
		p := newPaste(0, false)
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, p.ID)
		if err != nil || got.ExpiresAt != nil {
			t.Fatalf("get: %+v %v", got, err)
		}
		if n, err := s.Purge(ctx, time.Now().Add(100*365*24*time.Hour)); err != nil || n != 0 {
			t.Fatalf("purge removed %d, %v", n, err)
		}
	})

	t.Run("NotFound", func(t *testing.T) {
		s := newStore(t)
		id := RandomID()
		if _, err := s.Get(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("get: %v", err)
		}
		if _, err := s.Take(ctx, id, nil); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("take: %v", err)
		}
		if err := s.Delete(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("delete: %v", err)
		}
	})

	t.Run("Delete", func(t *testing.T) {
		s := newStore(t)
		p := newPaste(time.Hour, false)
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, p.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("get after delete: %v", err)
		}
		if err := s.Delete(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}
	})

	t.Run("Take", func(t *testing.T) {
		s := newStore(t)
		p := newPaste(time.Hour, true)
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		got, err := s.Take(ctx, p.ID, nil)
		if err != nil || !bytes.Equal(got.Ciphertext, p.Ciphertext) || !got.BurnAfterRead {
			t.Fatalf("take: %+v %v", got, err)
		}
		if _, err := s.Take(ctx, p.ID, nil); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("second take: %v", err)
		}
		if _, err := s.Get(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("get after take: %v", err)
		}
	})

	t.Run("TakeSeen", func(t *testing.T) {
		s := newStore(t)
		p := newPaste(time.Hour, true)
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		seen, err := s.Get(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Take(ctx, p.ID, seen)
		if err != nil || !bytes.Equal(got.Ciphertext, p.Ciphertext) {
			t.Fatalf("take: %+v %v", got, err)
		}
		if _, err := s.Take(ctx, p.ID, seen); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("second take: %v", err)
		}
		if _, err := s.Get(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("get after take: %v", err)
		}
	})

	// A paste deleted (or re-created) after Get must not be returned from
	// the stale copy.
	t.Run("TakeSeenGone", func(t *testing.T) {
		s := newStore(t)
		p := newPaste(time.Hour, true)
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		seen, err := s.Get(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, p.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Take(ctx, p.ID, seen); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("take of a deleted paste: %v", err)
		}
		again := newPaste(time.Hour, true)
		again.ID = p.ID
		if err := s.Create(ctx, again); err != nil {
			t.Fatalf("re-create: %v", err)
		}
		got, err := s.Take(ctx, p.ID, seen)
		if err == nil && !bytes.Equal(got.Ciphertext, again.Ciphertext) {
			t.Fatal("take returned the stale copy of a re-created paste")
		}
		if err == nil {
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("take of a re-created paste: %v", err)
		}
		// The re-created paste was not taken: it must stay readable.
		if got, err := s.Take(ctx, p.ID, nil); err != nil || !bytes.Equal(got.Ciphertext, again.Ciphertext) {
			t.Fatalf("take of the re-created paste: %+v %v", got, err)
		}
	})

	t.Run("TakeConcurrent", func(t *testing.T) {
		s := newStore(t)
		const rounds, readers = 5, 16
		for range rounds {
			p := newPaste(time.Hour, true)
			if err := s.Create(ctx, p); err != nil {
				t.Fatal(err)
			}
			seen, err := s.Get(ctx, p.ID)
			if err != nil {
				t.Fatal(err)
			}
			var wins, misses atomic.Int32
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range readers {
				wg.Go(func() {
					<-start
					var from *store.Paste
					if i%2 == 0 {
						from = seen // half the readers reuse a Get
					}
					_, err := s.Take(ctx, p.ID, from)
					switch {
					case err == nil:
						wins.Add(1)
					case errors.Is(err, store.ErrNotFound):
						misses.Add(1)
					default:
						t.Error(err)
					}
				})
			}
			close(start)
			wg.Wait()
			if wins.Load() != 1 || misses.Load() != readers-1 {
				t.Fatalf("wins=%d misses=%d, want exactly one winner", wins.Load(), misses.Load())
			}
		}
	})

	t.Run("Purge", func(t *testing.T) {
		s := newStore(t)
		now := time.Now()
		short := newPaste(time.Minute, false)
		long := newPaste(48*time.Hour, false)
		never := newPaste(0, false)
		for _, p := range []*store.Paste{short, long, never} {
			if err := s.Create(ctx, p); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := s.Purge(ctx, now); err != nil || n != 0 {
			t.Fatalf("early purge removed %d, %v", n, err)
		}
		n, err := s.Purge(ctx, now.Add(3*time.Hour))
		if err != nil || n != 1 {
			t.Fatalf("purge removed %d, %v; want 1", n, err)
		}
		if _, err := s.Get(ctx, short.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired paste still present: %v", err)
		}
		for _, p := range []*store.Paste{long, never} {
			if _, err := s.Get(ctx, p.ID); err != nil {
				t.Fatalf("live paste %s removed: %v", p.ID, err)
			}
		}
		// Purge must tolerate pastes already deleted.
		if err := s.Delete(ctx, long.ID); err != nil {
			t.Fatal(err)
		}
		if n, err := s.Purge(ctx, now.Add(100*time.Hour)); err != nil || n != 0 {
			t.Fatalf("purge after delete removed %d, %v", n, err)
		}
	})

	t.Run("Ping", func(t *testing.T) {
		if err := newStore(t).Ping(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ConcurrentCreate", func(t *testing.T) {
		s := newStore(t)
		var wg sync.WaitGroup
		errs := make(chan error, 20)
		for i := range 20 {
			wg.Go(func() {
				p := newPaste(time.Hour, false)
				p.Ciphertext = fmt.Appendf(nil, "payload-%d", i)
				if err := s.Create(ctx, p); err != nil {
					errs <- err
					return
				}
				got, err := s.Get(ctx, p.ID)
				if err != nil {
					errs <- err
				} else if !bytes.Equal(got.Ciphertext, p.Ciphertext) {
					errs <- fmt.Errorf("payload mismatch for %s", p.ID)
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
	})
}
