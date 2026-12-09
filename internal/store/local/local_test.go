package local

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/retyc/retyc-paste/internal/store"
	"github.com/retyc/retyc-paste/internal/store/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		s, err := New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestCreateNeverOverwrites(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const id = "abcdefABCDEF"
	var wg sync.WaitGroup
	var created atomic.Int32
	for i := range 20 {
		wg.Go(func() {
			err := s.Create(ctx, &store.Paste{ID: id, Version: 1, Ciphertext: []byte{byte(i)}})
			switch {
			case err == nil:
				created.Add(1)
			case !errors.Is(err, store.ErrExists):
				t.Errorf("create: %v", err)
			}
		})
	}
	wg.Wait()
	if n := created.Load(); n != 1 {
		t.Errorf("%d creates succeeded, want 1", n)
	}
	files, err := os.ReadDir(filepath.Join(s.root.Name(), "ab"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name() != id+ext {
		t.Errorf("shard holds %v, want only %s", files, id+ext)
	}
}

// A crash during Create leaves a truncated paste: Purge removes it once old
// enough, but leaves alone one that may still be being written.
func TestPurgeRemovesTruncatedPastes(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	shard := filepath.Join(dir, "ab")
	if err := os.MkdirAll(shard, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"abcdefABCDE0": "",                         // crash right after open
		"abcdefABCDE1": headerPrefix + "2030-01",   // crash in the header
		"abcdefABCDE2": headerPrefix + "garbage\n", // unparseable expiry
		"abcdefABCDE3": `{"id":"abcdefABCDE3"`,     // legacy file, truncated
	}
	old := time.Now().Add(-2 * staleAfter)
	for id, content := range files {
		f := filepath.Join(shard, id+ext)
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f, old, old); err != nil {
			t.Fatal(err)
		}
	}
	fresh := filepath.Join(shard, "abcdefABCDE4"+ext)
	if err := os.WriteFile(fresh, []byte(headerPrefix), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(t.Context(), &store.Paste{ID: "abcdefABCDE5", Version: 1}); err != nil {
		t.Fatal(err)
	}
	n, err := s.Purge(t.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("purged %d, want 0: truncated files are not expired pastes", n)
	}
	for id := range files {
		if _, err := os.Stat(filepath.Join(shard, id+ext)); !os.IsNotExist(err) {
			t.Errorf("truncated %s not removed", id)
		}
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("fresh truncated file removed")
	}
	if _, err := s.Get(t.Context(), "abcdefABCDE5"); err != nil {
		t.Errorf("valid paste: %v", err)
	}
}

func TestPurgeRemovesStaleTempFiles(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	shard := filepath.Join(dir, "ab")
	if err := os.MkdirAll(shard, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(shard, tmpPrefix+"x")
	staleTomb := filepath.Join(shard, takePrefix+"z") // left by a crash during Take
	fresh := filepath.Join(shard, takePrefix+"y")
	for _, f := range []string{stale, staleTomb, fresh} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * staleAfter)
	for _, f := range []string{stale, staleTomb} {
		if err := os.Chtimes(f, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Purge(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{stale, staleTomb} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("stale file %s not removed", filepath.Base(f))
		}
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("fresh tombstone removed")
	}
}

// Take of an old paste racing with Purge: the tombstone must not look stale
// to Purge, and even if it is unlinked the paste must still be delivered.
func TestTakeRacingPurge(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := s.Purge(ctx, time.Now()); err != nil {
				t.Error(err)
				return
			}
		}
	})
	defer wg.Wait()
	defer close(stop)
	old := time.Now().Add(-2 * staleAfter)
	for i := range 2000 {
		p := &store.Paste{ID: "ab" + storetest.RandomID()[2:], Version: 1, Ciphertext: []byte{byte(i)}, BurnAfterRead: true}
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(dir, pastePath(p.ID)), old, old); err != nil {
			t.Fatal(err)
		}
		got, err := s.Take(ctx, p.ID, nil)
		if err != nil || !bytes.Equal(got.Ciphertext, p.Ciphertext) {
			t.Fatalf("round %d: take: %+v %v", i, got, err)
		}
		if _, err := s.Take(ctx, p.ID, nil); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("round %d: second take: %v", i, err)
		}
	}
}

// Purge must decide from the header alone: a body that is not even JSON is
// never read. Legacy header-less files are still read and purged.
func TestPurgeReadsHeaderOnly(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	now := time.Now().UTC()
	past, future := now.Add(-time.Minute), now.Add(time.Hour)
	write := func(id string, data []byte) string {
		t.Helper()
		name := filepath.Join(dir, pastePath(id))
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	legacy := func(exp *time.Time) []byte {
		data, err := json.Marshal(&store.Paste{ID: storetest.RandomID(), Version: 1, ExpiresAt: exp})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	garbage := []byte("\x00not json")
	expired := write(storetest.RandomID(), append([]byte(headerPrefix+past.Format(time.RFC3339Nano)+"\n"), garbage...))
	live := write(storetest.RandomID(), append([]byte(headerPrefix+future.Format(time.RFC3339Nano)+"\n"), garbage...))
	never := write(storetest.RandomID(), append([]byte(headerPrefix+headerNever+"\n"), garbage...))
	legacyExpired := write(storetest.RandomID(), legacy(&past))
	legacyLiveID := storetest.RandomID()
	legacyLive := write(legacyLiveID, legacy(&future))

	n, err := s.Purge(ctx, now)
	if err != nil || n != 2 {
		t.Fatalf("purge removed %d, %v; want 2", n, err)
	}
	for _, f := range []string{expired, legacyExpired} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("expired %s not removed", filepath.Base(f))
		}
	}
	for _, f := range []string{live, never, legacyLive} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("live %s removed", filepath.Base(f))
		}
	}
	if _, err := s.Get(ctx, legacyLiveID); err != nil {
		t.Errorf("legacy paste unreadable: %v", err)
	}
}

func TestCreateWritesExpiryHeader(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Date(2030, 1, 2, 3, 4, 5, 6, time.FixedZone("x", 3600))
	for _, tc := range []struct {
		exp  *time.Time
		want string
	}{{&exp, headerPrefix + "2030-01-02T02:04:05.000000006Z\n"}, {nil, headerPrefix + headerNever + "\n"}} {
		p := &store.Paste{ID: storetest.RandomID(), Version: 1, ExpiresAt: tc.exp}
		if err := s.Create(t.Context(), p); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, pastePath(p.ID)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(data, []byte(tc.want)) {
			t.Errorf("file starts with %q, want %q", data[:min(len(data), 48)], tc.want)
		}
	}
}
