package s3

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	"github.com/retyc/retyc-paste/internal/store"
	"github.com/retyc/retyc-paste/internal/store/storetest"
)

func TestConformance(t *testing.T) {
	cfg := testConfig(t)
	storetest.Run(t, func(t *testing.T) store.Store { return newTestStore(t, cfg, nil) })
}

// testConfig returns the S3 test endpoint configuration, skipping the test
// unless RETYC_PASTE_TEST_S3_ENDPOINT is set, e.g. with RustFS
// (docker compose --profile s3 up -d):
//
//	RETYC_PASTE_TEST_S3_ENDPOINT=http://127.0.0.1:9000
//	RETYC_PASTE_TEST_S3_BUCKET=retyc-test (created if missing)
//	RETYC_PASTE_TEST_S3_ACCESS_KEY=rustfsadmin RETYC_PASTE_TEST_S3_SECRET_KEY=rustfsadmin
//	RETYC_PASTE_TEST_S3_REGION, RETYC_PASTE_TEST_S3_USE_PATH_STYLE (default true)
func testConfig(t *testing.T) Config {
	t.Helper()
	endpoint := os.Getenv("RETYC_PASTE_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("RETYC_PASTE_TEST_S3_ENDPOINT not set")
	}
	bucket := os.Getenv("RETYC_PASTE_TEST_S3_BUCKET")
	if bucket == "" {
		bucket = "retyc-paste-test"
	}
	pathStyle := true
	if v := os.Getenv("RETYC_PASTE_TEST_S3_USE_PATH_STYLE"); v != "" {
		pathStyle, _ = strconv.ParseBool(v)
	}
	cfg := Config{
		Endpoint:     endpoint,
		Region:       os.Getenv("RETYC_PASTE_TEST_S3_REGION"),
		Bucket:       bucket,
		AccessKey:    os.Getenv("RETYC_PASTE_TEST_S3_ACCESS_KEY"),
		SecretKey:    os.Getenv("RETYC_PASTE_TEST_S3_SECRET_KEY"),
		UsePathStyle: pathStyle,
	}
	ctx := context.Background()
	probe, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := probe.c.BucketExists(ctx, bucket); err != nil {
		t.Fatal(err)
	} else if !ok {
		if err := probe.c.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: cfg.Region}); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

// newTestStore returns a store isolated under a random prefix, removed at the
// end of the test. A non-nil hook sees every request and fails it by
// returning an error (minio-go retries are disabled so it fails once).
func newTestStore(t *testing.T, cfg Config, hook func(*http.Request) error) *Store {
	t.Helper()
	cfg.Prefix = "test-" + storetest.RandomID()
	var wrap func(http.RoundTripper) http.RoundTripper
	if hook != nil {
		wrap = func(base http.RoundTripper) http.RoundTripper { return hookTransport{base: base, hook: hook} }
	}
	s, err := newStore(cfg, wrap, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		for obj := range s.c.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.prefix, Recursive: true}) {
			if obj.Err == nil {
				_ = s.c.RemoveObject(ctx, s.bucket, obj.Key, minio.RemoveObjectOptions{})
			}
		}
	})
	return s
}

type hookTransport struct {
	base http.RoundTripper
	hook func(*http.Request) error
}

func (h hookTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := h.hook(r); err != nil {
		return nil, err
	}
	return h.base.RoundTrip(r)
}

var errInjected = errors.New("injected fault")

func burnPaste(expiresIn time.Duration) *store.Paste {
	now := time.Now().UTC().Truncate(time.Second)
	p := &store.Paste{ID: storetest.RandomID(), Version: 1, Ciphertext: []byte("secret"), BurnAfterRead: true, CreatedAt: now}
	if expiresIn != 0 {
		e := now.Add(expiresIn)
		p.ExpiresAt = &e
	}
	return p
}

func (s *Store) keys(t *testing.T, prefix string) []string {
	t.Helper()
	var keys []string
	for obj := range s.c.ListObjects(t.Context(), s.bucket, minio.ListObjectsOptions{Prefix: s.prefix + prefix, Recursive: true}) {
		if obj.Err != nil {
			t.Fatal(obj.Err)
		}
		keys = append(keys, obj.Key)
	}
	return keys
}

// If the expiry index cannot be written, Create must fail without leaving
// behind a paste that Purge would never find.
func TestCreateIndexFailureLeavesNoPaste(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	s := newTestStore(t, testConfig(t), func(r *http.Request) error {
		if fail.Load() && r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/expiry/") {
			return errInjected
		}
		return nil
	})
	p := burnPaste(time.Hour)
	if err := s.Create(t.Context(), p); err == nil {
		t.Fatal("create succeeded despite index failure")
	}
	if _, err := s.Get(t.Context(), p.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("orphan paste left behind: %v", err)
	}
	fail.Store(false)
	if err := s.Create(t.Context(), p); err != nil {
		t.Fatalf("retry create: %v", err)
	}
}

// A paste PUT failing after the index entry was written leaves a dangling
// entry: Purge must drop it without counting it, and an entry that does not
// match the paste's own expiry (id collision) must not delete the paste.
func TestPurgeDanglingIndex(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	s := newTestStore(t, testConfig(t), func(r *http.Request) error {
		if fail.Load() && r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/pastes/") {
			return errInjected
		}
		return nil
	})
	ctx := t.Context()
	dangling := burnPaste(time.Minute)
	if err := s.Create(ctx, dangling); err == nil {
		t.Fatal("create succeeded despite paste failure")
	}
	fail.Store(false)
	never := burnPaste(0)
	if err := s.Create(ctx, never); err != nil {
		t.Fatal(err)
	}
	stray := s.expiryKey(time.Now().UTC().Add(-2*time.Hour).Format(hourLayout), never.ID)
	if _, err := s.c.PutObject(ctx, s.bucket, stray, bytes.NewReader(nil), 0, minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Purge(ctx, time.Now().Add(3*time.Hour)); err != nil || n != 0 {
		t.Fatalf("purge removed %d, %v; want 0", n, err)
	}
	if _, err := s.Get(ctx, never.ID); err != nil {
		t.Fatalf("never-expiring paste removed by a stray index entry: %v", err)
	}
	if keys := s.keys(t, "expiry/"); len(keys) != 0 {
		t.Fatalf("index entries left: %v", keys)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{Endpoint: "ftp://x", Bucket: "b"}); err == nil {
		t.Error("expected scheme error")
	}
	if _, err := New(Config{Endpoint: "x"}); err == nil {
		t.Error("expected bucket error")
	}
	s, err := New(Config{Endpoint: "http://127.0.0.1:9", Bucket: "b", Prefix: "/a/b/", AccessKey: "k", SecretKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.pasteKey("AbC123xYz789"); got != "a/b/pastes/AbC123xYz789.json" {
		t.Errorf("pasteKey = %s", got)
	}
}

func isPasteDelete(r *http.Request, id string) bool {
	return r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/pastes/"+id+".json")
}

// If the delete keeps failing after the claim, Take must not return the
// paste, and the paste must never become readable again: Purge deletes it
// once the claim is stale instead of just dropping the claim.
func TestTakeDeleteFailureNeverResurrects(t *testing.T) {
	var failID atomic.Pointer[string]
	s := newTestStore(t, testConfig(t), func(r *http.Request) error {
		if id := failID.Load(); id != nil && isPasteDelete(r, *id) {
			return errInjected
		}
		return nil
	})
	ctx := t.Context()
	for _, p := range []*store.Paste{burnPaste(time.Hour), burnPaste(0)} {
		if err := s.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		failID.Store(&p.ID)
		if got, err := s.Take(ctx, p.ID, nil); err == nil || errors.Is(err, store.ErrNotFound) {
			t.Fatalf("take: %v %v, want an internal error", got, err)
		}
		failID.Store(nil)
		if _, err := s.Take(ctx, p.ID, nil); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("take of a claimed paste: %v, want ErrNotFound", err)
		}
		// A fresh claim may belong to a Take in progress: keep the paste.
		if _, err := s.Purge(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, p.ID); err != nil {
			t.Fatalf("paste removed under a fresh claim: %v", err)
		}
		if n, err := s.Purge(ctx, time.Now().Add(claimMaxAge+time.Minute)); err != nil || n != 1 {
			t.Fatalf("purge removed %d, %v; want 1", n, err)
		}
		if _, err := s.Get(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("claimed paste resurrected: %v", err)
		}
		if _, err := s.Take(ctx, p.ID, nil); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("claimed paste resurrected: %v", err)
		}
	}
	if keys := s.keys(t, ""); len(keys) != 0 {
		t.Fatalf("objects left: %v", keys)
	}
}

// Transient delete failures are retried.
func TestTakeRetriesDelete(t *testing.T) {
	var failures atomic.Int32
	p := burnPaste(time.Hour)
	s := newTestStore(t, testConfig(t), func(r *http.Request) error {
		if isPasteDelete(r, p.ID) && failures.Add(1) < deleteAttempts {
			return errInjected
		}
		return nil
	})
	ctx := t.Context()
	if err := s.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := s.Take(ctx, p.ID, nil)
	if err != nil || !bytes.Equal(got.Ciphertext, p.Ciphertext) {
		t.Fatalf("take: %+v %v", got, err)
	}
	if _, err := s.Get(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get after take: %v", err)
	}
}

// A client disconnecting (request context cancelled) right after the claim
// must not abort the delete.
func TestTakeSurvivesCancelAfterClaim(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := burnPaste(time.Hour)
	s := newTestStore(t, testConfig(t), func(r *http.Request) error {
		if isPasteDelete(r, p.ID) {
			cancel()
		}
		return nil
	})
	if err := s.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Take(ctx, p.ID, nil); err != nil {
		t.Fatalf("take: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("hook did not cancel the context")
	}
	if _, err := s.Get(t.Context(), p.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("paste survived a take: %v", err)
	}
}

// The claim is written while the paste is read: a Take on a missing paste
// must not leave it behind, or it could later condemn a paste with that id.
func TestTakeMissingLeavesNoClaim(t *testing.T) {
	s := newTestStore(t, testConfig(t), nil)
	if _, err := s.Take(t.Context(), storetest.RandomID(), nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("take: %v, want ErrNotFound", err)
	}
	if keys := s.keys(t, ""); len(keys) != 0 {
		t.Fatalf("objects left: %v", keys)
	}
}

// A Take from a stale Get (paste deleted meanwhile) must not leave its
// claim behind.
func TestTakeSeenGoneLeavesNoClaim(t *testing.T) {
	s := newTestStore(t, testConfig(t), nil)
	ctx := t.Context()
	p := burnPaste(time.Hour)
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
		t.Fatalf("take: %v, want ErrNotFound", err)
	}
	if keys := s.keys(t, ""); len(keys) != 0 {
		t.Fatalf("objects left: %v", keys)
	}
}

// Taking a paste just read with Get must not read it again.
func TestTakeSeenSkipsRead(t *testing.T) {
	var gets atomic.Int32
	p := burnPaste(time.Hour)
	s := newTestStore(t, testConfig(t), func(r *http.Request) error {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pastes/"+p.ID+".json") {
			gets.Add(1)
		}
		return nil
	})
	ctx := t.Context()
	if err := s.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	seen, err := s.Get(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Take(ctx, p.ID, seen); err != nil {
		t.Fatal(err)
	}
	if n := gets.Load(); n != 1 {
		t.Fatalf("%d GETs of the paste, want 1", n)
	}
}
