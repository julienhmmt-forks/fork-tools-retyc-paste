// Package s3 implements a paste store on any S3-compatible object storage
// (AWS, RustFS, Garage, Ceph, Scaleway, OVH...).
//
// Layout (under an optional prefix):
//
//	pastes/<id>.json             the paste
//	expiry/<YYYYMMDDHH>/<id>     empty index object, one per expiring paste
//	claims/<id>                  burn-after-reading claim marker
//
// Atomicity of Take (burn after reading) relies on two conditional requests:
//
//  1. a claim object is created with "If-None-Match: *": only one reader can
//     create it, the others get 412 and are told the paste does not exist;
//  2. the paste is deleted with "If-Match: <etag>", detached from the
//     caller's context and retried; it is only returned once deleted. If
//     the delete never succeeds, Purge deletes the paste when the claim is
//     older than claimMaxAge, so a claimed paste never becomes readable
//     again.
//
// Providers that honour conditional writes (AWS S3, RustFS, Cloudflare R2, recent
// Garage and Ceph RGW...) therefore give an exactly-once read. Providers that
// silently ignore these headers degrade to best effort: two readers racing in
// the same few milliseconds may both get the paste. Configure an S3 lifecycle
// rule on the expiry/ and claims/ prefixes as a safety net.
package s3

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/retyc/retyc-paste/internal/store"
)

const (
	hourLayout = "2006010215"
	metaExpiry = "Expiry-Bucket" // user metadata: expiry index bucket
	// claimMaxAge is the age after which Purge treats a claim as abandoned
	// and deletes the claimed paste. It must exceed takeTimeout by far.
	claimMaxAge = time.Hour
	// takeTimeout bounds the claim + delete phase of Take, which runs
	// detached from the caller's context.
	takeTimeout = 30 * time.Second
	// deleteAttempts is how many times a paste delete is tried.
	deleteAttempts = 3
)

// retryDelay is the base delay between delete attempts.
var retryDelay = 200 * time.Millisecond

// Config configures the S3 store.
type Config struct {
	Endpoint     string // host[:port] or URL (scheme defaults to https)
	Region       string
	Bucket       string
	Prefix       string
	AccessKey    string // empty: AWS/MinIO env vars, then IAM
	SecretKey    string
	UsePathStyle bool
	Insecure     bool // skip TLS certificate verification
}

// Store is an S3-backed store.Store.
type Store struct {
	c      *minio.Client
	bucket string
	prefix string
}

var _ store.Store = (*Store)(nil)

type ifMatchKey struct{}

// condTransport adds an If-Match header to DELETE requests whose context
// carries an ETag. minio-go has no option for conditional deletes; the header
// is not part of the SigV4 signature, which S3 allows for non x-amz headers.
type condTransport struct{ base http.RoundTripper }

func (t condTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if etag, ok := r.Context().Value(ifMatchKey{}).(string); ok && r.Method == http.MethodDelete {
		r = r.Clone(r.Context())
		r.Header.Set("If-Match", `"`+strings.Trim(etag, `"`)+`"`)
	}
	return t.base.RoundTrip(r)
}

// New connects to the S3 endpoint. It does not check the bucket (see Ping).
func New(cfg Config) (*Store, error) { return newStore(cfg, nil, 0) }

// newStore is New with test seams: wrap (if non-nil) wraps the HTTP
// transport, maxRetries (if positive) overrides minio-go's retry count.
func newStore(cfg Config, wrap func(http.RoundTripper) http.RoundTripper, maxRetries int) (*Store, error) {
	if cfg.Bucket == "" || cfg.Endpoint == "" {
		return nil, errors.New("s3 store: endpoint and bucket are required")
	}
	endpoint, secure := cfg.Endpoint, true
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, fmt.Errorf("s3 store: endpoint: %w", err)
		}
		switch u.Scheme {
		case "https":
		case "http":
			secure = false
		default:
			return nil, fmt.Errorf("s3 store: unsupported endpoint scheme %q", u.Scheme)
		}
		endpoint = u.Host
	}
	base, err := minio.DefaultTransport(secure)
	if err != nil {
		return nil, fmt.Errorf("s3 store: %w", err)
	}
	if cfg.Insecure {
		if base.TLSClientConfig == nil {
			base.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		base.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec // explicit opt-in via s3_insecure
	}
	creds := credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, "")
	if cfg.AccessKey == "" {
		creds = credentials.NewChainCredentials([]credentials.Provider{
			&credentials.EnvAWS{}, &credentials.EnvMinio{}, &credentials.IAM{},
		})
	}
	lookup := minio.BucketLookupAuto
	if cfg.UsePathStyle {
		lookup = minio.BucketLookupPath
	}
	var rt http.RoundTripper = condTransport{base: base}
	if wrap != nil {
		rt = wrap(rt)
	}
	c, err := minio.New(endpoint, &minio.Options{
		Creds:        creds,
		Secure:       secure,
		Region:       cfg.Region,
		BucketLookup: lookup,
		Transport:    rt,
		MaxRetries:   maxRetries,
	})
	if err != nil {
		return nil, fmt.Errorf("s3 store: %w", err)
	}
	prefix := strings.Trim(cfg.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	return &Store{c: c, bucket: cfg.Bucket, prefix: prefix}, nil
}

func (s *Store) pasteKey(id string) string { return s.prefix + "pastes/" + id + ".json" }
func (s *Store) claimKey(id string) string { return s.prefix + "claims/" + id }
func (s *Store) expiryPrefix() string      { return s.prefix + "expiry/" }
func (s *Store) expiryKey(bucket, id string) string {
	return s.expiryPrefix() + bucket + "/" + id
}

func errCode(err error) string { return minio.ToErrorResponse(err).Code }

func isNotFound(err error) bool {
	c := errCode(err)
	return c == minio.NoSuchKey || c == "NotFound"
}

// isConflict reports a 409 from a conditional request racing with another
// one on the same key; the request may be retried.
func isConflict(err error) bool { return errCode(err) == errConditionalConflict }

// errConditionalConflict is returned by AWS S3 (409) when a conditional write
// races with another request on the same key.
const errConditionalConflict = "ConditionalRequestConflict"

// isPrecondition reports whether a conditional request lost: the condition
// failed (412) or a concurrent conditional request on the same key won (409).
func isPrecondition(err error) bool {
	c := errCode(err)
	return c == minio.PreconditionFailed || c == errConditionalConflict
}

// Create implements store.Store.
func (s *Store) Create(ctx context.Context, p *store.Paste) error {
	if !store.ValidID(p.ID) {
		return fmt.Errorf("s3 store: invalid id %q", p.ID)
	}
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("s3 store: encode: %w", err)
	}
	opts := minio.PutObjectOptions{ContentType: "application/json"}
	opts.SetMatchETagExcept("*") // If-None-Match: * (never overwrite)
	if p.ExpiresAt == nil {
		return s.putPaste(ctx, p.ID, data, opts)
	}
	// The index entry and the paste are written concurrently (one round trip
	// instead of two). A paste must never exist without its index entry, or
	// Purge would never find it: if the index PUT fails, the paste is deleted
	// again. A leftover index entry (paste PUT failed) is harmless: Purge
	// drops it.
	bucket := p.ExpiresAt.UTC().Format(hourLayout)
	opts.UserMetadata = map[string]string{metaExpiry: bucket}
	var idxErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		_, idxErr = s.c.PutObject(ctx, s.bucket, s.expiryKey(bucket, p.ID), bytes.NewReader(nil), 0, minio.PutObjectOptions{})
	})
	err = s.putPaste(ctx, p.ID, data, opts)
	wg.Wait()
	if idxErr == nil || err != nil {
		return err
	}
	// Detached: a client disconnect must not leave an unindexed paste.
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), takeTimeout)
	defer cancel()
	if rmErr := s.c.RemoveObject(dctx, s.bucket, s.pasteKey(p.ID), minio.RemoveObjectOptions{}); rmErr != nil {
		return fmt.Errorf("s3 store: put expiry index: %w (paste not rolled back: %w)", idxErr, rmErr)
	}
	return fmt.Errorf("s3 store: put expiry index: %w", idxErr)
}

func (s *Store) putPaste(ctx context.Context, id string, data []byte, opts minio.PutObjectOptions) error {
	if _, err := s.c.PutObject(ctx, s.bucket, s.pasteKey(id), bytes.NewReader(data), int64(len(data)), opts); err != nil {
		if isPrecondition(err) {
			return store.ErrExists
		}
		return fmt.Errorf("s3 store: put: %w", err)
	}
	return nil
}

func (s *Store) read(ctx context.Context, id string) (*store.Paste, error) {
	obj, err := s.c.GetObject(ctx, s.bucket, s.pasteKey(id), minio.GetObjectOptions{})
	if err != nil {
		return nil, fmt.Errorf("s3 store: get: %w", err)
	}
	defer obj.Close()
	info, err := obj.Stat()
	if err != nil {
		if isNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("s3 store: get: %w", err)
	}
	data := make([]byte, 0, max(info.Size, 0))
	data, err = readAll(obj, data)
	if err != nil {
		if isNotFound(err) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("s3 store: read: %w", err)
	}
	var p store.Paste
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("s3 store: decode %s: %w", id, err)
	}
	p.Rev = info.ETag
	return &p, nil
}

func readAll(r io.Reader, buf []byte) ([]byte, error) {
	b := bytes.NewBuffer(buf)
	_, err := b.ReadFrom(r)
	return b.Bytes(), err
}

// Get implements store.Store.
func (s *Store) Get(ctx context.Context, id string) (*store.Paste, error) {
	if !store.ValidID(id) {
		return nil, store.ErrNotFound
	}
	return s.read(ctx, id)
}

// Take implements store.Store.
//
// Once the claim exists the paste is unreadable through Take, so it must be
// deleted, otherwise it would come back when the claim is purged. The claim
// and the delete therefore run detached from ctx (a client disconnect must
// not abort them) under takeTimeout, the delete is retried, and the paste is
// only returned once it is gone. If all attempts fail, Purge deletes the
// paste when the claim becomes stale.
//
// If seen carries a revision (it comes from Get), the paste is not read
// again: deleting with If-Match on that revision guarantees that seen is
// exactly what was taken. Otherwise the paste is read while the claim is
// written.
func (s *Store) Take(ctx context.Context, id string, seen *store.Paste) (*store.Paste, error) {
	if !store.ValidID(id) {
		return nil, store.ErrNotFound
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), takeTimeout)
	defer cancel()
	var claimErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		claim := minio.PutObjectOptions{}
		claim.SetMatchETagExcept("*")
		_, claimErr = s.c.PutObject(dctx, s.bucket, s.claimKey(id), bytes.NewReader(nil), 0, claim)
	})
	p, err := seen, error(nil)
	if seen == nil || seen.ID != id || seen.Rev == "" {
		p, err = s.read(ctx, id)
	}
	wg.Wait()
	switch {
	case claimErr != nil && isPrecondition(claimErr):
		return nil, store.ErrNotFound // another reader won
	case claimErr != nil:
		return nil, fmt.Errorf("s3 store: claim: %w", claimErr)
	case err != nil:
		// Nothing to take (or the read failed before any delete): drop our
		// claim so that it cannot later mark a paste as abandoned.
		s.dropClaim(dctx, id)
		return nil, err
	}
	// The index entry is removed alongside the paste. If the paste delete
	// fails, Purge still deletes it through the stale claim, so the index
	// entry is not needed anymore.
	wg.Go(func() { s.removeIndex(dctx, p) })
	err = s.removePaste(dctx, id, p.Rev)
	wg.Wait()
	if errors.Is(err, store.ErrNotFound) {
		// The revision we saw is gone (deleted, or taken and re-created):
		// we hold the claim, so no other Take is deleting it.
		s.dropClaim(dctx, id)
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// dropClaim removes a claim that guards nothing. Best effort: Purge drops
// stale claims.
func (s *Store) dropClaim(ctx context.Context, id string) {
	_ = s.c.RemoveObject(ctx, s.bucket, s.claimKey(id), minio.RemoveObjectOptions{})
}

// removePaste deletes the paste if its ETag is still etag, retrying
// transient failures. It returns store.ErrNotFound if the paste is already
// gone or was replaced.
func (s *Store) removePaste(ctx context.Context, id, etag string) error {
	dctx := context.WithValue(ctx, ifMatchKey{}, etag)
	var err error
	for attempt := range deleteAttempts {
		if attempt > 0 {
			t := time.NewTimer(retryDelay * time.Duration(attempt))
			select {
			case <-ctx.Done():
				t.Stop()
				return fmt.Errorf("s3 store: delete: %w (last error: %w)", ctx.Err(), err)
			case <-t.C:
			}
		}
		err = s.c.RemoveObject(dctx, s.bucket, s.pasteKey(id), minio.RemoveObjectOptions{})
		switch {
		case err == nil:
			return nil
		case isConflict(err):
			// A concurrent request on the key: retry.
		case isPrecondition(err) || isNotFound(err):
			return store.ErrNotFound
		}
	}
	return fmt.Errorf("s3 store: delete: %w", err)
}

func (s *Store) removeIndex(ctx context.Context, p *store.Paste) {
	if p.ExpiresAt == nil {
		return
	}
	// Best effort: a leftover index entry is cleaned up by Purge.
	_ = s.c.RemoveObject(ctx, s.bucket, s.expiryKey(p.ExpiresAt.UTC().Format(hourLayout), p.ID), minio.RemoveObjectOptions{})
}

// Delete implements store.Store.
func (s *Store) Delete(ctx context.Context, id string) error {
	if !store.ValidID(id) {
		return store.ErrNotFound
	}
	info, err := s.c.StatObject(ctx, s.bucket, s.pasteKey(id), minio.StatObjectOptions{})
	if err != nil {
		if isNotFound(err) {
			return store.ErrNotFound
		}
		return fmt.Errorf("s3 store: stat: %w", err)
	}
	if err := s.c.RemoveObject(ctx, s.bucket, s.pasteKey(id), minio.RemoveObjectOptions{}); err != nil {
		if isNotFound(err) {
			return store.ErrNotFound
		}
		return fmt.Errorf("s3 store: delete: %w", err)
	}
	if b := info.UserMetadata[metaExpiry]; b != "" {
		_ = s.c.RemoveObject(ctx, s.bucket, s.expiryKey(b, id), minio.RemoveObjectOptions{})
	}
	return nil
}

// Purge implements store.Store. It only lists expiry buckets for hours that
// are entirely in the past, so its cost is proportional to the number of
// expired pastes, not to the total number of pastes.
func (s *Store) Purge(ctx context.Context, now time.Time) (int, error) {
	current := now.UTC().Truncate(time.Hour).Format(hourLayout)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	n := 0
	for obj := range s.c.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.expiryPrefix(), Recursive: true}) {
		if obj.Err != nil {
			return n, fmt.Errorf("s3 store: list: %w", obj.Err)
		}
		rest := strings.TrimPrefix(obj.Key, s.expiryPrefix())
		bucket, id, ok := strings.Cut(rest, "/")
		if !ok || len(bucket) != len(hourLayout) || !store.ValidID(id) {
			continue
		}
		if bucket >= current {
			break // keys are listed in lexical (= chronological) order
		}
		removed, err := s.purgeIndexed(ctx, bucket, id)
		if err != nil {
			return n, err
		}
		if removed {
			n++
		}
		if err := s.c.RemoveObject(ctx, s.bucket, obj.Key, minio.RemoveObjectOptions{}); err != nil {
			return n, fmt.Errorf("s3 store: delete index: %w", err)
		}
	}
	m, err := s.purgeClaims(ctx, now)
	return n + m, err
}

// purgeIndexed removes the paste an expired index entry points to. An entry
// may be a leftover (Create writes it before the paste, and an id collision
// leaves the entry next to another paste), so the paste is only removed if
// its own metadata names that expiry bucket, and only in the version that
// was checked (If-Match).
func (s *Store) purgeIndexed(ctx context.Context, bucket, id string) (bool, error) {
	info, err := s.c.StatObject(ctx, s.bucket, s.pasteKey(id), minio.StatObjectOptions{})
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("s3 store: stat: %w", err)
	}
	if info.UserMetadata[metaExpiry] != bucket {
		return false, nil
	}
	if err := s.removePaste(ctx, id, info.ETag); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil // removed or replaced concurrently
		}
		return false, err
	}
	return true, nil
}

// purgeClaims removes stale claims. A stale claim whose paste still exists
// means Take could not delete it (failure, crash): the paste is deleted
// first, so that a claimed paste never becomes readable again.
func (s *Store) purgeClaims(ctx context.Context, now time.Time) (int, error) {
	n := 0
	prefix := s.prefix + "claims/"
	for obj := range s.c.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true}) {
		if obj.Err != nil {
			return n, fmt.Errorf("s3 store: list claims: %w", obj.Err)
		}
		if now.Sub(obj.LastModified) <= claimMaxAge {
			continue
		}
		if id := strings.TrimPrefix(obj.Key, prefix); store.ValidID(id) {
			removed, err := s.purgeClaimed(ctx, id)
			if err != nil {
				return n, err // keep the claim: the paste stays unreadable
			}
			if removed {
				n++
			}
		}
		if err := s.c.RemoveObject(ctx, s.bucket, obj.Key, minio.RemoveObjectOptions{}); err != nil {
			return n, fmt.Errorf("s3 store: delete claim: %w", err)
		}
	}
	return n, nil
}

// purgeClaimed deletes a paste left behind by an incomplete Take.
func (s *Store) purgeClaimed(ctx context.Context, id string) (bool, error) {
	info, err := s.c.StatObject(ctx, s.bucket, s.pasteKey(id), minio.StatObjectOptions{})
	if err != nil {
		if isNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("s3 store: stat: %w", err)
	}
	if err := s.removePaste(ctx, id, info.ETag); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if b := info.UserMetadata[metaExpiry]; b != "" {
		_ = s.c.RemoveObject(ctx, s.bucket, s.expiryKey(b, id), minio.RemoveObjectOptions{})
	}
	return true, nil
}

// Ping implements store.Store.
//
// It lists at most one key under the prefix instead of a HeadBucket: the
// store only needs object permissions, and some providers (Scaleway with
// object-only IAM permission sets) deny HeadBucket to such credentials.
func (s *Store) Ping(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // stops minio-go's listing goroutine after the first page
	obj, ok := <-s.c.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.prefix, MaxKeys: 1})
	switch {
	case !ok: // empty bucket or prefix
		return nil
	case errCode(obj.Err) == minio.NoSuchBucket:
		return fmt.Errorf("s3 store: bucket %q does not exist", s.bucket)
	case obj.Err != nil:
		return fmt.Errorf("s3 store: %w", obj.Err)
	}
	return nil
}
