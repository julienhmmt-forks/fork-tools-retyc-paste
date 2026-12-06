// Package paste implements the paste business logic shared by the REST API and
// the hosted MCP server: validation, identifiers, delete tokens, server-side
// encryption, expiry and burn after reading.
package paste

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/crypto"
	"github.com/retyc/retyc-paste/internal/metrics"
	"github.com/retyc/retyc-paste/internal/store"
)

// Error is a client-facing error with an HTTP status and a stable code.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

func newError(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// Common errors.
var (
	ErrNotFound                 = newError(http.StatusNotFound, "not_found", "paste not found or expired")
	ErrServerEncryptionDisabled = newError(http.StatusForbidden, "server_encryption_disabled",
		"server-side encryption is disabled on this instance: encrypt client-side")
)

// tagSize is the AES-GCM authentication tag size: the smallest valid ciphertext.
const tagSize = 16

const idAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// NewID returns a random paste id (12 chars from [0-9A-Za-z], ~71 bits)
// using rejection sampling to avoid modulo bias.
func NewID() (string, error) {
	const limit = 256 - 256%len(idAlphabet) // 248
	var id [store.IDLength]byte
	var buf [32]byte
	n := 0
	for n < len(id) {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			id[n] = idAlphabet[int(b)%len(idAlphabet)]
			n++
			if n == len(id) {
				break
			}
		}
	}
	return string(id[:]), nil
}

// NewDeleteToken returns a random delete token and its stored hash.
func NewDeleteToken() (token, hash string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b[:])
	return token, HashToken(token), nil
}

// HashToken returns the hex SHA-256 of a delete token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Service implements paste operations on top of a store.
type Service struct {
	store   store.Store
	cfg     *config.Config
	log     *slog.Logger
	metrics *metrics.Metrics // nil: no metrics
	now     func() time.Time
}

// NewService returns a Service. log may be nil.
func NewService(s store.Store, cfg *config.Config, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{store: s, cfg: cfg, log: log, now: time.Now}
}

// SetMetrics makes the service record its metrics in m (nil disables them).
func (s *Service) SetMetrics(m *metrics.Metrics) { s.metrics = m }

// SetClock overrides the clock (tests only).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Config returns the configuration.
func (s *Service) Config() *config.Config { return s.cfg }

// Store returns the underlying store.
func (s *Service) Store() store.Store { return s.store }

// EncryptedInput is a client-encrypted paste.
type EncryptedInput struct {
	Version          int // crypto format, 0 = crypto.Version
	Ciphertext       []byte
	IV               []byte
	Salt             []byte
	Password         bool
	BurnAfterReading bool
	ExpiresIn        string
}

// PlainInput is a plaintext paste to encrypt server-side.
type PlainInput struct {
	Text             string
	Title            string // optional, encrypted with the text (format v2)
	Language         string // optional, encrypted with the text (format v2)
	Password         string
	BurnAfterReading bool
	ExpiresIn        string
}

// Created is the result of a successful creation.
type Created struct {
	ID          string
	Key         []byte // set only for server-side encryption
	DeleteToken string
	ExpiresAt   *time.Time
}

func (s *Service) expiry(label string, now time.Time) (*time.Time, error) {
	d, ok := s.cfg.Lookup(label)
	if !ok {
		return nil, newError(http.StatusBadRequest, "invalid_expiration",
			"expires_in must be one of %v", s.allowedExpirations())
	}
	if d == 0 {
		return nil, nil
	}
	t := now.Add(d).UTC().Truncate(time.Second)
	return &t, nil
}

func (s *Service) allowedExpirations() []string {
	l := s.cfg.ExpirationLabels()
	if s.cfg.AllowNever {
		l = append(l, config.Never)
	}
	return l
}

// CreateEncrypted stores a client-encrypted paste.
func (s *Service) CreateEncrypted(ctx context.Context, in EncryptedInput) (*Created, error) {
	if in.Version == 0 {
		in.Version = crypto.Version
	}
	switch {
	case !crypto.SupportedVersion(in.Version):
		return nil, newError(http.StatusBadRequest, "invalid_version", "version must be %d or %d", crypto.Version, crypto.Version2)
	case len(in.IV) != crypto.IVSize:
		return nil, newError(http.StatusBadRequest, "invalid_iv", "iv must be %d bytes", crypto.IVSize)
	case len(in.Salt) != crypto.SaltSize:
		return nil, newError(http.StatusBadRequest, "invalid_salt", "salt must be %d bytes", crypto.SaltSize)
	case len(in.Ciphertext) < tagSize:
		return nil, newError(http.StatusBadRequest, "invalid_ciphertext", "ciphertext is too short")
	case int64(len(in.Ciphertext)) > s.cfg.MaxSize:
		return nil, s.tooLarge()
	}
	return s.save(ctx, in, nil)
}

func (s *Service) tooLarge() *Error {
	return newError(http.StatusRequestEntityTooLarge, "too_large", "paste exceeds the maximum size of %d bytes", s.cfg.MaxSize)
}

// CreatePlain encrypts text server-side and stores it. The returned key must
// be put in the share URL fragment.
func (s *Service) CreatePlain(ctx context.Context, in PlainInput) (*Created, error) {
	if !s.cfg.AllowServerEncryption {
		return nil, ErrServerEncryptionDisabled
	}
	if int64(len(in.Text)) > s.cfg.MaxSize {
		return nil, s.tooLarge()
	}
	if !utf8.ValidString(in.Text) {
		return nil, newError(http.StatusBadRequest, "invalid_text", "text must be valid UTF-8")
	}
	if in.Text == "" {
		return nil, newError(http.StatusBadRequest, "invalid_text", "text must not be empty")
	}
	if in.Title != "" && !crypto.ValidTitle(in.Title) {
		return nil, newError(http.StatusBadRequest, "invalid_title",
			"title must be at most %d bytes of UTF-8 without control characters", crypto.MaxTitleBytes)
	}
	if in.Language != "" && !crypto.ValidLanguage(in.Language) {
		return nil, newError(http.StatusBadRequest, "invalid_language",
			"language must match ^[a-z0-9][a-z0-9+#._-]{0,31}$, e.g. go, python, diff")
	}
	// Validate expiry before paying for PBKDF2.
	if _, ok := s.cfg.Lookup(in.ExpiresIn); !ok {
		_, err := s.expiry(in.ExpiresIn, s.now())
		return nil, err
	}
	key, err := crypto.NewKey()
	if err != nil {
		return nil, fmt.Errorf("paste: %w", err)
	}
	sealed, err := crypto.EncryptContent(key, crypto.Content{Text: in.Text, Title: in.Title, Language: in.Language},
		in.Password, in.BurnAfterReading)
	if err != nil {
		return nil, fmt.Errorf("paste: encrypt: %w", err)
	}
	return s.save(ctx, EncryptedInput{
		Version:          sealed.Flags.Version,
		Ciphertext:       sealed.Ciphertext,
		IV:               sealed.IV,
		Salt:             sealed.Salt,
		Password:         sealed.Flags.Password,
		BurnAfterReading: sealed.Flags.BurnAfterReading,
		ExpiresIn:        in.ExpiresIn,
	}, key)
}

func (s *Service) save(ctx context.Context, in EncryptedInput, key []byte) (*Created, error) {
	now := s.now()
	exp, err := s.expiry(in.ExpiresIn, now)
	if err != nil {
		return nil, err
	}
	token, hash, err := NewDeleteToken()
	if err != nil {
		return nil, fmt.Errorf("paste: %w", err)
	}
	p := &store.Paste{
		Version:         in.Version,
		Ciphertext:      in.Ciphertext,
		IV:              in.IV,
		Salt:            in.Salt,
		Password:        in.Password,
		BurnAfterRead:   in.BurnAfterReading,
		CreatedAt:       now.UTC().Truncate(time.Second),
		ExpiresAt:       exp,
		DeleteTokenHash: hash,
	}
	for range 3 {
		if p.ID, err = NewID(); err != nil {
			return nil, fmt.Errorf("paste: %w", err)
		}
		err = s.store.Create(ctx, p)
		if !errors.Is(err, store.ErrExists) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("paste: create: %w", err)
	}
	expires := in.ExpiresIn
	if expires == "" {
		expires = s.cfg.DefaultExpiration
	}
	s.metrics.PasteCreated(key != nil, expires, in.BurnAfterReading, len(in.Ciphertext))
	return &Created{ID: p.ID, Key: key, DeleteToken: token, ExpiresAt: exp}, nil
}

// Get returns a live paste. Expired pastes are deleted lazily; burn-after-reading
// pastes are atomically removed so that only one caller ever gets them.
func (s *Service) Get(ctx context.Context, id string) (*store.Paste, error) {
	return s.GetChecked(ctx, id, nil)
}

// Peek returns a live paste without ever consuming it, even with burn after
// reading: callers must only expose its metadata. Expired pastes are deleted
// lazily, as in Get.
func (s *Service) Peek(ctx context.Context, id string) (*store.Paste, error) {
	if !store.ValidID(id) {
		return nil, ErrNotFound
	}
	p, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, s.mapStoreErr(err)
	}
	if p.Expired(s.now()) {
		switch err := s.store.Delete(ctx, id); {
		case err == nil:
			s.metrics.PasteDeleted(metrics.DeleteExpired, 1)
		case !errors.Is(err, store.ErrNotFound):
			s.log.WarnContext(ctx, "lazy delete of expired paste failed", "err", err)
		}
		return nil, ErrNotFound
	}
	return p, nil
}

// GetChecked is Get with a check run on the paste before a burn-after-reading
// paste is consumed: if check fails, the paste is left in place and the error
// returned. This lets server-side decryption fail (wrong password) without
// destroying the paste.
func (s *Service) GetChecked(ctx context.Context, id string, check func(*store.Paste) error) (*store.Paste, error) {
	p, err := s.getChecked(ctx, id, check)
	if s.metrics != nil {
		var pe *Error
		switch {
		case err == nil && p.BurnAfterRead:
			s.metrics.PasteRead(metrics.ReadBurned)
		case err == nil:
			s.metrics.PasteRead(metrics.ReadOK)
		case errors.Is(err, ErrNotFound):
			s.metrics.PasteRead(metrics.ReadNotFound)
		case errors.As(err, &pe):
			s.metrics.PasteRead(metrics.ReadRejected)
		default:
			s.metrics.PasteRead(metrics.ReadError)
		}
	}
	return p, err
}

func (s *Service) getChecked(ctx context.Context, id string, check func(*store.Paste) error) (*store.Paste, error) {
	p, err := s.Peek(ctx, id)
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err := check(p); err != nil {
			return nil, err
		}
	}
	if !p.BurnAfterRead {
		return p, nil
	}
	p, err = s.store.Take(ctx, id, p)
	if err != nil {
		return nil, s.mapStoreErr(err)
	}
	if p.Expired(s.now()) {
		s.metrics.PasteDeleted(metrics.DeleteExpired, 1)
		return nil, ErrNotFound
	}
	s.metrics.PasteDeleted(metrics.DeleteBurn, 1)
	return p, nil
}

func (s *Service) mapStoreErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	}
	return fmt.Errorf("paste: %w", err)
}

// Delete removes a paste if token matches. Missing paste and bad token both
// yield ErrNotFound (no oracle).
func (s *Service) Delete(ctx context.Context, id, token string) error {
	if !store.ValidID(id) || token == "" {
		return ErrNotFound
	}
	p, err := s.store.Get(ctx, id)
	if err != nil {
		return s.mapStoreErr(err)
	}
	want := []byte(p.DeleteTokenHash)
	got := []byte(HashToken(token))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrNotFound
	}
	if err := s.store.Delete(ctx, id); err != nil {
		return s.mapStoreErr(err)
	}
	s.metrics.PasteDeleted(metrics.DeleteToken, 1)
	return nil
}

// Decrypt decrypts a stored paste with its key and optional password. The
// decompressed text is capped at max_size (plus the v2 header), the same limit as creation: a
// small, highly compressible paste (decompression bomb) is rejected with
// too_large after reading at most max_size+1 bytes, so the memory used per
// call is bounded by max_size whatever the stored ciphertext holds.
func (s *Service) Decrypt(p *store.Paste, key []byte, password string) (crypto.Content, error) {
	c, err := s.decrypt(p, key, password)
	var pe *Error
	if errors.As(err, &pe) {
		s.metrics.DecryptFailed(pe.Code)
	}
	return c, err
}

func (s *Service) decrypt(p *store.Paste, key []byte, password string) (crypto.Content, error) {
	if p.Password && password == "" {
		return crypto.Content{}, newError(http.StatusBadRequest, "password_required", "this paste is protected by a password")
	}
	limit := s.cfg.MaxSize
	if p.Version == crypto.Version2 {
		limit += crypto.MaxHeaderBytes + 1
	}
	c, err := crypto.DecryptContent(key, &crypto.Sealed{
		Ciphertext: p.Ciphertext,
		IV:         p.IV,
		Salt:       p.Salt,
		Flags:      crypto.Flags{BurnAfterReading: p.BurnAfterRead, Password: p.Password, Version: p.Version},
	}, password, limit)
	switch {
	case err == nil:
		return c, nil
	case errors.Is(err, crypto.ErrDecrypt):
		return crypto.Content{}, newError(http.StatusBadRequest, "decryption_failed", "decryption failed: wrong key or password")
	case errors.Is(err, crypto.ErrTooLarge):
		return crypto.Content{}, newError(http.StatusRequestEntityTooLarge, "too_large",
			"the decrypted paste exceeds the maximum size of %d bytes", s.cfg.MaxSize)
	default:
		// Authenticated but not valid DEFLATE (or bad stored IV/salt): the
		// paste was written by a broken client, the key is right.
		s.log.Debug("stored paste is corrupt", "id", p.ID, "err", err)
		return crypto.Content{}, newError(http.StatusBadRequest, "corrupt_paste", "the paste is corrupt and cannot be decrypted")
	}
}

// Purge removes expired pastes once.
func (s *Service) Purge(ctx context.Context) (int, error) {
	start := time.Now()
	n, err := s.store.Purge(ctx, s.now())
	s.metrics.PurgeDone(time.Since(start), n, err)
	return n, err
}

// RunPurger purges every interval until ctx is done. A zero interval returns immediately.
func (s *Service) RunPurger(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			start := time.Now()
			n, err := s.Purge(ctx)
			if err != nil && ctx.Err() == nil {
				s.log.ErrorContext(ctx, "purge failed", "err", err, "removed", n)
				continue
			}
			s.log.DebugContext(ctx, "purge done", "removed", n, "duration", time.Since(start))
		}
	}
}
