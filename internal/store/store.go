// Package store defines paste storage (docs/SPEC.md §5).
package store

import (
	"context"
	"errors"
	"time"
)

// Errors returned by Store implementations.
var (
	ErrNotFound = errors.New("store: paste not found")
	ErrExists   = errors.New("store: paste already exists")
)

// IDLength is the length of a paste identifier.
const IDLength = 12

// Paste is a stored, encrypted paste.
type Paste struct {
	ID              string     `json:"id"`
	Version         int        `json:"version"`
	Ciphertext      []byte     `json:"ciphertext"`
	IV              []byte     `json:"iv"`
	Salt            []byte     `json:"salt"`
	Password        bool       `json:"password"`
	BurnAfterRead   bool       `json:"burn_after_reading"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	DeleteTokenHash string     `json:"delete_token_hash"`
	// Rev identifies the stored version of the paste (an S3 ETag). It is
	// set by Get on stores that have one, never serialised.
	Rev string `json:"-"`
}

// Expired reports whether the paste has expired at now.
func (p *Paste) Expired(now time.Time) bool {
	return p.ExpiresAt != nil && !now.Before(*p.ExpiresAt)
}

// Store persists pastes. Implementations must be safe for concurrent use.
type Store interface {
	// Create stores a new paste. It returns ErrExists if the id is taken.
	Create(ctx context.Context, p *Paste) error
	// Get returns a paste or ErrNotFound. It does not check expiry.
	Get(ctx context.Context, id string) (*Paste, error)
	// Take atomically reads and deletes a paste (burn after reading): among
	// concurrent callers at most one gets the paste, others get ErrNotFound.
	// seen, if not nil, is the paste as just returned by Get: a store may
	// then skip reading it again, delete only that revision and return seen
	// (ErrNotFound if the paste is gone).
	Take(ctx context.Context, id string, seen *Paste) (*Paste, error)
	// Delete removes a paste or returns ErrNotFound.
	Delete(ctx context.Context, id string) error
	// Purge removes pastes expired at now and returns how many were removed.
	Purge(ctx context.Context, now time.Time) (int, error)
	// Ping checks that the storage is reachable.
	Ping(ctx context.Context) error
}

// ValidID reports whether id is a well-formed paste identifier
// (12 chars from [0-9A-Za-z]).
func ValidID(id string) bool {
	if len(id) != IDLength {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}
