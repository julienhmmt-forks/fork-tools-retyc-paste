// Package local implements a filesystem paste store.
//
// Layout: <dir>/<id[0:2]>/<id>.json, a one-line expiry header followed by
// the JSON paste (see headerPrefix). Create writes the file in place, opened
// with O_EXCL so it never overwrites, even across processes, then fsyncs it
// and its directory. No temp file, rename or hard link: the id is random and
// only returned once Create is done, so nobody can read a paste being
// written. A crash mid-write leaves a truncated file that nobody holds the id
// of; Purge removes it once its header is past or unreadable. Take opens a
// paste, then claims it by renaming it to a unique tombstone name (rename is
// atomic, so exactly one caller wins) and reads it through the descriptor
// opened first.
package local

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/retyc/retyc-paste/internal/store"
)

const (
	ext = ".json"
	// tmpPrefix marks temp files of older versions, which wrote through a
	// temp file then renamed it; Purge still removes leftovers.
	tmpPrefix  = ".tmp-"
	takePrefix = ".take-"
	// staleAfter is the age after which leftovers of a crash (temp and
	// tombstone files, pastes with an unreadable header) are removed by Purge.
	staleAfter = time.Hour

	// Each paste file starts with a one-line header holding its expiry,
	// "#expires=<RFC 3339 UTC>\n" or "#expires=never\n", followed by the
	// JSON paste. Purge reads only the header, never the ciphertext. Files
	// written before the header was introduced are plain JSON (they start
	// with '{') and are still read.
	headerPrefix = "#expires="
	headerNever  = "never"
	maxHeader    = 64
)

// Store is a filesystem-backed store.Store. All file operations go through an
// os.Root, so no path can escape the data directory.
type Store struct {
	root *os.Root
}

var _ store.Store = (*Store)(nil)

// New returns a Store rooted at dir, creating it if needed.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("local store: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("local store: %w", err)
	}
	return &Store{root: root}, nil
}

// Close releases the data directory handle.
func (s *Store) Close() error { return s.root.Close() }

func shard(id string) string     { return id[:2] }
func pastePath(id string) string { return id[:2] + "/" + id + ext }

func randSuffix() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Create implements store.Store.
func (s *Store) Create(ctx context.Context, p *store.Paste) error {
	if !store.ValidID(p.ID) {
		return fmt.Errorf("local store: invalid id %q", p.ID)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := encode(p)
	if err != nil {
		return fmt.Errorf("local store: encode: %w", err)
	}
	// The shard is opened once: every operation on an "ab/..." path through
	// s.root would open and close the shard directory again, which costs a
	// round trip each on FUSE or network filesystems.
	sh, err := s.openShard(shard(p.ID))
	if err != nil {
		return fmt.Errorf("local store: %w", err)
	}
	defer sh.Close()
	name := p.ID + ext
	if err := writeSync(sh, name, data); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return store.ErrExists
		}
		return fmt.Errorf("local store: %w", err)
	}
	if err := syncDir(sh); err != nil {
		return fmt.Errorf("local store: %w", err)
	}
	return nil
}

// openShard opens a shard directory, creating it only when it is missing.
func (s *Store) openShard(dir string) (*os.Root, error) {
	sh, err := s.root.OpenRoot(dir)
	if !errors.Is(err, fs.ErrNotExist) {
		return sh, err
	}
	if err := s.root.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return s.root.OpenRoot(dir)
}

// writeSync creates name (failing with fs.ErrExist if it is taken), writes
// data and fsyncs it. On a write failure the partial file is removed.
func writeSync(sh *os.Root, name string, data []byte) error {
	f, err := sh.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = sh.Remove(name)
	}
	return err
}

func syncDir(sh *os.Root) error {
	d, err := sh.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *Store) readPaste(name string) (*store.Paste, error) {
	data, err := s.root.ReadFile(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("local store: %w", err)
	}
	return decode(name, data)
}

func encode(p *store.Paste) ([]byte, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	exp := headerNever
	if p.ExpiresAt != nil {
		exp = p.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	data := make([]byte, 0, len(headerPrefix)+len(exp)+1+len(body))
	data = append(data, headerPrefix...)
	data = append(data, exp...)
	data = append(data, '\n')
	return append(data, body...), nil
}

func decode(name string, data []byte) (*store.Paste, error) {
	if bytes.HasPrefix(data, []byte(headerPrefix)) {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return nil, fmt.Errorf("local store: decode %s: truncated header", name)
		}
		data = data[i+1:]
	}
	var p store.Paste
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("local store: decode %s: %w", name, err)
	}
	return &p, nil
}

// readExpiry returns the expiry of a stored paste (nil: never) from its
// header, falling back to decoding legacy header-less files.
// errCorrupt marks a paste file whose expiry cannot be parsed, as left by a
// crash during Create (as opposed to an I/O error reading it).
var errCorrupt = errors.New("corrupt paste file")

func (s *Store) readExpiry(name string) (*time.Time, error) {
	f, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, maxHeader)
	n, err := io.ReadFull(f, buf)
	if errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: empty file", errCorrupt)
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	buf = buf[:n]
	if !bytes.HasPrefix(buf, []byte(headerPrefix)) {
		data, err := io.ReadAll(io.MultiReader(bytes.NewReader(buf), f))
		if err != nil {
			return nil, err
		}
		var x expiryOnly
		if err := json.Unmarshal(data, &x); err != nil {
			return nil, fmt.Errorf("%w: %w", errCorrupt, err)
		}
		return x.ExpiresAt, nil
	}
	line, _, ok := bytes.Cut(buf[len(headerPrefix):], []byte{'\n'})
	if !ok {
		return nil, fmt.Errorf("%w: truncated header", errCorrupt)
	}
	if string(line) == headerNever {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, string(line))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errCorrupt, err)
	}
	return &t, nil
}

// Get implements store.Store.
func (s *Store) Get(ctx context.Context, id string) (*store.Paste, error) {
	if !store.ValidID(id) {
		return nil, store.ErrNotFound
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readPaste(pastePath(id))
}

// Take implements store.Store.
// seen is ignored: reading through the descriptor after the claim costs no
// more than trusting it.
func (s *Store) Take(ctx context.Context, id string, _ *store.Paste) (*store.Paste, error) {
	if !store.ValidID(id) {
		return nil, store.ErrNotFound
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The file is opened before being claimed and read through that
	// descriptor, so the read survives the tombstone being unlinked (by
	// Purge) before it happens.
	f, err := s.root.Open(pastePath(id))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("local store: %w", err)
	}
	defer f.Close()
	tomb := shard(id) + "/" + takePrefix + id + "-" + randSuffix()
	if err := s.root.Rename(pastePath(id), tomb); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("local store: %w", err)
	}
	defer s.root.Remove(tomb) //nolint:errcheck // best effort, Purge removes leftovers
	// rename keeps the paste's mtime: refresh it so that Purge, which ages
	// tombstones by mtime, only collects tombstones left by a crash.
	now := time.Now()
	_ = s.root.Chtimes(tomb, now, now)
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("local store: %w", err)
	}
	if claimed, err := s.root.Lstat(tomb); err == nil && !os.SameFile(opened, claimed) {
		// The paste was taken and re-created between Open and Rename: what
		// was claimed is the new file.
		return s.readPaste(tomb)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("local store: %w", err)
	}
	return decode(tomb, data)
}

// Delete implements store.Store.
func (s *Store) Delete(ctx context.Context, id string) error {
	if !store.ValidID(id) {
		return store.ErrNotFound
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.root.Remove(pastePath(id)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return store.ErrNotFound
		}
		return fmt.Errorf("local store: %w", err)
	}
	return nil
}

// expiryOnly decodes just the expiry of a legacy (header-less) paste.
type expiryOnly struct {
	ExpiresAt *time.Time `json:"expires_at"`
}

// Purge implements store.Store. It walks every shard, removes expired pastes
// (reading only their header) and stale temp/tombstone files.
func (s *Store) Purge(ctx context.Context, now time.Time) (int, error) {
	shards, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return 0, fmt.Errorf("local store: %w", err)
	}
	n := 0
	for _, sh := range shards {
		if !sh.IsDir() || len(sh.Name()) != 2 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return n, err
		}
		dir := sh.Name()
		entries, err := fs.ReadDir(s.root.FS(), dir)
		if err != nil {
			return n, fmt.Errorf("local store: %w", err)
		}
		for _, e := range entries {
			name := e.Name()
			full := dir + "/" + name
			if strings.HasPrefix(name, tmpPrefix) || strings.HasPrefix(name, takePrefix) {
				if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > staleAfter {
					_ = s.root.Remove(full)
				}
				continue
			}
			if !strings.HasSuffix(name, ext) {
				continue
			}
			exp, err := s.readExpiry(full)
			if errors.Is(err, errCorrupt) {
				// Truncated by a crash during Create. The age check
				// leaves alone a file being written right now.
				if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > staleAfter {
					_ = s.root.Remove(full)
				}
				continue
			}
			if err != nil || exp == nil || now.Before(*exp) {
				continue // removed concurrently, unreadable, never or not yet expiring
			}
			if err := s.root.Remove(full); err == nil {
				n++
			}
		}
	}
	return n, nil
}

// Ping implements store.Store.
func (s *Store) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := s.root.Stat("."); err != nil {
		return fmt.Errorf("local store: %w", err)
	}
	return nil
}
