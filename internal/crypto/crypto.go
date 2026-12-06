// Package crypto implements the retyc-paste encryption formats v1 and v2 (docs/SPEC.md §2).
package crypto

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"unicode/utf8"
)

// Format constants.
const (
	// Version is the original format: the plaintext is the text alone.
	Version = 1
	// Version2 puts an encrypted metadata header (title, language) before the text.
	Version2         = 2
	KeySize          = 32
	SaltSize         = 16
	IVSize           = 12
	PBKDF2Iterations = 600_000
	hkdfInfo         = "retyc-paste/v1/enc"
)

// ErrDecrypt is returned when authentication fails (wrong key, password or tampered data).
var ErrDecrypt = errors.New("crypto: decryption failed")

// ErrTooLarge is returned when the decompressed text exceeds the caller's limit.
var ErrTooLarge = errors.New("crypto: plaintext too large")

// ErrCorrupt is returned when a v2 plaintext has no valid metadata header.
var ErrCorrupt = errors.New("crypto: corrupt paste")

// Limits of the v2 metadata (docs/SPEC.md §2).
const (
	MaxTitleBytes = 256
	// MaxHeaderBytes caps the v2 header line (without its newline).
	MaxHeaderBytes = 4096
)

var languageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+#._-]{0,31}$`)

// Flags are the paste options bound to the ciphertext through the AAD.
type Flags struct {
	BurnAfterReading bool
	Password         bool
	// Version is the format (Version or Version2); 0 means Version.
	Version int
}

// AAD returns the additional authenticated data for the given flags.
func (f Flags) AAD() []byte {
	b, p := '0', '0'
	if f.BurnAfterReading {
		b = '1'
	}
	if f.Password {
		p = '1'
	}
	return fmt.Appendf(nil, "retyc-paste:v%d:%c:%c", f.version(), b, p)
}

func (f Flags) version() int {
	if f.Version == 0 {
		return Version
	}
	return f.Version
}

// SupportedVersion reports whether v is a format this package reads.
func SupportedVersion(v int) bool { return v == Version || v == Version2 }

// Content is a paste's plaintext: the text and its optional metadata.
type Content struct {
	Text     string
	Title    string // optional title or file name
	Language string // optional syntax, e.g. "go", "diff", "plaintext"
}

// ValidTitle reports whether t is a valid non-empty title: at most
// MaxTitleBytes of UTF-8 without control characters.
func ValidTitle(t string) bool {
	if t == "" || len(t) > MaxTitleBytes || !utf8.ValidString(t) {
		return false
	}
	for _, r := range t {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || isBidiControl(r) {
			return false
		}
	}
	return true
}

// isBidiControl reports the bidirectional formatting characters, which can make a title read
// differently from what it is (SPEC §2).
func isBidiControl(r rune) bool {
	return r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// ValidLanguage reports whether l is a valid non-empty language identifier.
func ValidLanguage(l string) bool { return languageRe.MatchString(l) }

// Validate checks the metadata of a content to encrypt.
func (c Content) Validate() error {
	if c.Title != "" && !ValidTitle(c.Title) {
		return fmt.Errorf("crypto: invalid title (at most %d bytes, no control characters)", MaxTitleBytes)
	}
	if c.Language != "" && !ValidLanguage(c.Language) {
		return errors.New("crypto: invalid language (lowercase letters, digits and +#._-, at most 32 characters)")
	}
	return nil
}

// Version returns the format a writer uses for c: v1 without metadata, v2 otherwise.
func (c Content) Version() int {
	if c.Title == "" && c.Language == "" {
		return Version
	}
	return Version2
}

type header struct {
	Title    string `json:"title,omitempty"`
	Language string `json:"language,omitempty"`
}

// plaintext encodes c for its format version.
func (c Content) plaintext() ([]byte, error) {
	if c.Version() == Version {
		return []byte(c.Text), nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(header{Title: c.Title, Language: c.Language}); err != nil { // ends with '\n'
		return nil, err
	}
	buf.WriteString(c.Text)
	return buf.Bytes(), nil
}

// parseContent decodes a decompressed plaintext of the given version.
func parseContent(version int, b []byte) (Content, error) {
	if version == Version {
		return Content{Text: string(b)}, nil
	}
	i := bytes.IndexByte(b, '\n')
	if i < 0 || i > MaxHeaderBytes {
		return Content{}, ErrCorrupt
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b[:i], &raw); err != nil || raw == nil {
		return Content{}, ErrCorrupt
	}
	c := Content{Text: string(b[i+1:])}
	str := func(k string) string {
		var v string
		if json.Unmarshal(raw[k], &v) != nil {
			return ""
		}
		return v
	}
	if t := str("title"); ValidTitle(t) {
		c.Title = t
	}
	if l := str("language"); ValidLanguage(l) {
		c.Language = l
	}
	return c, nil
}

// Sealed is an encrypted paste, as stored and transported.
type Sealed struct {
	Ciphertext []byte
	IV         []byte
	Salt       []byte
	Flags      Flags
}

// NewKey returns a fresh random paste key.
func NewKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// EncodeKey encodes a key for the URL fragment.
func EncodeKey(k []byte) string { return base64.RawURLEncoding.EncodeToString(k) }

// DecodeKey decodes a key from the URL fragment.
func DecodeKey(s string) ([]byte, error) {
	k, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(k) != KeySize {
		return nil, errors.New("crypto: invalid key")
	}
	return k, nil
}

func deriveKey(key, salt []byte, password string, hasPassword bool) ([]byte, error) {
	if len(key) != KeySize {
		return nil, errors.New("crypto: invalid key size")
	}
	if len(salt) != SaltSize {
		return nil, errors.New("crypto: invalid salt size")
	}
	ikm := append([]byte(nil), key...)
	if hasPassword {
		if password == "" {
			return nil, errors.New("crypto: password required")
		}
		p, err := pbkdf2.Key(sha256.New, password, salt, PBKDF2Iterations, KeySize)
		if err != nil {
			return nil, err
		}
		ikm = append(ikm, p...)
	}
	return hkdf.Key(sha256.New, ikm, salt, hkdfInfo, KeySize)
}

func newGCM(ek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(ek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt compresses and encrypts text (format v1). An empty password means no password.
func Encrypt(key []byte, text, password string, burn bool) (*Sealed, error) {
	return EncryptContent(key, Content{Text: text}, password, burn)
}

// EncryptContent is Encrypt for a text with metadata: format v2 when it has a
// title or a language, v1 otherwise.
func EncryptContent(key []byte, c Content, password string, burn bool) (*Sealed, error) {
	salt := make([]byte, SaltSize)
	iv := make([]byte, IVSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	return EncryptContentWith(key, salt, iv, c, password, burn)
}

// EncryptWith is Encrypt with caller-provided salt and IV (test vectors only: never reuse an IV).
func EncryptWith(key, salt, iv []byte, text, password string, burn bool) (*Sealed, error) {
	return EncryptContentWith(key, salt, iv, Content{Text: text}, password, burn)
}

// EncryptContentWith is EncryptContent with caller-provided salt and IV (test vectors only).
func EncryptContentWith(key, salt, iv []byte, c Content, password string, burn bool) (*Sealed, error) {
	if len(iv) != IVSize {
		return nil, errors.New("crypto: invalid iv size")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	plain, err := c.plaintext()
	if err != nil {
		return nil, err
	}
	return seal(key, salt, iv, plain, password, Flags{BurnAfterReading: burn, Password: password != "", Version: c.Version()})
}

// seal compresses and encrypts an encoded plaintext.
func seal(key, salt, iv, plain []byte, password string, flags Flags) (*Sealed, error) {
	ek, err := deriveKey(key, salt, password, flags.Password)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(plain); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	gcm, err := newGCM(ek)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, iv, buf.Bytes(), flags.AAD())
	return &Sealed{Ciphertext: ct, IV: iv, Salt: salt, Flags: flags}, nil
}

// Decrypt authenticates, decrypts and decompresses a paste and returns its
// text (metadata dropped). maxSize caps the decompressed plaintext length
// (0 = no limit) to defuse decompression bombs.
func Decrypt(key []byte, s *Sealed, password string, maxSize int64) (string, error) {
	c, err := DecryptContent(key, s, password, maxSize)
	return c.Text, err
}

// DecryptContent is Decrypt returning the metadata too. The format version is
// s.Flags.Version, as returned by the server (bound by the AAD).
func DecryptContent(key []byte, s *Sealed, password string, maxSize int64) (Content, error) {
	if !SupportedVersion(s.Flags.version()) {
		return Content{}, fmt.Errorf("crypto: unsupported version %d", s.Flags.Version)
	}
	out, err := decrypt(key, s, password, maxSize)
	if err != nil {
		return Content{}, err
	}
	return parseContent(s.Flags.version(), out)
}

func decrypt(key []byte, s *Sealed, password string, maxSize int64) ([]byte, error) {
	if len(s.IV) != IVSize {
		return nil, errors.New("crypto: invalid iv size")
	}
	ek, err := deriveKey(key, s.Salt, password, s.Flags.Password)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(ek)
	if err != nil {
		return nil, err
	}
	compressed, err := gcm.Open(nil, s.IV, s.Ciphertext, s.Flags.AAD())
	if err != nil {
		return nil, ErrDecrypt
	}
	var r io.Reader = flate.NewReader(bytes.NewReader(compressed))
	if maxSize > 0 {
		r = io.LimitReader(r, maxSize+1)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("crypto: decompress: %w", err)
	}
	if maxSize > 0 && int64(len(out)) > maxSize {
		return nil, ErrTooLarge
	}
	return out, nil
}
