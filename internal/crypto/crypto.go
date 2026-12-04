// Package crypto implements the retyc-paste v1 encryption format (docs/SPEC.md §2).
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
	"errors"
	"fmt"
	"io"
)

// Format constants.
const (
	Version          = 1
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

// Flags are the paste options bound to the ciphertext through the AAD.
type Flags struct {
	BurnAfterReading bool
	Password         bool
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
	return fmt.Appendf(nil, "retyc-paste:v1:%c:%c", b, p)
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

// Encrypt compresses and encrypts text. An empty password means no password.
func Encrypt(key []byte, text, password string, burn bool) (*Sealed, error) {
	salt := make([]byte, SaltSize)
	iv := make([]byte, IVSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	return EncryptWith(key, salt, iv, text, password, burn)
}

// EncryptWith is Encrypt with caller-provided salt and IV (test vectors only: never reuse an IV).
func EncryptWith(key, salt, iv []byte, text, password string, burn bool) (*Sealed, error) {
	if len(iv) != IVSize {
		return nil, errors.New("crypto: invalid iv size")
	}
	flags := Flags{BurnAfterReading: burn, Password: password != ""}
	ek, err := deriveKey(key, salt, password, flags.Password)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(zw, text); err != nil {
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

// Decrypt authenticates, decrypts and decompresses a paste. maxSize caps the
// decompressed text length (0 = no limit) to defuse decompression bombs.
func Decrypt(key []byte, s *Sealed, password string, maxSize int64) (string, error) {
	if len(s.IV) != IVSize {
		return "", errors.New("crypto: invalid iv size")
	}
	ek, err := deriveKey(key, s.Salt, password, s.Flags.Password)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(ek)
	if err != nil {
		return "", err
	}
	compressed, err := gcm.Open(nil, s.IV, s.Ciphertext, s.Flags.AAD())
	if err != nil {
		return "", ErrDecrypt
	}
	var r io.Reader = flate.NewReader(bytes.NewReader(compressed))
	if maxSize > 0 {
		r = io.LimitReader(r, maxSize+1)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return "", fmt.Errorf("crypto: decompress: %w", err)
	}
	if maxSize > 0 && int64(len(out)) > maxSize {
		return "", ErrTooLarge
	}
	return string(out), nil
}
