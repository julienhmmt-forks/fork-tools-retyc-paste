package paste

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/retyc/retyc-paste/internal/config"
	"github.com/retyc/retyc-paste/internal/crypto"
	"github.com/retyc/retyc-paste/internal/store"
)

func TestNewID(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id, err := NewID()
		if err != nil || !store.ValidID(id) || seen[id] {
			t.Fatalf("bad id %q: %v", id, err)
		}
		seen[id] = true
	}
}

func TestDeleteToken(t *testing.T) {
	tok, hash, err := NewDeleteToken()
	if err != nil || len(tok) != 43 || len(hash) != 64 || HashToken(tok) != hash {
		t.Fatalf("token %q hash %q: %v", tok, hash, err)
	}
}

func sealedPaste(t *testing.T, text string) (*store.Paste, []byte) {
	t.Helper()
	key, err := crypto.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(key, text, "", false)
	if err != nil {
		t.Fatal(err)
	}
	return &store.Paste{ID: "AbC123xYz789", Ciphertext: sealed.Ciphertext, IV: sealed.IV, Salt: sealed.Salt}, key
}

func errCode(err error) string {
	if pe, ok := errors.AsType[*Error](err); ok {
		return pe.Code
	}
	return ""
}

// TestDecryptBomb checks that a small, highly compressible paste is rejected
// at max_size without inflating its full output in memory.
func TestDecryptBomb(t *testing.T) {
	cfg := config.Default()
	cfg.MaxSize = 64 << 10
	svc := NewService(nil, cfg, nil)

	const bombSize = 32 << 20
	p, key := sealedPaste(t, strings.Repeat("A", bombSize))
	if int64(len(p.Ciphertext)) > cfg.MaxSize {
		t.Fatalf("bomb ciphertext is %d bytes, want it under max_size", len(p.Ciphertext))
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := svc.Decrypt(p, key, "")
	runtime.ReadMemStats(&after)
	if errCode(err) != "too_large" {
		t.Fatalf("Decrypt(bomb) err = %v, want too_large", err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 8*uint64(cfg.MaxSize)+(1<<20) {
		t.Fatalf("Decrypt(bomb) allocated %d bytes, want it bounded by max_size (output is %d)", alloc, bombSize)
	}

	// Exactly max_size still decrypts.
	p, key = sealedPaste(t, strings.Repeat("A", int(cfg.MaxSize)))
	if c, err := svc.Decrypt(p, key, ""); err != nil || int64(len(c.Text)) != cfg.MaxSize {
		t.Fatalf("Decrypt(max_size) = %d bytes, %v", len(c.Text), err)
	}
}

func TestDecryptErrors(t *testing.T) {
	svc := NewService(nil, config.Default(), nil)
	p, key := sealedPaste(t, "hello")
	wrong, _ := crypto.NewKey()
	if _, err := svc.Decrypt(p, wrong, ""); errCode(err) != "decryption_failed" {
		t.Errorf("wrong key: %v", err)
	}
	// Authenticated with the right key but not DEFLATE: corrupt, not a wrong key.
	ek, err := hkdf.Key(sha256.New, key, p.Salt, "retyc-paste/v1/enc", crypto.KeySize)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(ek)
	gcm, _ := cipher.NewGCM(block)
	bad := *p
	bad.Ciphertext = gcm.Seal(nil, p.IV, []byte{0xff, 0xff, 0xff}, crypto.Flags{}.AAD())
	if _, err := svc.Decrypt(&bad, key, ""); errCode(err) != "corrupt_paste" {
		t.Errorf("corrupt paste: %v", err)
	}
	p.Password = true
	if _, err := svc.Decrypt(p, key, ""); errCode(err) != "password_required" {
		t.Errorf("missing password: %v", err)
	}
}
