package crypto

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "regenerate testdata/vectors.json")

type vector struct {
	Name             string `json:"name"`
	Key              string `json:"key"`
	Password         string `json:"password"`
	BurnAfterReading bool   `json:"burn_after_reading"`
	Salt             string `json:"salt"`
	IV               string `json:"iv"`
	Ciphertext       string `json:"ciphertext"`
	AAD              string `json:"aad"`
	Plaintext        string `json:"plaintext"`
}

const vectorsFile = "testdata/vectors.json"

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func seq(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func TestVectors(t *testing.T) {
	if *update {
		cases := []struct {
			name, text, pw string
			burn           bool
		}{
			{"plain", "Hello, Retyc! https://retyc.com/", "", false},
			{"burn", "burn after reading 🔥", "", true},
			{"password", "secret with password\nline 2", "correct horse battery staple", false},
			{"password_burn", "both flags — é à ü 日本", "pässwörd", true},
			{"empty", "", "", false},
		}
		var vs []vector
		for _, c := range cases {
			key, salt, iv := seq(KeySize, 1), seq(SaltSize, 100), seq(IVSize, 200)
			s, err := EncryptWith(key, salt, iv, c.text, c.pw, c.burn)
			if err != nil {
				t.Fatal(err)
			}
			vs = append(vs, vector{c.name, b64(key), c.pw, c.burn, b64(salt), b64(iv), b64(s.Ciphertext), string(s.Flags.AAD()), c.text})
		}
		data, _ := json.MarshalIndent(vs, "", "  ")
		if err := os.WriteFile(vectorsFile, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			s := &Sealed{
				Ciphertext: unb64(t, v.Ciphertext), IV: unb64(t, v.IV), Salt: unb64(t, v.Salt),
				Flags: Flags{BurnAfterReading: v.BurnAfterReading, Password: v.Password != ""},
			}
			if got := string(s.Flags.AAD()); got != v.AAD {
				t.Fatalf("aad = %q, want %q", got, v.AAD)
			}
			got, err := Decrypt(unb64(t, v.Key), s, v.Password, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got != v.Plaintext {
				t.Fatalf("plaintext = %q, want %q", got, v.Plaintext)
			}
			// Flipping a bound flag must break authentication.
			s.Flags.BurnAfterReading = !s.Flags.BurnAfterReading
			if _, err := Decrypt(unb64(t, v.Key), s, v.Password, 0); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("flag flip: err = %v, want ErrDecrypt", err)
			}
		})
	}
}

func TestRoundTripAndFailures(t *testing.T) {
	key, _ := NewKey()
	s, err := Encrypt(key, "hello", "pw", false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decrypt(key, s, "pw", 0); err != nil || got != "hello" {
		t.Fatalf("round trip: %q %v", got, err)
	}
	if _, err := Decrypt(key, s, "bad", 0); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong password: %v", err)
	}
	other, _ := NewKey()
	if _, err := Decrypt(other, s, "pw", 0); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong key: %v", err)
	}
	k2, err := DecodeKey(EncodeKey(key))
	if err != nil || string(k2) != string(key) {
		t.Fatal("key encoding round trip")
	}
}

func TestDecompressionLimit(t *testing.T) {
	key, _ := NewKey()
	big := make([]byte, 1<<20)
	s, _ := Encrypt(key, string(big), "", false)
	if _, err := Decrypt(key, s, "", 1024); err == nil {
		t.Fatal("expected size limit error")
	}
}
