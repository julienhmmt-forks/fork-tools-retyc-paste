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
	// Format v2 only (version 0 = 1).
	Version  int    `json:"version,omitempty"`
	Title    string `json:"title,omitempty"`
	Language string `json:"language,omitempty"`
	// Header, when set, is the raw v2 header sealed as is (reader leniency cases).
	Header string `json:"header,omitempty"`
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
			name, text, pw  string
			burn            bool
			title, language string
			header          string // raw v2 header, sealed as is
		}{
			{name: "plain", text: "Hello, Retyc! https://retyc.com/"},
			{name: "burn", text: "burn after reading 🔥", burn: true},
			{name: "password", text: "secret with password\nline 2", pw: "correct horse battery staple"},
			{name: "password_burn", text: "both flags — é à ü 日本", pw: "pässwörd", burn: true},
			{name: "empty"},
			{name: "v2_title_language", text: "package main\n\nfunc main() {}\n", title: "main.go", language: "go"},
			{name: "v2_language_password_burn", text: "--- a\n+++ b\n-old\n+new\n", pw: "pässwörd", burn: true, language: "diff"},
			{name: "v2_title_unicode_empty_text", title: "Notes « été » 日本.md"},
			{
				name: "v2_lenient_header", text: "{\"not\":\"a header\"}\nsecond line",
				header: `{"title":7,"language":"Not Valid","future":{"x":1}}`,
			},
		}
		var vs []vector
		for _, c := range cases {
			key, salt, iv := seq(KeySize, 1), seq(SaltSize, 100), seq(IVSize, 200)
			var s *Sealed
			var err error
			if c.header != "" {
				s, err = seal(key, salt, iv, []byte(c.header+"\n"+c.text), c.pw, Flags{BurnAfterReading: c.burn, Password: c.pw != "", Version: Version2})
			} else {
				s, err = EncryptContentWith(key, salt, iv, Content{Text: c.text, Title: c.title, Language: c.language}, c.pw, c.burn)
			}
			if err != nil {
				t.Fatal(err)
			}
			v := vector{
				c.name, b64(key), c.pw, c.burn, b64(salt), b64(iv), b64(s.Ciphertext), string(s.Flags.AAD()), c.text,
				0, c.title, c.language, c.header,
			}
			if s.Flags.Version == Version2 {
				v.Version = Version2
			}
			vs = append(vs, v)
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
				Flags: Flags{BurnAfterReading: v.BurnAfterReading, Password: v.Password != "", Version: v.Version},
			}
			if got := string(s.Flags.AAD()); got != v.AAD {
				t.Fatalf("aad = %q, want %q", got, v.AAD)
			}
			got, err := DecryptContent(unb64(t, v.Key), s, v.Password, 0)
			if err != nil {
				t.Fatal(err)
			}
			if want := (Content{v.Plaintext, v.Title, v.Language}); got != want {
				t.Fatalf("content = %+v, want %+v", got, want)
			}
			// Changing the version must break authentication.
			s.Flags.Version = 3 - s.Flags.version()
			if _, err := Decrypt(unb64(t, v.Key), s, v.Password, 0); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("version flip: err = %v, want ErrDecrypt", err)
			}
			s.Flags.Version = v.Version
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

func TestContentV2(t *testing.T) {
	key, _ := NewKey()
	c := Content{Text: "x <y> & z\n", Title: "a<b>.go", Language: "go"}
	s, err := EncryptContent(key, c, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if s.Flags.Version != Version2 {
		t.Fatalf("version = %d, want 2", s.Flags.Version)
	}
	got, err := DecryptContent(key, s, "", 0)
	if err != nil || got != c {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	// No metadata: format v1, readable by v1-only readers.
	s, _ = EncryptContent(key, Content{Text: "plain"}, "", false)
	if s.Flags.Version != Version {
		t.Fatalf("version = %d, want 1", s.Flags.Version)
	}
	for _, bad := range []Content{
		{Title: "line\nbreak"},
		{Title: string(make([]byte, MaxTitleBytes+1))},
		{Title: "\u0085"},
		{Title: "report\u202etxt.exe"},
		{Title: "a\u2066b"},
		{Language: "Go"},
		{Language: "-go"},
		{Language: "a b"},
		{Language: "abcdefghijklmnopqrstuvwxyz0123456"},
	} {
		if _, err := EncryptContent(key, bad, "", false); err == nil {
			t.Errorf("%+v: expected a validation error", bad)
		}
	}
	for _, ok := range []string{"c++", "c#", "objective-c", "plaintext", "x86asm", "f#"} {
		if !ValidLanguage(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
}

func TestCorruptHeader(t *testing.T) {
	key, salt, iv := seq(KeySize, 1), seq(SaltSize, 100), seq(IVSize, 200)
	long := make([]byte, MaxHeaderBytes+1)
	for i := range long {
		long[i] = ' '
	}
	for _, plain := range []string{"no newline", "[1,2]\ntext", "null\ntext", "{bad\ntext", string(long) + "{}\ntext"} {
		s, err := seal(key, salt, iv, []byte(plain), "", Flags{Version: Version2})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecryptContent(key, s, "", 0); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%.20q: err = %v, want ErrCorrupt", plain, err)
		}
	}
	s, _ := Encrypt(key, "x", "", false)
	s.Flags.Version = 9
	if _, err := Decrypt(key, s, "", 0); err == nil {
		t.Fatal("unsupported version accepted")
	}
}
