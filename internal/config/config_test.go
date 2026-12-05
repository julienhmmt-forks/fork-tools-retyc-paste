package config

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	c := Default()
	if c.Listen != ":8080" || c.MetricsListen != "127.0.0.1:9090" || c.Storage != "local" || c.MaxSize != 128<<10 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if got := strings.Join(c.ExpirationLabels(), ","); got != "5m,1h,1d,1w,1mo" {
		t.Fatalf("expirations = %s", got)
	}
	if d, ok := c.Lookup(""); !ok || d != 24*time.Hour {
		t.Fatalf("default lookup = %v %v", d, ok)
	}
	if _, ok := c.Lookup(Never); ok {
		t.Fatal("never must be disabled by default")
	}
	if c.RateCreate.Events != 2 || c.RateCreate.Every != time.Minute || c.RateCreate.Burst != 2 {
		t.Fatalf("rate create = %+v", c.RateCreate)
	}
	if g := c.RateCreateGlobal; g.Events != 1000 || g.Every != time.Hour || g.Burst != 1000 {
		t.Fatalf("rate create global = %+v", g)
	}
	if c.RateMCP.Events != 10 || c.RateMCP.Every != time.Minute || c.RateMCP.Burst != 5 || c.MCPMaxConcurrent != 4 {
		t.Fatalf("mcp limits = %+v %d", c.RateMCP, c.MCPMaxConcurrent)
	}
	if c.PurgeInterval != 10*time.Minute || !c.MCPEnabled || !c.AllowServerEncryption {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestParseDuration(t *testing.T) {
	tests := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"5m", 5 * time.Minute, true},
		{"1h", time.Hour, true},
		{"1d", 24 * time.Hour, true},
		{"1w", 7 * 24 * time.Hour, true},
		{"1mo", 30 * 24 * time.Hour, true},
		{"1y", 365 * 24 * time.Hour, true},
		{"30s", 30 * time.Second, true},
		{"0m", 0, false},
		{"-1h", 0, false},
		{"+1h", 0, false},
		{"1x", 0, false},
		{"m", 0, false},
		{"10ms", 0, false},
		{"", 0, false},
	}
	for _, tt := range tests {
		got, err := ParseDuration(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v ok=%v", tt.in, got, err, tt.want, tt.ok)
		}
	}
}

func TestParseRate(t *testing.T) {
	tests := []struct {
		in    string
		perS  float64
		ok    bool
		unlim bool
	}{
		{"10/m", 10.0 / 60, true, false},
		{"5/s", 5, true, false},
		{"100/h", 100.0 / 3600, true, false},
		{"0", 0, true, true},
		{"off", 0, true, true},
		{"10", 0, false, false},
		{"10/d", 0, false, false},
		{"x/m", 0, false, false},
		{"-1/m", 0, false, false},
	}
	for _, tt := range tests {
		r, err := ParseRate(tt.in)
		if (err == nil) != tt.ok {
			t.Errorf("ParseRate(%q) err = %v", tt.in, err)
			continue
		}
		if !tt.ok {
			continue
		}
		if r.Unlimited() != tt.unlim || (!tt.unlim && r.PerSecond() != tt.perS) {
			t.Errorf("ParseRate(%q) = %+v", tt.in, r)
		}
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"1024", 1024, true},
		{"1MiB", 1 << 20, true},
		{"512KiB", 512 << 10, true},
		{"2m", 2 << 20, true},
		{"10 KB", 10 << 10, true},
		{"abc", 0, false},
		{"-1", 0, false},
	}
	for _, tt := range tests {
		got, err := ParseSize(tt.in)
		if (err == nil) != tt.ok || got != tt.want {
			t.Errorf("ParseSize(%q) = %d, %v", tt.in, got, err)
		}
	}
}

func TestParsePrefixes(t *testing.T) {
	ps, err := ParsePrefixes("10.0.0.0/8, 192.168.1.1, ::1, fd00::/8")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.168.1.1/32", "::1/128", "fd00::/8"}
	for i, p := range ps {
		if p.String() != want[i] {
			t.Errorf("prefix %d = %s, want %s", i, p, want[i])
		}
	}
	if _, err := ParsePrefixes("nope"); err == nil {
		t.Error("expected error")
	}
}

func TestParseValidation(t *testing.T) {
	tests := []struct {
		name string
		raw  map[string]string
		want string // substring of the error, "" for success
	}{
		{"ok", map[string]string{}, ""},
		{"metrics off", map[string]string{"metrics_listen": "off"}, ""},
		{"metrics on listen", map[string]string{"listen": ":8080", "metrics_listen": ":8080"}, "metrics_listen"},
		{"bad storage", map[string]string{"storage": "ftp"}, "storage"},
		{"s3 missing bucket", map[string]string{"storage": "s3", "s3_endpoint": "x"}, "s3_bucket"},
		{"bad default", map[string]string{"default_expiration": "2d"}, "default_expiration"},
		{"never default", map[string]string{"default_expiration": "never", "allow_never": "true"}, ""},
		{"never listed", map[string]string{"expirations": "1h,never"}, "allow_never"},
		{"bad public url", map[string]string{"public_url": "example.com"}, "public_url"},
		{"bad bool", map[string]string{"allow_never": "maybe"}, "allow_never"},
		{"public url path", map[string]string{"public_url": "https://example.com/paste"}, "sub-path"},
		{"public url trailing slash", map[string]string{"public_url": "https://example.com/"}, ""},
		{"bad level", map[string]string{"log_level": "loud"}, "log_level"},
		{"bad burst", map[string]string{"rate_read_burst": "0"}, "rate_read_burst"},
		{"zero purge", map[string]string{"purge_interval": "0"}, ""},
		{"bad purge", map[string]string{"purge_interval": "10"}, "purge_interval"},
		{"dup exp", map[string]string{"expirations": "1h,1h"}, "duplicate"},
		{"origin trial tokens", map[string]string{"webmcp_origin_trial": " QUJD+/=, ,REVG "}, ""},
		{"custom csp", map[string]string{"csp": "default-src 'self'; script-src 'self' https://stats.example.com"}, ""},
		{"blank csp", map[string]string{"csp": "  "}, "csp"},
		{"csp header injection", map[string]string{"csp": "default-src 'self'\r\nX-Evil: 1"}, "csp"},
		{"head script", map[string]string{"head_script": "https://stats.example.com/s.js", "head_script_attrs": "data-website-id=abc, data-exclude-hash=true"}, ""},
		{"relative head script", map[string]string{"head_script": "/s.js"}, "head_script"},
		{"js head script", map[string]string{"head_script": "javascript:alert(1)"}, "head_script"},
		{"attrs without script", map[string]string{"head_script_attrs": "data-x=1"}, "head_script_attrs"},
		{"bad head attr", map[string]string{"head_script": "https://s.example.com/s.js", "head_script_attrs": "onload=alert(1)"}, "head_script_attrs"},
		{"bad origin trial", map[string]string{"webmcp_origin_trial": "abc\r\nX-Evil: 1"}, "webmcp_origin_trial"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.raw)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestLoaderPrecedence(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "c.yaml")
	yml := "listen: ':1111'\nmax_size: 2048\nexpirations: [1h, 1d]\ndefault_expiration: 1h\ntrusted_proxies:\n  - 10.0.0.0/8\nlog_level: debug\n"
	if err := os.WriteFile(file, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"RETYC_PASTE_LISTEN":   ":2222",
		"RETYC_PASTE_MAX_SIZE": "4096",
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	l := NewLoader(fs)
	if err := fs.Parse([]string{"--config", file, "--listen", ":3333"}); err != nil {
		t.Fatal(err)
	}
	c, err := l.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":3333" {
		t.Errorf("listen = %s (flag should win)", c.Listen)
	}
	if c.MaxSize != 4096 {
		t.Errorf("max_size = %d (env should win over file)", c.MaxSize)
	}
	if got := strings.Join(c.ExpirationLabels(), ","); got != "1h,1d" || c.DefaultExpiration != "1h" {
		t.Errorf("expirations = %s default %s", got, c.DefaultExpiration)
	}
	if len(c.TrustedProxies) != 1 || c.LogLevel.String() != "DEBUG" {
		t.Errorf("file values not applied: %+v", c)
	}
}

func TestSecretHasNoFlag(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	l := NewLoader(fs)
	if fs.Lookup("s3-secret-key") != nil {
		t.Fatal("--s3-secret-key must not exist (visible in ps)")
	}
	if fs.Lookup("s3-access-key") == nil {
		t.Fatal("non-secret keys keep their flag")
	}
	if err := fs.Parse([]string{"--s3-secret-key", "x"}); err == nil {
		t.Fatal("--s3-secret-key accepted")
	}
	c, err := l.Load(func(k string) string {
		if k == "RETYC_PASTE_S3_SECRET_KEY" {
			return "from-env"
		}
		return ""
	})
	if err != nil || c.S3.SecretKey != "from-env" {
		t.Fatalf("secret from env: %v %q", err, c.S3.SecretKey)
	}
}

func TestLoaderUnknownYAMLKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(file, []byte("nope: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	l := NewLoader(fs)
	_ = fs.Parse([]string{"--config", file})
	if _, err := l.Load(func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseAttrs(t *testing.T) {
	got, err := ParseAttrs(" data-website-id = abc ,,integrity=sha384-x+/=, crossorigin=anonymous, data-flag")
	if err != nil {
		t.Fatal(err)
	}
	want := []Attr{{"data-website-id", "abc"}, {"integrity", "sha384-x+/="}, {"crossorigin", "anonymous"}, {"data-flag", ""}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"src=x", "onload=x", "data-=x", "data-a b=x", "data-x=1,data-x=2", "data-x=a\nb", "Data-X\"=1"} {
		if _, err := ParseAttrs(bad); err == nil {
			t.Errorf("ParseAttrs(%q): no error", bad)
		}
	}
}

func TestParseTokens(t *testing.T) {
	got, err := ParseTokens(" QUJD+/=, ,REVG ")
	if err != nil || strings.Join(got, "|") != "QUJD+/=|REVG" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := ParseTokens(""); err != nil || got != nil {
		t.Fatalf("empty: %q, %v", got, err)
	}
	for _, bad := range []string{"a b", "a\nb", "a;b", strings.Repeat("A", 4097)} {
		if _, err := ParseTokens(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}
