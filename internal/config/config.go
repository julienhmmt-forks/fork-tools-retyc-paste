// Package config loads the retyc-paste server configuration (docs/SPEC.md §8).
//
// Precedence: command-line flags > environment (RETYC_PASTE_*) > optional YAML
// file (--config) > built-in defaults.
package config

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// EnvPrefix is the prefix of every environment variable.
const EnvPrefix = "RETYC_PASTE_"

// DefaultCSP is the default Content-Security-Policy header: same-origin only,
// no inline script or style (docs/SPEC.md §10).
const DefaultCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// Never is the expiration label for pastes that never expire.
const Never = "never"

// Rate is a token bucket rate. A zero Every means unlimited.
type Rate struct {
	Events int           // events allowed per Every
	Every  time.Duration // window
	Burst  int
}

// Unlimited reports whether the rate disables limiting.
func (r Rate) Unlimited() bool { return r.Events <= 0 || r.Every <= 0 }

// PerSecond returns the refill rate in events per second.
func (r Rate) PerSecond() float64 {
	if r.Unlimited() {
		return math.Inf(1)
	}
	return float64(r.Events) / r.Every.Seconds()
}

// Expiration is a selectable paste lifetime.
type Expiration struct {
	Label    string
	Duration time.Duration
}

// S3 holds the S3 backend settings.
type S3 struct {
	Endpoint     string // host[:port] or URL; scheme defaults to https
	Region       string
	Bucket       string
	Prefix       string
	AccessKey    string
	SecretKey    string
	UsePathStyle bool
	Insecure     bool // skip TLS certificate verification
}

// Attr is an HTML attribute of the head script.
type Attr struct {
	Name  string
	Value string
}

// Config is the validated server configuration.
type Config struct {
	Listen                string
	MetricsListen         string   // private health/metrics listener ("" disables)
	PublicURL             *url.URL // nil: derived from each request
	Storage               string   // "local" or "s3"
	DataDir               string
	S3                    S3
	MaxSize               int64
	Expirations           []Expiration
	DefaultExpiration     string
	AllowNever            bool
	AllowServerEncryption bool
	RateCreate            Rate
	RateCreateGlobal      Rate // creations of all clients together
	RateRead              Rate
	RateMCP               Rate // hosted MCP get_paste (server-side decryption)
	MCPMaxConcurrent      int  // concurrent hosted MCP decryptions and password-protected server-side encryptions
	TrustedProxies        []netip.Prefix
	PurgeInterval         time.Duration
	MCPEnabled            bool
	WebMCPOriginTrial     []string // Origin-Trial header tokens on HTML pages (WebMCP)
	CSP                   string   // Content-Security-Policy header on every response
	HeadScript            string   // external script URL added to the <head> of HTML pages ("" disables)
	HeadScriptAttrs       []Attr   // extra attributes of the head script
	LogLevel              slog.Level
	LogFormat             string // "text" or "json"
}

// Lookup returns the duration for an expiration label. ok is false for unknown
// labels; "never" yields 0 when allowed.
func (c *Config) Lookup(label string) (time.Duration, bool) {
	if label == "" {
		label = c.DefaultExpiration
	}
	if label == Never {
		return 0, c.AllowNever
	}
	for _, e := range c.Expirations {
		if e.Label == label {
			return e.Duration, true
		}
	}
	return 0, false
}

// ExpirationLabels returns the configured labels, in order.
func (c *Config) ExpirationLabels() []string {
	out := make([]string, len(c.Expirations))
	for i, e := range c.Expirations {
		out[i] = e.Label
	}
	return out
}

type key struct {
	name  string // snake_case: YAML key; env is EnvPrefix+UPPER; flag is kebab-case
	def   string
	usage string
}

var keys = []key{
	{"listen", ":8080", "listen address"},
	{"metrics_listen", "127.0.0.1:9090", "private listen address of /healthz, /readyz and /metrics, never exposed publicly (off disables)"},
	{"public_url", "", "public base URL, e.g. https://paste.example.com (default: derived from requests)"},
	{"storage", "local", "storage backend: local or s3"},
	{"data_dir", "./data", "data directory (local storage)"},
	{"s3_endpoint", "", "S3 endpoint (host[:port] or URL, https by default)"},
	{"s3_region", "", "S3 region"},
	{"s3_bucket", "", "S3 bucket"},
	{"s3_prefix", "", "S3 key prefix"},
	{"s3_access_key", "", "S3 access key"},
	{"s3_secret_key", "", "S3 secret key (environment or YAML file only)"},
	{"s3_use_path_style", "false", "use path-style S3 URLs"},
	{"s3_insecure", "false", "skip S3 TLS certificate verification"},
	{"max_size", "128KiB", "maximum paste size (bytes, or KiB/MiB suffix)"},
	{"expirations", "5m,1h,1d,1w,1mo", "comma-separated expirations (s, m, h, d, w, mo, y)"},
	{"default_expiration", "1d", "default expiration"},
	{"allow_never", "false", "allow pastes that never expire"},
	{"allow_server_encryption", "true", "accept plaintext and encrypt it server-side"},
	{"rate_create", "2/m", "create rate per client IP (N/s, N/m, N/h; 0 disables)"},
	{"rate_create_burst", "2", "create burst"},
	{"rate_create_global", "1000/h", "create rate of all clients together, a cap on storage growth (N/s, N/m, N/h; 0 disables)"},
	{"rate_read", "120/m", "read rate per client IP (N/s, N/m, N/h; 0 disables)"},
	{"rate_read_burst", "30", "read burst"},
	{"rate_mcp", "10/m", "hosted MCP get_paste rate per client IP (server-side decryption; N/s, N/m, N/h; 0 disables)"},
	{"rate_mcp_burst", "5", "hosted MCP get_paste burst"},
	{"mcp_max_concurrent", "4", "maximum concurrent server-side decryptions (hosted MCP get_paste) and password-protected server-side encryptions (extra calls fail fast)"},
	{"trusted_proxies", "", "comma-separated CIDRs of trusted reverse proxies"},
	{"purge_interval", "10m", "background purge interval (0 disables)"},
	{"mcp_enabled", "true", "serve the hosted MCP endpoint at /mcp"},
	{"webmcp_origin_trial", "", "comma-separated WebMCP Origin Trial tokens, sent as Origin-Trial headers on HTML pages"},
	{"csp", DefaultCSP, "Content-Security-Policy header sent on every response"},
	{"head_script", "", "absolute http(s) URL of an external script added (defer) to the <head> of every HTML page"},
	{"head_script_attrs", "", "comma-separated name=value attributes of the head script (data-*, integrity, crossorigin)"},
	{"log_level", "info", "log level: debug, info, warn, error"},
	{"log_format", "text", "log format: text or json"},
}

// envOnly lists secret keys that have no command-line flag: arguments are
// visible to every local user (ps, /proc), so they are set through the
// environment or the YAML file only.
var envOnly = map[string]bool{"s3_secret_key": true}

func envName(k string) string  { return EnvPrefix + strings.ToUpper(k) }
func flagName(k string) string { return strings.ReplaceAll(k, "_", "-") }

// Loader binds configuration flags to a FlagSet and resolves the final Config.
type Loader struct {
	fs     *flag.FlagSet
	file   *string
	values map[string]*string
}

// NewLoader registers every configuration flag (and --config) on fs.
func NewLoader(fs *flag.FlagSet) *Loader {
	l := &Loader{fs: fs, values: make(map[string]*string, len(keys))}
	l.file = fs.String("config", "", "optional YAML configuration file")
	for _, k := range keys {
		if envOnly[k.name] {
			continue
		}
		usage := fmt.Sprintf("%s (env %s, default %q)", k.usage, envName(k.name), k.def)
		l.values[k.name] = fs.String(flagName(k.name), "", usage)
	}
	return l
}

// Load resolves the configuration after fs.Parse. getenv is usually os.Getenv.
func (l *Loader) Load(getenv func(string) string) (*Config, error) {
	raw := make(map[string]string, len(keys))
	for _, k := range keys {
		raw[k.name] = k.def
	}
	file := *l.file
	if file == "" {
		file = getenv(EnvPrefix + "CONFIG")
	}
	if file != "" {
		if err := loadYAML(file, raw); err != nil {
			return nil, err
		}
	}
	for _, k := range keys {
		if v, ok := lookupEnv(getenv, envName(k.name)); ok {
			raw[k.name] = v
		}
	}
	l.fs.Visit(func(f *flag.Flag) {
		name := strings.ReplaceAll(f.Name, "-", "_")
		if v, ok := l.values[name]; ok {
			raw[name] = *v
		}
	})
	return Parse(raw)
}

func lookupEnv(getenv func(string) string, name string) (string, bool) {
	v := getenv(name)
	return v, v != ""
}

func loadYAML(path string, raw map[string]string) error {
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("config: %s: %w", path, err)
	}
	for k, v := range doc {
		k = strings.ReplaceAll(strings.ToLower(k), "-", "_")
		if _, ok := raw[k]; !ok {
			return fmt.Errorf("config: %s: unknown key %q", path, k)
		}
		switch t := v.(type) {
		case nil:
			raw[k] = ""
		case []any:
			parts := make([]string, len(t))
			for i, e := range t {
				parts[i] = fmt.Sprint(e)
			}
			raw[k] = strings.Join(parts, ",")
		case map[string]any:
			return fmt.Errorf("config: %s: key %q must be a scalar or a list", path, k)
		default:
			raw[k] = fmt.Sprint(t)
		}
	}
	return nil
}

// Default returns the default configuration.
func Default() *Config {
	raw := make(map[string]string, len(keys))
	for _, k := range keys {
		raw[k.name] = k.def
	}
	c, err := Parse(raw)
	if err != nil {
		panic(err) // defaults are static and covered by tests
	}
	return c
}

// Parse validates raw string values (keyed by snake_case name) into a Config.
// Missing keys take their default value.
func Parse(raw map[string]string) (*Config, error) {
	get := func(k string) string {
		if v, ok := raw[k]; ok {
			return strings.TrimSpace(v)
		}
		for _, d := range keys {
			if d.name == k {
				return d.def
			}
		}
		return ""
	}
	var errs []error
	fail := func(k string, err error) { errs = append(errs, fmt.Errorf("%s (%s): %w", k, envName(k), err)) }
	boolean := func(k string) bool {
		b, err := strconv.ParseBool(get(k))
		if err != nil {
			fail(k, fmt.Errorf("invalid boolean %q", get(k)))
		}
		return b
	}
	integer := func(k string) int {
		n, err := strconv.Atoi(get(k))
		if err != nil || n < 0 {
			fail(k, fmt.Errorf("invalid non-negative integer %q", get(k)))
		}
		return n
	}

	c := &Config{
		Listen:                get("listen"),
		Storage:               strings.ToLower(get("storage")),
		DataDir:               get("data_dir"),
		AllowNever:            boolean("allow_never"),
		AllowServerEncryption: boolean("allow_server_encryption"),
		MCPEnabled:            boolean("mcp_enabled"),
		LogFormat:             strings.ToLower(get("log_format")),
		CSP:                   strings.TrimSpace(get("csp")),
		S3: S3{
			Endpoint:     get("s3_endpoint"),
			Region:       get("s3_region"),
			Bucket:       get("s3_bucket"),
			Prefix:       get("s3_prefix"),
			AccessKey:    get("s3_access_key"),
			SecretKey:    get("s3_secret_key"),
			UsePathStyle: boolean("s3_use_path_style"),
			Insecure:     boolean("s3_insecure"),
		},
	}
	if c.Listen == "" {
		fail("listen", errors.New("must not be empty"))
	}
	switch v := get("metrics_listen"); {
	case v == "" || strings.EqualFold(v, "off"):
	case v == c.Listen:
		fail("metrics_listen", errors.New("must differ from listen: health probes are not served on the public listener"))
	default:
		c.MetricsListen = v
	}
	if v := get("public_url"); v != "" {
		u, err := url.Parse(strings.TrimRight(v, "/"))
		switch {
		case err != nil:
			fail("public_url", err)
		case u.Scheme != "http" && u.Scheme != "https", u.Host == "":
			fail("public_url", fmt.Errorf("must be an absolute http(s) URL, got %q", v))
		case u.RawQuery != "" || u.Fragment != "":
			fail("public_url", errors.New("must not contain a query or fragment"))
		case u.Path != "" || u.RawPath != "":
			// Routes and share URL parsing assume the server owns the root of its origin.
			fail("public_url", fmt.Errorf("serving under a sub-path is not supported: use an origin like %s://%s, got %q",
				u.Scheme, u.Host, v))
		default:
			c.PublicURL = u
		}
	}
	switch c.Storage {
	case "local":
		if c.DataDir == "" {
			fail("data_dir", errors.New("required with local storage"))
		}
	case "s3":
		if c.S3.Endpoint == "" {
			fail("s3_endpoint", errors.New("required with s3 storage"))
		}
		if c.S3.Bucket == "" {
			fail("s3_bucket", errors.New("required with s3 storage"))
		}
	default:
		fail("storage", fmt.Errorf("must be local or s3, got %q", c.Storage))
	}
	if n, err := ParseSize(get("max_size")); err != nil {
		fail("max_size", err)
	} else if n <= 0 {
		fail("max_size", errors.New("must be positive"))
	} else {
		c.MaxSize = n
	}
	if exps, err := ParseExpirations(get("expirations")); err != nil {
		fail("expirations", err)
	} else {
		c.Expirations = exps
	}
	c.DefaultExpiration = get("default_expiration")
	if _, ok := c.Lookup(c.DefaultExpiration); !ok && len(c.Expirations) > 0 {
		fail("default_expiration", fmt.Errorf("%q is not one of the configured expirations", c.DefaultExpiration))
	}
	var err error
	if c.RateCreate, err = ParseRate(get("rate_create")); err != nil {
		fail("rate_create", err)
	}
	c.RateCreate.Burst = integer("rate_create_burst")
	if c.RateCreateGlobal, err = ParseRate(get("rate_create_global")); err != nil {
		fail("rate_create_global", err)
	}
	// No burst setting: the whole window may be used at once.
	c.RateCreateGlobal.Burst = c.RateCreateGlobal.Events
	if c.RateRead, err = ParseRate(get("rate_read")); err != nil {
		fail("rate_read", err)
	}
	c.RateRead.Burst = integer("rate_read_burst")
	if c.RateMCP, err = ParseRate(get("rate_mcp")); err != nil {
		fail("rate_mcp", err)
	}
	c.RateMCP.Burst = integer("rate_mcp_burst")
	for _, r := range []struct {
		k string
		r Rate
	}{{"rate_create_burst", c.RateCreate}, {"rate_read_burst", c.RateRead}, {"rate_mcp_burst", c.RateMCP}} {
		if !r.r.Unlimited() && r.r.Burst < 1 {
			fail(r.k, errors.New("must be at least 1 when the rate is enabled"))
		}
	}
	if n, err := strconv.Atoi(get("mcp_max_concurrent")); err != nil || n < 1 {
		fail("mcp_max_concurrent", fmt.Errorf("must be an integer >= 1, got %q", get("mcp_max_concurrent")))
	} else {
		c.MCPMaxConcurrent = n
	}
	if c.TrustedProxies, err = ParsePrefixes(get("trusted_proxies")); err != nil {
		fail("trusted_proxies", err)
	}
	if d, err := parsePurgeInterval(get("purge_interval")); err != nil {
		fail("purge_interval", err)
	} else {
		c.PurgeInterval = d
	}
	if c.WebMCPOriginTrial, err = ParseTokens(get("webmcp_origin_trial")); err != nil {
		fail("webmcp_origin_trial", err)
	}
	if c.CSP == "" {
		fail("csp", errors.New("must not be empty"))
	} else if strings.ContainsFunc(c.CSP, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		fail("csp", errors.New("must not contain control characters"))
	}
	if v := get("head_script"); v != "" {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			fail("head_script", fmt.Errorf("must be an absolute http(s) URL, got %q", v))
		} else {
			c.HeadScript = u.String()
		}
	}
	if c.HeadScriptAttrs, err = ParseAttrs(get("head_script_attrs")); err != nil {
		fail("head_script_attrs", err)
	} else if len(c.HeadScriptAttrs) > 0 && get("head_script") == "" {
		fail("head_script_attrs", errors.New("set without head_script"))
	}
	if err := c.LogLevel.UnmarshalText([]byte(get("log_level"))); err != nil {
		fail("log_level", fmt.Errorf("invalid level %q", get("log_level")))
	}
	if c.LogFormat != "text" && c.LogFormat != "json" {
		fail("log_format", fmt.Errorf("must be text or json, got %q", c.LogFormat))
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid configuration: %w", errors.Join(errs...))
	}
	return c, nil
}

func parsePurgeInterval(s string) (time.Duration, error) {
	if s == "0" {
		return 0, nil
	}
	d, err := ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < time.Second {
		return 0, errors.New("must be 0 or at least 1s")
	}
	return d, nil
}

// ParseSize parses a byte size: a plain integer or one with a K/KB/KiB/M/MB/MiB
// suffix (all binary multiples).
func ParseSize(s string) (int64, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	mult := int64(1)
	for _, suf := range []struct {
		s string
		m int64
	}{{"kib", 1 << 10}, {"mib", 1 << 20}, {"kb", 1 << 10}, {"mb", 1 << 20}, {"k", 1 << 10}, {"m", 1 << 20}, {"b", 1}} {
		if strings.HasSuffix(t, suf.s) {
			t, mult = strings.TrimSpace(strings.TrimSuffix(t, suf.s)), suf.m
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n < 0 || n > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n * mult, nil
}

var units = []struct {
	suffix string
	d      time.Duration
}{
	// Longest suffixes first: "mo" before "m".
	{"mo", 30 * 24 * time.Hour},
	{"s", time.Second},
	{"m", time.Minute},
	{"h", time.Hour},
	{"d", 24 * time.Hour},
	{"w", 7 * 24 * time.Hour},
	{"y", 365 * 24 * time.Hour},
}

// ParseDuration parses a single "<n><unit>" duration where unit is one of
// s, m, h, d, w, mo (30 days) or y (365 days).
func ParseDuration(s string) (time.Duration, error) {
	for _, u := range units {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			n, err := strconv.Atoi(num)
			if err != nil || n <= 0 || num[0] == '+' {
				break
			}
			if int64(n) > math.MaxInt64/int64(u.d) {
				return 0, fmt.Errorf("duration %q overflows", s)
			}
			return time.Duration(n) * u.d, nil
		}
	}
	return 0, fmt.Errorf("invalid duration %q (want e.g. 5m, 1h, 1d, 1w, 1mo)", s)
}

// ParseExpirations parses a comma-separated list of expiration labels.
func ParseExpirations(s string) ([]Expiration, error) {
	var out []Expiration
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == Never {
			return nil, errors.New(`"never" is controlled by allow_never, not listed in expirations`)
		}
		d, err := ParseDuration(part)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(out, func(e Expiration) bool { return e.Label == part }) {
			return nil, fmt.Errorf("duplicate expiration %q", part)
		}
		out = append(out, Expiration{Label: part, Duration: d})
	}
	if len(out) == 0 {
		return nil, errors.New("at least one expiration is required")
	}
	return out, nil
}

// ParseRate parses "N/s", "N/m" or "N/h" ("0" or "off" disables limiting).
func ParseRate(s string) (Rate, error) {
	if s == "0" || strings.EqualFold(s, "off") {
		return Rate{}, nil
	}
	num, unit, ok := strings.Cut(s, "/")
	n, err := strconv.Atoi(strings.TrimSpace(num))
	if !ok || err != nil || n <= 0 {
		return Rate{}, fmt.Errorf("invalid rate %q (want e.g. 10/m)", s)
	}
	var every time.Duration
	switch strings.TrimSpace(unit) {
	case "s":
		every = time.Second
	case "m":
		every = time.Minute
	case "h":
		every = time.Hour
	default:
		return Rate{}, fmt.Errorf("invalid rate unit in %q (want s, m or h)", s)
	}
	return Rate{Events: n, Every: every}, nil
}

// ParseTokens parses a comma-separated list of Origin Trial tokens (base64,
// so they are safe as HTTP header values).
func ParseTokens(s string) ([]string, error) {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if len(part) > 4096 || strings.TrimLeft(part, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") != "" {
			return nil, fmt.Errorf("invalid token %.16q... (want base64)", part)
		}
		out = append(out, part)
	}
	return out, nil
}

// ParseAttrs parses comma-separated name=value HTML attributes. Names are
// limited to data-*, integrity and crossorigin; a bare name is an empty value.
func ParseAttrs(s string) ([]Attr, error) {
	var out []Attr
	seen := make(map[string]bool)
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		value = strings.TrimSpace(value)
		if !validAttrName(name) {
			return nil, fmt.Errorf("attribute %q not allowed (want data-*, integrity or crossorigin)", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("duplicate attribute %q", name)
		}
		if strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return nil, fmt.Errorf("attribute %q: value must not contain control characters", name)
		}
		seen[name] = true
		out = append(out, Attr{Name: name, Value: value})
	}
	return out, nil
}

func validAttrName(name string) bool {
	if name == "integrity" || name == "crossorigin" {
		return true
	}
	rest, ok := strings.CutPrefix(name, "data-")
	return ok && rest != "" && strings.Trim(rest, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == ""
}

// ParsePrefixes parses a comma-separated list of CIDRs or bare IPs.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			a, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("invalid IP or CIDR %q", part)
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", part)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
