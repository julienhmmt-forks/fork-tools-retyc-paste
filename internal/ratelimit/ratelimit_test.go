package ratelimit

import (
	"fmt"
	"hash/maphash"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestLimiterAllow(t *testing.T) {
	l := New(1, 2) // 1/s, burst 2
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	for i := range 2 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("request %d denied within burst", i)
		}
	}
	ok, retry := l.Allow("a")
	if ok || retry <= 0 || retry > time.Second {
		t.Fatalf("third request: ok=%v retry=%v", ok, retry)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("other key must have its own bucket")
	}
	now = now.Add(time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("token not refilled")
	}
}

func TestLimiterNilAllows(t *testing.T) {
	l := New(0, 0)
	if l != nil {
		t.Fatal("expected nil limiter for unlimited rate")
	}
	if ok, _ := l.Allow("x"); !ok {
		t.Fatal("nil limiter must allow")
	}
}

func TestLimiterEviction(t *testing.T) {
	l := New(10, 1)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	for i := range l.shards {
		l.shards[i].lastSweep = now
	}
	l.Allow("a")
	l.Allow("b")
	if l.Len() != 2 {
		t.Fatalf("len = %d", l.Len())
	}
	now = now.Add(DefaultIdleTTL + time.Second)
	// Sweeps are per shard: touch enough keys to reach every shard.
	for i := range 1000 {
		l.Allow(fmt.Sprint("k", i))
	}
	if l.Len() != 1000 {
		t.Fatalf("idle buckets not evicted, len = %d", l.Len())
	}
}

func TestLimiterBounded(t *testing.T) {
	l := New(1, 1) // 1/s, burst 1
	l.setMaxEntries(numShards * 2)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }

	for i := range 10_000 {
		l.Allow(fmt.Sprint("ip", i))
	}
	if n := l.Len(); n > numShards*2 {
		t.Fatalf("len = %d, want at most %d", n, numShards*2)
	}
	// Tracked clients keep their own (now empty) bucket: no reset by churn.
	tracked := 0
	for i := range 10_000 {
		sh := &l.shards[maphash.String(l.seed, fmt.Sprint("ip", i))%numShards]
		if _, ok := sh.buckets[fmt.Sprint("ip", i)]; ok {
			tracked++
			if ok, _ := l.Allow(fmt.Sprint("ip", i)); ok {
				t.Fatal("tracked bucket was reset")
			}
		}
	}
	if tracked == 0 {
		t.Fatal("no bucket tracked")
	}
	// New clients share the (exhausted) overflow bucket.
	if ok, _ := l.Allow("newcomer"); ok {
		t.Fatal("overflow bucket should be exhausted")
	}
	// Once idle buckets expire, new clients get their own bucket again.
	now = now.Add(DefaultIdleTTL + time.Minute)
	if ok, _ := l.Allow("newcomer"); !ok {
		t.Fatal("newcomer denied after idle buckets expired")
	}
}

func TestLimiterAllowAddrWide(t *testing.T) {
	l := New(1, 1) // per client 1/s burst 1; per /48: wideFactor times that
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	l.wide.now = l.now
	// One site rotating through its /64 networks: each has a fresh bucket,
	// but the /48 budget runs out and no more buckets are created.
	allowed := 0
	for i := range 1000 {
		a := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i))
		if ok, _ := l.AllowAddr(a); ok {
			allowed++
		}
	}
	if allowed != wideFactor {
		t.Fatalf("allowed = %d, want %d", allowed, wideFactor)
	}
	if n := l.Len(); n != wideFactor {
		t.Fatalf("len = %d, want %d: refused requests must not create buckets", n, wideFactor)
	}
	// Another /48 and IPv4 clients are not affected.
	for _, s := range []string{"2001:db8:2::1", "192.0.2.1"} {
		if ok, _ := l.AllowAddr(netip.MustParseAddr(s)); !ok {
			t.Fatalf("%s denied", s)
		}
	}
	// The per-client bucket still applies inside the /48 budget.
	if ok, _ := l.AllowAddr(netip.MustParseAddr("192.0.2.1")); ok {
		t.Fatal("second request of the same client allowed")
	}
	var nilLim *Limiter
	if ok, _ := nilLim.AllowAddr(netip.MustParseAddr("192.0.2.1")); !ok {
		t.Fatal("nil limiter must allow")
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	tests := []struct {
		name    string
		trusted []netip.Prefix
		remote  string
		xff     []string
		realIP  string
		want    string
	}{
		{"direct", nil, "1.2.3.4:5678", nil, "", "1.2.3.4"},
		{"untrusted peer ignores xff", trusted, "1.2.3.4:5678", []string{"9.9.9.9"}, "", "1.2.3.4"},
		{"no trusted list ignores xff", nil, "10.0.0.1:1", []string{"9.9.9.9"}, "", "10.0.0.1"},
		{"trusted peer xff", trusted, "10.0.0.1:1", []string{"9.9.9.9"}, "", "9.9.9.9"},
		{"rightmost untrusted", trusted, "10.0.0.1:1", []string{"6.6.6.6, 9.9.9.9, 10.1.1.1"}, "", "9.9.9.9"},
		{"multiple headers", trusted, "10.0.0.1:1", []string{"6.6.6.6", "9.9.9.9"}, "", "9.9.9.9"},
		{"all trusted", trusted, "10.0.0.1:1", []string{"10.2.2.2, 10.3.3.3"}, "", "10.2.2.2"},
		{"real ip", trusted, "10.0.0.1:1", nil, "8.8.8.8", "8.8.8.8"},
		{"bad real ip", trusted, "10.0.0.1:1", nil, "nope", "10.0.0.1"},
		{"ipv6 peer", trusted, "[::1]:80", []string{"2001:db8::1"}, "", "2001:db8::1"},
		{"mapped v4", nil, "[::ffff:1.2.3.4]:80", nil, "", "1.2.3.4"},
		{"xff with port", trusted, "10.0.0.1:1", []string{"9.9.9.9:443"}, "", "9.9.9.9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
			r.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if tt.realIP != "" {
				r.Header.Set("X-Real-IP", tt.realIP)
			}
			if got := NewResolver(tt.trusted).ClientIP(r).String(); got != tt.want {
				t.Fatalf("ClientIP = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestKey(t *testing.T) {
	tests := map[string]string{
		"1.2.3.4":              "1.2.3.4",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::1": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
	}
	for in, want := range tests {
		if got := Key(netip.MustParseAddr(in)); got != want {
			t.Errorf("Key(%s) = %s, want %s", in, got, want)
		}
	}
	if Key(netip.Addr{}) != "unknown" {
		t.Error("invalid addr key")
	}
}
