// Package ratelimit implements per-client token bucket rate limiting and
// client IP resolution behind trusted reverse proxies.
package ratelimit

import (
	"hash/maphash"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// DefaultIdleTTL is how long an unused bucket is kept.
const DefaultIdleTTL = 10 * time.Minute

// DefaultMaxEntries caps the number of per-client buckets of a Limiter
// (roughly 200 bytes each, so about 20 MB at most).
const DefaultMaxEntries = 100_000

// numShards splits the bucket map so that a request (and a sweep) only locks
// 1/numShards of it.
const numShards = 64

// fullSweepInterval rate-limits the sweeps triggered by a full shard.
const fullSweepInterval = time.Second

// IPv6 clients are also limited as a whole site: every address of a /48
// shares one wider bucket, wideFactor times the per-client rate and burst.
// A /64 is one network, but one subscriber or host often owns a /56 or a /48
// (65 536 networks), so rotating through them would otherwise give as many
// fresh buckets, and enough of them fill the limiter (see Limiter).
const (
	wideBits   = 48
	wideFactor = 8
)

type entry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

type shard struct {
	mu        sync.Mutex
	buckets   map[string]*entry
	lastSweep time.Time
	lastFull  time.Time // last sweep triggered by a full shard
}

// Limiter holds one token bucket per key. The zero value is not usable; use New.
// A nil *Limiter allows everything.
//
// Memory is bounded: each of the numShards shards holds at most
// maxEntries/numShards buckets. When a shard is full and sweeping its idle
// buckets frees nothing, new keys share a single overflow bucket instead of
// evicting live ones. Evicting a live bucket would hand its owner a fresh,
// full bucket, so an attacker rotating through many addresses could reset
// every tracked client's limit; the overflow bucket instead keeps every
// tracked client's state intact and makes only the excess (new) clients
// share one budget until idle buckets expire.
type Limiter struct {
	limit       rate.Limit
	burst       int
	idleTTL     time.Duration
	maxPerShard int
	now         func() time.Time
	seed        maphash.Seed
	shards      [numShards]shard
	overflow    *rate.Limiter
	overflowMu  sync.Mutex // serializes ReserveN/CancelAt on overflow
	// wide holds the IPv6 /48 buckets checked by AllowAddr before the
	// per-client ones (nil on a wide limiter itself).
	wide *Limiter
}

// New returns a limiter refilling perSecond tokens per second up to burst.
// It returns nil (allow everything) when perSecond is not positive or infinite.
func New(perSecond float64, burst int) *Limiter {
	if perSecond <= 0 || rate.Limit(perSecond) == rate.Inf {
		return nil
	}
	l := newLimiter(perSecond, burst)
	l.wide = newLimiter(perSecond*wideFactor, max(burst, 1)*wideFactor)
	return l
}

func newLimiter(perSecond float64, burst int) *Limiter {
	l := &Limiter{
		limit:   rate.Limit(perSecond),
		burst:   max(burst, 1),
		idleTTL: DefaultIdleTTL,
		now:     time.Now,
		seed:    maphash.MakeSeed(),
	}
	l.overflow = rate.NewLimiter(l.limit, l.burst)
	l.setMaxEntries(DefaultMaxEntries)
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*entry)
	}
	return l
}

func (l *Limiter) setMaxEntries(n int) { l.maxPerShard = max(n/numShards, 1) }

// AllowAddr consumes one token for the client at address a (see Key). An
// IPv6 client must first pass the bucket of its /48: when that one is empty
// the request is refused without creating a per-client bucket, so a single
// site cannot fill the limiter with its networks.
func (l *Limiter) AllowAddr(a netip.Addr) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	if l.wide != nil && a.Is6() {
		p, _ := a.Prefix(wideBits)
		if ok, retry := l.wide.Allow(p.String()); !ok {
			return false, retry
		}
	}
	return l.Allow(Key(a))
}

// Allow consumes one token for key. When the bucket is empty it returns false
// and how long to wait before retrying.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	now := l.now()
	sh := &l.shards[maphash.String(l.seed, key)%numShards]
	sh.mu.Lock()
	if now.Sub(sh.lastSweep) > l.idleTTL {
		l.sweep(sh, now)
	}
	e, ok := sh.buckets[key]
	if !ok && len(sh.buckets) >= l.maxPerShard && now.Sub(sh.lastFull) >= fullSweepInterval {
		sh.lastFull = now
		l.sweep(sh, now)
	}
	if !ok && len(sh.buckets) >= l.maxPerShard {
		sh.mu.Unlock()
		l.overflowMu.Lock()
		defer l.overflowMu.Unlock()
		return reserve(l.overflow, now)
	}
	if !ok {
		e = &entry{lim: rate.NewLimiter(l.limit, l.burst)}
		sh.buckets[key] = e
	}
	e.lastSeen = now
	defer sh.mu.Unlock()
	return reserve(e.lim, now)
}

func reserve(lim *rate.Limiter, now time.Time) (bool, time.Duration) {
	r := lim.ReserveN(now, 1)
	if d := r.DelayFrom(now); d > 0 {
		r.CancelAt(now)
		return false, d
	}
	return true, 0
}

// sweep evicts the idle buckets of one shard (its lock held). A bucket idle
// for idleTTL is full again (as long as idleTTL >= burst/limit), so evicting
// it does not change behaviour.
func (l *Limiter) sweep(sh *shard, now time.Time) {
	for k, e := range sh.buckets {
		if now.Sub(e.lastSeen) > l.idleTTL {
			delete(sh.buckets, k)
		}
	}
	sh.lastSweep = now
}

// Len returns the number of live buckets.
func (l *Limiter) Len() int {
	if l == nil {
		return 0
	}
	n := 0
	for i := range l.shards {
		sh := &l.shards[i]
		sh.mu.Lock()
		n += len(sh.buckets)
		sh.mu.Unlock()
	}
	return n
}

// Resolver extracts the client IP of a request.
type Resolver struct {
	trusted []netip.Prefix
}

// NewResolver returns a Resolver trusting forwarding headers only from peers in trusted.
func NewResolver(trusted []netip.Prefix) *Resolver {
	return &Resolver{trusted: trusted}
}

func (r *Resolver) isTrusted(a netip.Addr) bool {
	for _, p := range r.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

// ClientIP returns the client address. Forwarding headers (X-Forwarded-For,
// then X-Real-IP) are honoured only when the direct peer is trusted; in
// X-Forwarded-For the rightmost untrusted hop is the client.
func (r *Resolver) ClientIP(req *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	peer, ok := parseAddr(host)
	if !ok {
		return netip.Addr{}
	}
	if len(r.trusted) == 0 || !r.isTrusted(peer) {
		return peer
	}
	if xff := req.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		all := strings.Join(xff, ",")
		var leftmost netip.Addr
		for all != "" {
			i := strings.LastIndexByte(all, ',')
			hop := all[i+1:]
			all = all[:max(i, 0)]
			a, ok := parseAddr(hop)
			if !ok {
				break // malformed hop: stop trusting the chain
			}
			if !r.isTrusted(a) {
				return a
			}
			leftmost = a
			if i < 0 {
				break
			}
		}
		if leftmost.IsValid() {
			return leftmost // every hop is trusted
		}
	}
	if a, ok := parseAddr(req.Header.Get("X-Real-IP")); ok {
		return a
	}
	return peer
}

// Key returns the rate limit key for an address: the address itself for IPv4,
// the /64 network for IPv6.
func Key(a netip.Addr) string {
	if !a.IsValid() {
		return "unknown"
	}
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
