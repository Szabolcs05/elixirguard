package proxy

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// RouteLimiter is a token bucket for a whole route rather than one peer.
//
// The per-address limiters bound what any single source can do; this bounds
// what everyone can do together. Both are needed, because a flood spread thinly
// across thousands of addresses passes every per-address check while still
// saturating whatever is downstream.
//
// A nil RouteLimiter allows everything, so a route that never configured one
// costs nothing on the hot path.
type RouteLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

// NewRouteLimiter allows perSecond events across the route. A rate of zero or
// below means unlimited, and a limiter is still returned — see NewRateLimiter
// for why a live route cannot have its limiters replaced.
//
// The burst is a full second's worth. Players do not arrive evenly — a server
// restart or a popular streamer produces a real clump — so a bucket that
// tolerates no burst at all would refuse legitimate traffic the moment it
// stopped being perfectly smooth.
func NewRouteLimiter(perSecond int) *RouteLimiter {
	l := &RouteLimiter{last: time.Now()}
	if perSecond > 0 {
		l.rate, l.burst, l.tokens = float64(perSecond), float64(perSecond), float64(perSecond)
	}
	return l
}

// SetRate swaps the rate in place for a configuration reload. A nil limiter —
// a route that never had one — stays nil.
func (l *RouteLimiter) SetRate(perSecond int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if perSecond <= 0 {
		l.rate, l.burst = 0, 0
		return
	}

	// Switching a limit on from unlimited starts the bucket full rather than
	// empty. An unlimited bucket holds no tokens — it never needed any — so
	// carrying that zero across would make the limiter refuse everything until
	// it refilled, turning "add a limit" into a brief outage at exactly the
	// moment an operator is reaching for it.
	wasUnlimited := l.rate <= 0

	l.rate, l.burst = float64(perSecond), float64(perSecond)
	if wasUnlimited {
		l.tokens = l.burst
		l.last = time.Now()
	}
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
}

// Allow takes a token, reporting whether one was available.
func (l *RouteLimiter) Allow() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.rate <= 0 {
		return true // limiting switched off by a reload
	}

	now := time.Now()
	l.tokens += now.Sub(l.last).Seconds() * l.rate
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.last = now

	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// Tokens reports the tokens currently available, for tests and diagnostics.
func (l *RouteLimiter) Tokens() float64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tokens
}

// PrefixLimiter rate-limits by network block rather than by exact address.
//
// One address per connection is trivially cheap for an attacker with a /24, and
// costs nothing at all with an IPv6 allocation — a single /64 holds more
// addresses than the whole IPv4 internet, so a per-address limit on IPv6 is
// very nearly no limit. Grouping by the block an operator would actually
// blackhole is what makes the limit mean something.
//
// The defaults are /24 and /64: the smallest blocks routinely assigned to one
// customer, so they group an attacker's addresses without grouping unrelated
// people together.
//
// The block sizes are atomic because a configuration reload writes them while
// connections are reading them: Route.Apply runs on the reload path and block()
// runs on the connection path, with nothing between them. Plain ints raced.
type PrefixLimiter struct {
	v4Bits atomic.Int32
	v6Bits atomic.Int32
	inner  *RateLimiter
}

// Prefix sizes used when the configuration does not say.
const (
	DefaultPrefixV4 = 24
	DefaultPrefixV6 = 64
)

// NewPrefixLimiter allows perSecond events per network block. A rate of zero
// or below means unlimited.
func NewPrefixLimiter(perSecond, v4Bits, v6Bits int) *PrefixLimiter {
	l := &PrefixLimiter{inner: NewRateLimiter(perSecond)}
	l.v4Bits.Store(int32(normalisePrefix(v4Bits, 32, DefaultPrefixV4)))
	l.v6Bits.Store(int32(normalisePrefix(v6Bits, 128, DefaultPrefixV6)))
	return l
}

func normalisePrefix(bits, max, def int) int {
	if bits <= 0 || bits > max {
		return def
	}
	return bits
}

// SetRate swaps the rate and prefix sizes in place.
func (l *PrefixLimiter) SetRate(perSecond, v4Bits, v6Bits int) {
	if l == nil {
		return
	}
	l.v4Bits.Store(int32(normalisePrefix(v4Bits, 32, DefaultPrefixV4)))
	l.v6Bits.Store(int32(normalisePrefix(v6Bits, 128, DefaultPrefixV6)))
	l.inner.SetRate(perSecond)
}

// Allow reports whether addr's network block may open another connection.
func (l *PrefixLimiter) Allow(addr netip.Addr) bool {
	if l == nil {
		return true
	}
	return l.inner.Allow(l.block(addr))
}

// block reduces an address to the network it belongs to. The masked address is
// used as the limiter's key, so every address in the block shares one bucket.
func (l *PrefixLimiter) block(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	bits := int(l.v6Bits.Load())
	if addr.Is4() {
		bits = int(l.v4Bits.Load())
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		// Only possible if bits exceeds the address width, which the
		// constructor already prevents. Falling back to the exact address
		// limits more tightly rather than less, which is the safe direction.
		return addr
	}
	return p.Addr()
}

// Tracked reports how many blocks hold state, for tests.
func (l *PrefixLimiter) Tracked() int {
	if l == nil {
		return 0
	}
	return l.inner.Tracked()
}
