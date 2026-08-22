// Package proxy relays Minecraft traffic from a protected address to an origin
// server that is not itself protected.
//
// The guarantee this package makes is narrow and worth stating plainly: it
// hides the origin, forwards the real client address over PROXY protocol,
// answers server-list pings without waking the backend, and keeps one peer
// from exhausting the proxy. It does not absorb volumetric floods — that is
// the upstream provider's scrubbing, and no amount of userspace code replaces
// it.
package proxy

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// Guard enforces one route's access lists and concurrency caps.
//
// Its defaults are permissive on purpose. These are rails that stop a single
// peer from exhausting the proxy, not a filtering product: a limit tight
// enough to stop a determined attacker would also disconnect a family sharing
// one address.
type Guard struct {
	allow []netip.Prefix
	deny  []netip.Prefix

	maxPerIP int
	maxTotal int

	mu    sync.Mutex
	perIP map[netip.Addr]int
	total int
}

// NewGuard builds a guard from a route's limits.
func NewGuard(l config.Limits) (*Guard, error) {
	allow, err := parsePrefixes(l.Allow)
	if err != nil {
		return nil, fmt.Errorf("allow: %w", err)
	}
	deny, err := parsePrefixes(l.Deny)
	if err != nil {
		return nil, fmt.Errorf("deny: %w", err)
	}
	return &Guard{
		allow:    allow,
		deny:     deny,
		maxPerIP: l.MaxConnsPerIP,
		maxTotal: l.MaxConns,
		perIP:    map[netip.Addr]int{},
	}, nil
}

// SetLimits swaps the guard's limits in place.
//
// Slots already held are not revoked. Lowering a cap therefore stops new
// connections rather than disconnecting existing ones, which is what an
// operator tightening a limit during an incident actually wants.
func (g *Guard) SetLimits(l config.Limits) error {
	allow, err := parsePrefixes(l.Allow)
	if err != nil {
		return fmt.Errorf("allow: %w", err)
	}
	deny, err := parsePrefixes(l.Deny)
	if err != nil {
		return fmt.Errorf("deny: %w", err)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.allow, g.deny = allow, deny
	g.maxPerIP, g.maxTotal = l.MaxConnsPerIP, l.MaxConns
	return nil
}

// parsePrefixes accepts both bare addresses and CIDRs.
func parsePrefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", s, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.BitLen()))
	}
	return out, nil
}

// Listed reports whether an address is refused by the access lists.
//
// Deny is evaluated first so a narrow block always beats a broad allow, which
// is the order an operator writing "allow my country, deny this subnet"
// expects.
func (g *Guard) Listed(addr netip.Addr) stats.DropReason {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.listedLocked(addr.Unmap())
}

func (g *Guard) listedLocked(addr netip.Addr) stats.DropReason {
	for _, p := range g.deny {
		if p.Contains(addr) {
			return stats.ReasonDenyList
		}
	}
	if len(g.allow) == 0 {
		return stats.ReasonNone
	}
	for _, p := range g.allow {
		if p.Contains(addr) {
			return stats.ReasonNone
		}
	}
	return stats.ReasonNotAllowed
}

// Acquire takes a slot for addr. The returned release must be called exactly
// once when the connection ends; on refusal it is nil and the reason says why.
func (g *Guard) Acquire(addr netip.Addr) (release func(), reason stats.DropReason) {
	addr = addr.Unmap()

	g.mu.Lock()
	defer g.mu.Unlock()

	if r := g.listedLocked(addr); r != stats.ReasonNone {
		return nil, r
	}
	if g.maxTotal > 0 && g.total >= g.maxTotal {
		return nil, stats.ReasonRouteLimit
	}
	if g.maxPerIP > 0 && g.perIP[addr] >= g.maxPerIP {
		return nil, stats.ReasonPerIPLimit
	}

	g.perIP[addr]++
	g.total++

	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.total--
			// Deleting at zero keeps the map proportional to live peers rather
			// than to every address ever seen, which on a proxy under scan is
			// the difference between kilobytes and a slow leak.
			if n := g.perIP[addr] - 1; n <= 0 {
				delete(g.perIP, addr)
			} else {
				g.perIP[addr] = n
			}
		})
	}, stats.ReasonNone
}

// Open reports the current concurrency, for tests and diagnostics.
func (g *Guard) Open() (total int, distinctIPs int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.total, len(g.perIP)
}

// bucket is a token bucket refilled continuously at rate tokens per second.
type bucket struct {
	tokens float64
	last   time.Time
}

// RateLimiter caps events per second per source address.
//
// It exists for one job: bounding unconnected-ping replies. A RakNet pong is
// several times the size of the ping that triggers it, so an unbounded
// responder is a usable amplification reflector pointed at whoever an attacker
// spoofs as the source.
type RateLimiter struct {
	rate  float64
	burst float64

	mu      sync.Mutex
	buckets map[netip.Addr]*bucket
	lastGC  time.Time
}

// NewRateLimiter allows perSecond events per address, tolerating a burst of
// the same size. A rate of zero or below means unlimited.
//
// A limiter is returned even when the rate is zero, rather than nil. That
// matters for reloads: the data plane reads these fields without a lock, so
// they cannot be replaced on a live route, and returning nil for a limit that
// starts switched off would mean switching it on later silently did nothing
// until the next restart. An unlimited limiter costs one map and a comparison.
func NewRateLimiter(perSecond int) *RateLimiter {
	l := &RateLimiter{
		buckets: map[netip.Addr]*bucket{},
		lastGC:  time.Now(),
	}
	if perSecond > 0 {
		l.rate, l.burst = float64(perSecond), float64(perSecond)
	}
	return l
}

// SetRate swaps the limiter's rate in place. A rate of zero or below disables
// limiting, and a nil limiter — a route that never had one — stays nil.
func (l *RateLimiter) SetRate(perSecond int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if perSecond <= 0 {
		l.rate, l.burst = 0, 0
		return
	}
	l.rate, l.burst = float64(perSecond), float64(perSecond)
}

// gcInterval is how often idle buckets are swept. Sweeping inline on a
// timestamp beats running a goroutine per limiter.
const gcInterval = time.Minute

// Allow reports whether addr may trigger another event now.
func (l *RateLimiter) Allow(addr netip.Addr) bool {
	if l == nil {
		return true
	}
	addr = addr.Unmap()
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.rate <= 0 {
		return true // limiting switched off by a reload
	}
	if now.Sub(l.lastGC) >= gcInterval {
		l.gcLocked(now)
	}

	b, ok := l.buckets[addr]
	if !ok {
		// A new address starts with a full burst, then refills at rate.
		l.buckets[addr] = &bucket{tokens: l.burst - 1, last: now}
		return true
	}

	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// gcLocked drops buckets that have refilled completely and so carry no state.
func (l *RateLimiter) gcLocked(now time.Time) {
	l.lastGC = now
	for addr, b := range l.buckets {
		if now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, addr)
		}
	}
}

// Tracked reports how many addresses hold state, for tests.
func (l *RateLimiter) Tracked() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
