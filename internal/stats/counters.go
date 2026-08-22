// Package stats collects the numbers the panel displays.
//
// The pipeline is deliberately split in two, because the two halves have
// different failure modes:
//
//   - Counters are plain atomics the proxy bumps inline. They can never be
//     lost, so gauges like "connections currently open" stay exact even under
//     a flood. Losing track there would leave the panel reporting phantom
//     players long after an attack ended.
//   - Events carry the richer detail — usernames, versions, per-connection
//     records — through a bounded channel that drops when full. Detail is
//     worth sacrificing under load; forwarding a player's packets is not.
//
// Nothing in this package may block the data plane. A statistics subsystem
// that applies backpressure to a proxy has turned itself into the outage.
package stats

import (
	"sync"
	"sync/atomic"
)

// DropReason explains why a connection or datagram was refused. Every reason
// is surfaced in the panel, so an operator can tell a misconfiguration
// ("no_route") from an attack ("raknet_invalid") at a glance.
type DropReason int

// Reasons a connection is refused. Order matters only for display.
const (
	ReasonNone DropReason = iota
	ReasonDenyList
	ReasonNotAllowed
	ReasonPerIPLimit
	ReasonRouteLimit
	ReasonMalformed
	ReasonHandshakeTimeout
	ReasonNoRoute
	ReasonBackendDown
	ReasonDialFailed
	// ReasonBackendReset is distinct from ReasonDialFailed on purpose. A dial
	// that fails means the origin never accepted the connection — it is down,
	// firewalled, or dropping SYNs. A reset means it accepted and then hung up
	// on the very first bytes, which points at what those bytes were: PROXY
	// protocol disabled or not trusted on the backend, or a connection
	// throttle rejecting the proxy. Folding the two together hides exactly the
	// distinction an operator needs to tell an unreachable origin from a
	// misconfigured one.
	ReasonBackendReset
	ReasonInvalidName
	ReasonRakNetInvalid
	ReasonRateLimited
	// The rate limits below are separate counters on purpose: "rate_limited"
	// alone cannot tell an operator whether one address is being noisy, a
	// whole subnet is, or the route as a whole is saturated — and those call
	// for different responses.
	ReasonConnRateIP
	ReasonConnRatePrefix
	ReasonLoginRate
	ReasonStatusRate
	// ReasonBackendDialRate is the one that protects the origin rather than
	// the proxy. Every valid handshake costs a backend connection, so a flood
	// of well-formed logins turns this proxy into the thing hammering the
	// server it is meant to shield.
	ReasonBackendDialRate
	// ReasonMitigated is an address with no history here, refused while the
	// route was escalated. Separate from the fixed limits because it says
	// something different: not "you did too much" but "we do not know you, and
	// right now that is the difference".
	ReasonMitigated
	numReasons
)

var reasonNames = [numReasons]string{
	ReasonNone:             "none",
	ReasonDenyList:         "deny_list",
	ReasonNotAllowed:       "not_allowed",
	ReasonPerIPLimit:       "per_ip_limit",
	ReasonRouteLimit:       "route_limit",
	ReasonMalformed:        "malformed",
	ReasonHandshakeTimeout: "handshake_timeout",
	ReasonNoRoute:          "no_route",
	ReasonBackendDown:      "backend_down",
	ReasonDialFailed:       "dial_failed",
	ReasonBackendReset:     "backend_reset",
	ReasonInvalidName:      "invalid_name",
	ReasonRakNetInvalid:    "raknet_invalid",
	ReasonRateLimited:      "rate_limited",
	ReasonConnRateIP:       "conn_rate_ip",
	ReasonConnRatePrefix:   "conn_rate_prefix",
	ReasonLoginRate:        "login_rate",
	ReasonStatusRate:       "status_rate",
	ReasonBackendDialRate:  "backend_dial_rate",
	ReasonMitigated:        "mitigated",
}

// String names the reason for logs and the panel.
func (r DropReason) String() string {
	if r < 0 || r >= numReasons {
		return "unknown"
	}
	return reasonNames[r]
}

// ReasonNames lists every reason in display order, so the panel can render a
// stable set of series even before any drop has happened.
func ReasonNames() []string {
	out := make([]string, 0, numReasons-1)
	for r := ReasonDenyList; r < numReasons; r++ {
		out = append(out, r.String())
	}
	return out
}

// Counters are the never-dropped totals for one route.
//
// The zero value is ready to use. All fields are read through methods so the
// panel cannot accidentally observe a torn value.
type Counters struct {
	open     atomic.Int64
	accepted atomic.Uint64
	logins   atomic.Uint64
	pings    atomic.Uint64
	bytesIn  atomic.Uint64
	bytesOut atomic.Uint64
	drops    [numReasons]atomic.Uint64
}

// Open records a connection or UDP session opening, returning the new count.
func (c *Counters) Open() int64 {
	c.accepted.Add(1)
	return c.open.Add(1)
}

// Close records one closing.
func (c *Counters) Close() { c.open.Add(-1) }

// Login records a player reaching the login stage.
func (c *Counters) Login() { c.logins.Add(1) }

// Ping records a server-list ping.
func (c *Counters) Ping() { c.pings.Add(1) }

// Drop records a refusal.
func (c *Counters) Drop(r DropReason) {
	if r > ReasonNone && r < numReasons {
		c.drops[r].Add(1)
	}
}

// Bytes records relayed traffic. Direction is from the client's perspective:
// in is client-to-backend.
func (c *Counters) Bytes(in, out int64) {
	if in > 0 {
		c.bytesIn.Add(uint64(in))
	}
	if out > 0 {
		c.bytesOut.Add(uint64(out))
	}
}

// CounterSnapshot is a consistent-enough reading of a Counters.
//
// The fields are sampled one at a time rather than under a lock, so a snapshot
// taken mid-connection may show an accept without its matching byte counts.
// That skew is a fraction of a second on a gauge refreshed every second, and
// it is the price of keeping the data plane lock-free.
type CounterSnapshot struct {
	Open     int64             `json:"open"`
	Accepted uint64            `json:"accepted"`
	Logins   uint64            `json:"logins"`
	Pings    uint64            `json:"pings"`
	BytesIn  uint64            `json:"bytes_in"`
	BytesOut uint64            `json:"bytes_out"`
	Drops    map[string]uint64 `json:"drops"`
}

// TotalDrops sums every refusal reason.
func (s CounterSnapshot) TotalDrops() uint64 {
	var n uint64
	for _, v := range s.Drops {
		n += v
	}
	return n
}

// Snapshot reads the counters.
func (c *Counters) Snapshot() CounterSnapshot {
	s := CounterSnapshot{
		Open:     c.open.Load(),
		Accepted: c.accepted.Load(),
		Logins:   c.logins.Load(),
		Pings:    c.pings.Load(),
		BytesIn:  c.bytesIn.Load(),
		BytesOut: c.bytesOut.Load(),
		Drops:    make(map[string]uint64, numReasons-1),
	}
	for r := ReasonDenyList; r < numReasons; r++ {
		if n := c.drops[r].Load(); n > 0 {
			s.Drops[r.String()] = n
		}
	}
	return s
}

// Registry holds one Counters per route.
//
// Routes are created at startup and on config reload, never on the hot path,
// so a read-mostly map behind a mutex is the right shape: lookups take a read
// lock and the write lock is contended only at reload.
type Registry struct {
	mu     sync.RWMutex
	routes map[string]*Counters
	order  []string
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{routes: map[string]*Counters{}}
}

// Route returns the counters for a route, creating them on first use.
func (r *Registry) Route(name string) *Counters {
	r.mu.RLock()
	c, ok := r.routes[name]
	r.mu.RUnlock()
	if ok {
		return c
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok = r.routes[name]; ok {
		return c // another goroutine won the race
	}
	c = &Counters{}
	r.routes[name] = c
	r.order = append(r.order, name)
	return c
}

// Snapshot reads every route's counters, keyed by route name.
func (r *Registry) Snapshot() map[string]CounterSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make(map[string]CounterSnapshot, len(r.routes))
	for name, c := range r.routes {
		out[name] = c.Snapshot()
	}
	return out
}

// Names lists the routes in registration order.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string(nil), r.order...)
}

// Totals sums every route's counters into one reading.
func (r *Registry) Totals() CounterSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()

	total := CounterSnapshot{Drops: map[string]uint64{}}
	for _, c := range r.routes {
		s := c.Snapshot()
		total.Open += s.Open
		total.Accepted += s.Accepted
		total.Logins += s.Logins
		total.Pings += s.Pings
		total.BytesIn += s.BytesIn
		total.BytesOut += s.BytesOut
		for reason, n := range s.Drops {
			total.Drops[reason] += n
		}
	}
	return total
}
