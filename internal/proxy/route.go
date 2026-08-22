package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/reputation"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// Route is one configured route with the runtime state it needs.
//
// The configuration sits behind an atomic pointer, and the guard, limiter and
// health checker each swap their own settings under their own lock. That is
// what lets a reload change an MOTD, a limit or an access list while players
// stay connected: nothing is rebuilt, so no relayed connection is disturbed.
type Route struct {
	Name     string
	Counters *stats.Counters
	Guard    *Guard
	Health   *Health

	// Pong caps unconnected-ping replies per source on a RakNet route.
	Pong *RateLimiter

	// ConnRate and PrefixRate bound how fast connections arrive, per source
	// address and per network block. MaxConnsPerIP bounds how many a source
	// holds at once; these bound how often it may try, which is what a drip
	// flood exploits.
	ConnRate   *RateLimiter
	PrefixRate *PrefixLimiter

	// LoginRate and StatusRate bound the whole route, catching a flood spread
	// across too many addresses for any per-source limit to see.
	LoginRate  *RouteLimiter
	StatusRate *RouteLimiter

	// DialRate bounds connections to the origin. Alone among these it protects
	// the backend rather than the proxy: every valid handshake earns a dial, so
	// without it a flood of well-formed logins is relayed faithfully until the
	// origin falls over.
	DialRate *RouteLimiter

	// Mitigation raises and lowers admission strictness on its own.
	Mitigation *Mitigation

	// Reputation is the shared record of which addresses have played here, and
	// Policy is what counts as enough. Both are set once before the route
	// serves anything, so the data plane reads them without synchronisation.
	// Nil means no history is kept and nobody is trusted.
	Reputation *reputation.Store
	Policy     reputation.Policy

	cfg atomic.Pointer[config.Route]
}

// Trusted reports whether an address has enough history here to be exempt from
// mitigation.
//
// Keyed on the address alone. The username and UUID in a login packet are
// unverified at this point and, on a server accepting unmigrated accounts,
// freely chosen — so trusting a claimed identity would let an attacker inherit
// a regular's exemption by typing their name.
func (r *Route) Trusted(addr netip.Addr) bool {
	if r.Reputation == nil {
		return false
	}
	return r.Policy.Trusted(r.Reputation.Lookup(addr))
}

// RecordSession adds a completed session to the address's history.
func (r *Route) RecordSession(addr netip.Addr, name string, played time.Duration) {
	if r.Reputation == nil {
		return
	}
	r.Reputation.Observe(addr, name, played)
}

// Cfg returns the route's current configuration.
func (r *Route) Cfg() *config.Route { return r.cfg.Load() }

// NewRoute assembles the runtime state for a configured route.
func NewRoute(cfg *config.Route, collector *stats.Collector, log *slog.Logger) (*Route, error) {
	guard, err := NewGuard(cfg.Limits)
	if err != nil {
		return nil, fmt.Errorf("route %q: %w", cfg.Name, err)
	}

	r := &Route{
		Name:     cfg.Name,
		Counters: collector.Counters.Route(cfg.Name),
		Guard:    guard,
	}
	r.cfg.Store(cfg)
	if cfg.Proto == config.ProtoUDP && cfg.RakNet {
		r.Pong = NewRateLimiter(cfg.Limits.PongPerSecond)
	}
	r.ConnRate = NewRateLimiter(cfg.Limits.ConnsPerSecondPerIP)
	r.PrefixRate = NewPrefixLimiter(cfg.Limits.ConnsPerSecondPerPrefix, cfg.Limits.PrefixV4, cfg.Limits.PrefixV6)
	r.LoginRate = NewRouteLimiter(cfg.Limits.LoginsPerSecond)
	r.StatusRate = NewRouteLimiter(cfg.Limits.StatusPerSecond)
	r.DialRate = NewRouteLimiter(cfg.Limits.BackendDialsPerSecond)
	r.Mitigation = NewMitigation(&cfg.Mitigation)
	r.Health = NewHealth(cfg.Name, cfg.Status, proberFor(cfg), log)
	return r, nil
}

// Apply swaps in a new configuration for an already-running route.
//
// It returns an error only for settings that cannot change without rebinding a
// socket or reopening a backend connection; the caller decides whether that
// warrants a restart. Everything else takes effect on the next connection,
// leaving current players untouched.
func (r *Route) Apply(cfg *config.Route) error {
	old := r.Cfg()

	switch {
	case cfg.Listen != old.Listen:
		return fmt.Errorf("route %q: listen address cannot change without a restart", cfg.Name)
	case cfg.Proto != old.Proto:
		return fmt.Errorf("route %q: protocol cannot change without a restart", cfg.Name)
	case cfg.RakNet != old.RakNet:
		return fmt.Errorf("route %q: raknet cannot change without a restart", cfg.Name)
	}

	if err := r.Guard.SetLimits(cfg.Limits); err != nil {
		return fmt.Errorf("route %q: %w", cfg.Name, err)
	}
	r.Pong.SetRate(cfg.Limits.PongPerSecond)
	r.ConnRate.SetRate(cfg.Limits.ConnsPerSecondPerIP)
	r.PrefixRate.SetRate(cfg.Limits.ConnsPerSecondPerPrefix, cfg.Limits.PrefixV4, cfg.Limits.PrefixV6)
	r.LoginRate.SetRate(cfg.Limits.LoginsPerSecond)
	r.StatusRate.SetRate(cfg.Limits.StatusPerSecond)
	r.DialRate.SetRate(cfg.Limits.BackendDialsPerSecond)
	r.Mitigation.SetConfig(&cfg.Mitigation)
	r.Health.SetConfig(cfg.Status)

	if cfg.Backend != old.Backend || cfg.ProxyProtocol.Mode != old.ProxyProtocol.Mode {
		// The health checker holds a prober bound to the old backend address.
		r.Health.SetProber(proberFor(cfg))
	}

	r.cfg.Store(cfg)
	return nil
}

// proberFor picks the health check that suits a route's protocol.
func proberFor(cfg *config.Route) Prober {
	if cfg.Proto == config.ProtoUDP {
		if cfg.RakNet {
			// The probe has to look like the traffic: a Geyser expecting a
			// PROXY header drops anything without one, health check included.
			return &BedrockProber{
				Backend:       cfg.Backend,
				ProxyProtocol: cfg.ProxyProtocol.Enabled(),
			}
		}
		// A plain UDP relay — a voice-chat server, say — has no query protocol
		// to probe. Reporting it permanently up is the honest answer: the
		// proxy genuinely does not know, and marking it down would suppress
		// traffic that works fine.
		return alwaysUp{}
	}
	return &JavaProber{
		Backend:       cfg.Backend,
		ProxyProtocol: cfg.ProxyProtocol.Enabled(),
		Dialer:        &net.Dialer{Timeout: cfg.Status.Timeout.Or(3 * time.Second)},
	}
}

// alwaysUp is the health check for a backend with no query protocol.
type alwaysUp struct{}

// Probe always succeeds.
func (alwaysUp) Probe(context.Context) (ProbeResult, error) {
	return ProbeResult{}, nil
}

// Group collects the routes that share one listening socket.
type Group struct {
	Proto  string
	Listen string
	Routes []*Route
}

// Key identifies the socket a group binds.
func (g *Group) Key() string { return g.Proto + "/" + g.Listen }

// GroupRoutes builds the runtime routes and buckets them by listening socket,
// preserving config order within each group.
func GroupRoutes(cfg *config.Config, collector *stats.Collector, log *slog.Logger) ([]*Group, []RouteFailure, error) {
	var groups []*Group
	var failed []RouteFailure
	index := map[string]*Group{}

	// Only enabled routes exist as far as the data plane is concerned.
	for _, rc := range cfg.Active() {
		// A route the proxy cannot build is skipped with a loud error rather
		// than taking every other route down with it. One misconfigured
		// backend should cost you that backend, not your whole server — and
		// least of all during an attack, which is exactly when someone is
		// editing the config under pressure.
		if err := rc.Validate(); err != nil {
			log.Error("route disabled: it cannot start", "route", rc.Name, "error", err)
			failed = append(failed, RouteFailure{Name: rc.Name, Err: err.Error()})
			continue
		}

		r, err := NewRoute(rc, collector, log)
		if err != nil {
			log.Error("route disabled: it cannot start", "route", rc.Name, "error", err)
			failed = append(failed, RouteFailure{Name: rc.Name, Err: err.Error()})
			continue
		}

		key := rc.Proto + "/" + rc.Listen
		g, ok := index[key]
		if !ok {
			g = &Group{Proto: rc.Proto, Listen: rc.Listen}
			index[key] = g
			groups = append(groups, g)
		}
		g.Routes = append(g.Routes, r)
	}

	for _, g := range groups {
		warnOnMixedLimits(g, log)
	}

	// Refuse to start only when nothing at all can run. Serving some routes
	// beats serving none; serving none is just a confusing way to be down.
	if len(groups) == 0 {
		return nil, failed, fmt.Errorf("no route could start: %s", describe(failed))
	}
	return groups, failed, nil
}

// RouteFailure is a route that could not be brought up, kept so the panel can
// show it rather than leaving it silently absent.
type RouteFailure struct {
	Name string `json:"name"`
	Err  string `json:"error"`
}

func describe(failed []RouteFailure) string {
	if len(failed) == 0 {
		return "no routes were enabled"
	}
	parts := make([]string, 0, len(failed))
	for _, f := range failed {
		parts = append(parts, f.Err)
	}
	return strings.Join(parts, "; ")
}

// warnOnMixedLimits surfaces a surprise rather than hiding it.
//
// Routes sharing a port share one socket, so admission is decided once, by the
// first route listed. An operator who set different limits on the others would
// otherwise be quietly ignored.
func warnOnMixedLimits(g *Group, log *slog.Logger) {
	if len(g.Routes) < 2 {
		return
	}
	primary := g.Routes[0]
	for _, r := range g.Routes[1:] {
		if sameAdmission(primary.Cfg().Limits, r.Cfg().Limits) {
			continue
		}
		log.Warn("routes sharing a port share one socket, so only the first route's limits apply",
			"listener", g.Key(),
			"governing_route", primary.Name,
			"ignored_route", r.Name)
	}
}

// sameAdmission reports whether two limit sets decide admission identically.
func sameAdmission(a, b config.Limits) bool {
	return a.MaxConnsPerIP == b.MaxConnsPerIP &&
		a.MaxConns == b.MaxConns &&
		equalStrings(a.Allow, b.Allow) &&
		equalStrings(a.Deny, b.Deny)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
