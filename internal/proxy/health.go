package proxy

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/mc"
	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
	"github.com/Szabolcs05/elixirguard/internal/raknet"
)

// ProbeResult is what one successful health check learned about a backend.
//
// Exactly one of Java and Bedrock is set, according to the route's protocol.
type ProbeResult struct {
	Java    *mc.Status
	Bedrock *raknet.ServerInfo

	Latency time.Duration
	// Measured says whether Latency is a real reading.
	//
	// A zero duration is ambiguous on its own: a round trip to a backend on
	// the same machine can complete faster than the clock's granularity, so
	// "0 ms" and "never measured" would otherwise look identical in the panel.
	Measured bool
}

// Prober checks whether a backend is alive and captures what it advertises.
type Prober interface {
	Probe(ctx context.Context) (ProbeResult, error)
}

// Health tracks one backend's availability and caches its server-list
// response.
//
// The cache is what lets the proxy answer pings without touching the backend,
// which both absorbs ping floods and keeps the server-list entry meaningful
// while the backend is down. Refreshing on an interval is what keeps an edited
// MOTD from going stale.
type Health struct {
	route  string
	cfg    config.StatusConfig
	prober Prober
	log    *slog.Logger

	// guid identifies this proxy in Bedrock pongs it answers itself. It is
	// randomised per process so two proxies on one network do not collide.
	guid uint64

	mu        sync.RWMutex
	up        bool
	everUp    bool
	failures  int
	latency   time.Duration
	latencyOK bool
	last      ProbeResult
	lastErr   string
	checkedAt time.Time
}

// NewHealth builds a health checker for a route.
func NewHealth(route string, cfg config.StatusConfig, prober Prober, log *slog.Logger) *Health {
	return &Health{
		route:  route,
		cfg:    cfg,
		prober: prober,
		log:    log,
		guid:   rand.Uint64(),
	}
}

// Run probes the backend until ctx is cancelled.
//
// The first probe runs immediately rather than after one interval, so a proxy
// that has just started does not spend its first ten seconds telling players a
// healthy server is offline.
func (h *Health) Run(ctx context.Context) {
	h.probeOnce(ctx)

	interval := h.refresh()
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.probeOnce(ctx)
			// A reload may have changed the interval underneath us.
			if next := h.refresh(); next != interval {
				interval = next
				t.Reset(interval)
			}
		}
	}
}

// refresh reads the current probe interval.
func (h *Health) refresh() time.Duration {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.cfg.Refresh.Or(10 * time.Second)
}

// probeOnce runs a single check and folds the outcome into the state.
func (h *Health) probeOnce(ctx context.Context) {
	h.mu.RLock()
	prober, timeout, threshold := h.prober, h.cfg.Timeout.Or(3*time.Second), h.cfg.FailuresToOffline
	h.mu.RUnlock()

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, err := prober.Probe(ctx)

	h.mu.Lock()
	defer h.mu.Unlock()
	h.checkedAt = time.Now()

	if err != nil {
		h.failures++
		h.lastErr = err.Error()
		// Requiring several consecutive failures stops a single dropped packet
		// or a one-second GC pause on the backend from flipping every player's
		// server list to "offline".
		if h.up && h.failures >= threshold {
			h.up = false
			h.log.Warn("backend marked down",
				"route", h.route, "failures", h.failures, "error", h.lastErr)
		}
		return
	}

	if !h.up {
		h.log.Info("backend healthy", "route", h.route, "latency", res.Latency)
	}
	h.up, h.everUp, h.failures, h.lastErr = true, true, 0, ""
	h.latency, h.latencyOK = res.Latency, res.Measured
	h.last = res
}

// SetConfig swaps the status settings in place.
//
// This is what makes an MOTD or offline-banner edit from the panel visible to
// players without restarting anything. The cached backend response is kept:
// only the operator's overrides changed, not what the backend said.
func (h *Health) SetConfig(cfg config.StatusConfig) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cfg = cfg
}

// SetProber swaps the check itself, for when a reload repoints a route at a
// different backend. The previous result is discarded and the backend is
// treated as unknown until the next probe, because a cached response from the
// old backend would be actively misleading.
func (h *Health) SetProber(p Prober) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.prober = p
	h.up, h.failures, h.last = false, 0, ProbeResult{}
	h.lastErr = "backend changed; awaiting first probe"
}

// Up reports whether the backend is currently considered available.
func (h *Health) Up() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.up
}

// HealthSnapshot is the panel's view of a backend.
type HealthSnapshot struct {
	Route     string  `json:"route"`
	Up        bool    `json:"up"`
	EverUp    bool    `json:"ever_up"`
	Failures  int     `json:"failures"`
	LatencyMS float64 `json:"latency_ms"`
	// LatencyKnown says whether LatencyMS is a real reading rather than an
	// absent one rendered as zero.
	LatencyKnown bool      `json:"latency_known"`
	LastError    string    `json:"last_error,omitempty"`
	CheckedAt    time.Time `json:"checked_at"`
	Online       int       `json:"online"`
	Max          int       `json:"max"`
	Version      string    `json:"version,omitempty"`
}

// Snapshot reads the current health state.
func (h *Health) Snapshot() HealthSnapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()

	s := HealthSnapshot{
		Route:        h.route,
		Up:           h.up,
		EverUp:       h.everUp,
		Failures:     h.failures,
		LatencyMS:    float64(h.latency.Microseconds()) / 1000,
		LatencyKnown: h.latencyOK,
		LastError:    h.lastErr,
		CheckedAt:    h.checkedAt,
	}
	switch {
	case h.last.Java != nil:
		s.Online, s.Max, _ = h.last.Java.Players()
		s.Version = h.last.Java.VersionName()
	case h.last.Bedrock != nil:
		s.Online, s.Max = h.last.Bedrock.Online, h.last.Bedrock.Max
		s.Version = h.last.Bedrock.VersionName
	}
	return s
}

// JavaStatus returns the JSON body to serve for a server-list ping.
//
// While the backend is up its own response is passed through untouched, so
// Forge mod lists, favicons and player samples all survive. Only when it is
// down does the proxy synthesise a reply.
func (h *Health) JavaStatus(clientProtocol int32) []byte {
	h.mu.RLock()
	up, cached, off := h.up, h.last.Java, h.cfg.Offline
	h.mu.RUnlock()

	if up && cached != nil {
		return cached.JSON()
	}
	return offlineJavaStatus(off, clientProtocol, cached).JSON()
}

// offlineJavaStatus builds the banner shown while the backend is unreachable.
func offlineJavaStatus(off config.OfflineConfig, clientProtocol int32, cached *mc.Status) *mc.Status {

	max := off.MaxPlayers
	version := off.VersionName
	if version == "" {
		// A label is needed even with nothing cached. An empty string renders
		// as a blank version in the server list, which reads like a broken
		// entry rather than a deliberate maintenance message.
		version = "Offline"
	}
	if cached != nil {
		// Keep whatever the backend last advertised for anything the operator
		// did not explicitly override, so the entry still looks like the same
		// server rather than a stranger.
		if _, cachedMax, ok := cached.Players(); ok && off.MaxPlayers == 0 {
			max = cachedMax
		}
		if off.VersionName == "" && cached.VersionName() != "" {
			// Keep the name the backend last advertised, so the entry still
			// looks like the same server rather than a stranger.
			version = cached.VersionName()
		}
	}

	var s *mc.Status
	if cached != nil {
		s = cached.Clone()
	} else {
		s = mc.NewStatus("", "", 0, 0, 0)
	}
	s.SetDescription(off.MOTD)
	s.SetPlayers(0, max)

	// Echoing the client's own protocol number back is deliberate: it makes
	// the entry render as joinable, so the player reads the maintenance
	// message instead of a version-mismatch cross that explains nothing.
	s.SetVersion(version, clientProtocol)
	return s
}

// OfflineKick is the disconnect message for someone who tries to join while
// the backend is down.
func (h *Health) OfflineKick() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.cfg.Offline.Kick
}

// BedrockInfo returns the server-info string to answer an unconnected ping
// with, and the GUID to send it under.
func (h *Health) BedrockInfo(port int) (raknet.ServerInfo, uint64) {
	h.mu.RLock()
	up, cached, off := h.up, h.last.Bedrock, h.cfg.Offline
	h.mu.RUnlock()

	if up && cached != nil {
		info := *cached
		// The ports a Bedrock server advertises are its own. Reporting them
		// unchanged would send a client that trusts the field straight past
		// the proxy to an address it must not learn.
		info.PortV4, info.PortV6 = port, port
		return info, h.guid
	}

	max := off.MaxPlayers
	info := raknet.DefaultInfo(off.MOTD, 0, max)
	if cached != nil {
		info = cached.WithMOTD(off.MOTD).WithPlayers(0, max)
	}
	if off.VersionName != "" {
		info.VersionName = off.VersionName
	}
	info.PortV4, info.PortV6 = port, port
	return info, h.guid
}

// probePingSentinel is the protocol number health checks send. Negative
// numbers are the established "only pinging" convention, so a backend that
// looks at the field does not log a version mismatch every refresh.
const probePingSentinel int32 = -1

// JavaProber checks a Java Edition backend by performing a server-list ping.
type JavaProber struct {
	Backend       string
	ProxyProtocol bool
	Dialer        *net.Dialer
}

// Probe opens a status conversation with the backend and times the round trip.
func (p *JavaProber) Probe(ctx context.Context) (ProbeResult, error) {
	conn, err := p.Dialer.DialContext(ctx, "tcp", p.Backend)
	if err != nil {
		return ProbeResult{}, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if p.ProxyProtocol {
		// A backend requiring PROXY protocol drops any stream without a
		// header, health check included. The proxy's own socket addresses are
		// used rather than a LOCAL command, because LOCAL is the less
		// travelled path through backend implementations and this is not the
		// place to discover which of them mishandle it.
		local, _ := netip.ParseAddrPort(conn.LocalAddr().String())
		remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		if _, err := conn.Write(proxyproto.Append(nil, local, remote, proxyproto.TransportStream)); err != nil {
			return ProbeResult{}, err
		}
	}

	host, port := splitBackend(p.Backend)
	opening := append(
		mc.BuildHandshake(probePingSentinel, host, port, mc.StateStatus),
		mc.BuildStatusRequest()...)
	if _, err := conn.Write(opening); err != nil {
		return ProbeResult{}, err
	}

	r := newPacketReader(conn, mc.MaxClientFrame)
	frame, err := r.readFrame()
	if err != nil {
		return ProbeResult{}, err
	}
	status, err := mc.ParseStatusResponse(frame.Payload)
	if err != nil {
		return ProbeResult{}, err
	}

	// Time the ping round trip separately: the status response can be large
	// and slow to assemble, whereas the pong is echoed immediately and so
	// measures the link rather than the backend's serialisation cost.
	start := time.Now()
	nonce := rand.Int64()
	if _, err := conn.Write(mc.BuildPing(nonce)); err != nil {
		// The status response already proves the backend is alive, so a
		// failure to measure latency is not a failed health check.
		return ProbeResult{Java: status}, nil
	}
	if frame, err := r.readFrame(); err == nil {
		if echoed, err := mc.ParsePingPayload(frame.Payload); err == nil && echoed == nonce {
			return ProbeResult{Java: status, Latency: time.Since(start), Measured: true}, nil
		}
	}
	return ProbeResult{Java: status}, nil
}

// BedrockProber checks a Bedrock backend with an unconnected RakNet ping.
type BedrockProber struct {
	Backend string

	// ProxyProtocol must match what the route sends to this backend.
	//
	// A Geyser with enable-proxy-protocol turned on discards any datagram
	// without a header — the health probe included. Probing bare while the
	// data plane sends headers reports a perfectly healthy backend as down,
	// and the proxy then serves the offline banner to every Bedrock client
	// while relaying their traffic through happily.
	ProxyProtocol bool
}

// Probe sends an unconnected ping and reads the pong.
func (p *BedrockProber) Probe(ctx context.Context) (ProbeResult, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", p.Backend)
	if err != nil {
		return ProbeResult{}, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	start := time.Now()
	nonce := start.UnixMilli()

	ping := raknet.BuildPing(nonce, rand.Uint64())
	if p.ProxyProtocol {
		local, _ := netip.ParseAddrPort(conn.LocalAddr().String())
		remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		ping = append(
			proxyproto.Append(nil, local, remote, proxyproto.TransportDgram), ping...)
	}
	if _, err := conn.Write(ping); err != nil {
		return ProbeResult{}, err
	}

	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return ProbeResult{}, err
		}
		echoed, _, raw, ok := raknet.ParsePong(buf[:n])
		if !ok || echoed != nonce {
			// UDP has no framing, so an unrelated or stale datagram can arrive
			// on this socket. Keep reading until the deadline decides.
			continue
		}
		info, ok := raknet.ParseServerInfo(raw)
		if !ok {
			return ProbeResult{}, errUnreadableInfo
		}
		return ProbeResult{Bedrock: &info, Latency: time.Since(start), Measured: true}, nil
	}
}

// splitBackend separates a host:port, defaulting the port to the Java one when
// the address somehow lacks it. Validation at config load makes that
// unreachable in practice.
func splitBackend(addr string) (host string, port uint16) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 25565
	}
	n, err := net.LookupPort("tcp", p)
	if err != nil {
		return h, 25565
	}
	return h, uint16(n)
}
