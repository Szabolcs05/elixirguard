package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/mc"
	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// maxPreRelayBuffer bounds what the proxy will hold for a connection that has
// not yet been handed to a backend. It fits a handshake plus a 1.19-era login
// packet with its signature block, several times over.
const maxPreRelayBuffer = 32 * 1024

// keepAlivePeriod detects a backend or client that vanished without a FIN.
// Relayed connections carry no read deadline — a player can idle for hours —
// so keepalives are what eventually reclaims a half-open socket.
const keepAlivePeriod = 30 * time.Second

// TCPServer serves every route that shares one listening address.
type TCPServer struct {
	addr   string
	routes []*Route
	// primary supplies the socket-level limits and access lists. Where several
	// routes share a port they share one socket, so one of them has to govern
	// admission; it is the first listed, and startup logs a warning if the
	// others disagree about limits.
	primary   *Route
	collector *stats.Collector
	log       *slog.Logger

	listener *net.TCPListener
	wg       sync.WaitGroup

	// grace bounds how long Close waits for relayed sessions to end on their
	// own before closing them itself.
	grace time.Duration

	// live holds the client side of every connection currently being handled,
	// so shutdown has something to close. A relayed session sits in io.Copy
	// until one end goes away; without this there is no way to make it go
	// away, and stopping the proxy waits on players who are still playing.
	liveMu sync.Mutex
	live   map[*net.TCPConn]struct{}
}

// DefaultShutdownGrace is how long a listener waits for its sessions to end
// before it closes them. Players will not disconnect inside any tolerable
// window, so this is not really about letting them finish — it is about
// bounding the wait so shutdown is quick and clean rather than hanging until
// the service manager loses patience and sends SIGKILL.
const DefaultShutdownGrace = 5 * time.Second

// NewTCPServer builds a server for the routes sharing addr.
func NewTCPServer(addr string, routes []*Route, collector *stats.Collector, log *slog.Logger) *TCPServer {
	return &TCPServer{
		addr:      addr,
		routes:    routes,
		primary:   routes[0],
		collector: collector,
		log:       log.With("listener", addr, "proto", "tcp"),
		grace:     DefaultShutdownGrace,
		live:      map[*net.TCPConn]struct{}{},
	}
}

// SetShutdownGrace overrides how long Close waits before closing sessions
// itself. A grace of zero closes them immediately.
func (s *TCPServer) SetShutdownGrace(d time.Duration) { s.grace = d }

// Listen binds the address.
func (s *TCPServer) Listen(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.addr)
	if err != nil {
		return err
	}
	s.listener = ln.(*net.TCPListener)
	return nil
}

// Serve accepts connections until ctx is cancelled.
func (s *TCPServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.listener.Close()
	}()

	for {
		conn, err := s.listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			// A per-connection accept failure — a file-descriptor limit, a
			// client that vanished mid-handshake — must not take the listener
			// down with it.
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			s.log.Error("accept failed", "error", err)
			continue
		}

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

// Close stops the listener and ends in-flight connections within a bounded
// time.
//
// It waits out the grace period first so that anything finishing on its own
// gets to, then closes whatever is left. Closing the client side is what
// releases io.Copy, which lets each handler run its deferred bookkeeping — so
// the session-end events still reach the collector, and the panel does not
// keep showing players who left when the proxy stopped.
func (s *TCPServer) Close() error {
	if s.listener == nil {
		return nil
	}
	err := s.listener.Close()

	if !waitTimeout(&s.wg, s.grace) {
		if n := s.closeLive(); n > 0 {
			s.log.Info("closing relayed sessions that were still open at shutdown",
				"sessions", n, "grace", s.grace)
		}
		s.wg.Wait()
	}
	return err
}

// track registers a connection so shutdown can reach it.
func (s *TCPServer) track(conn *net.TCPConn) {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	s.live[conn] = struct{}{}
}

func (s *TCPServer) untrack(conn *net.TCPConn) {
	s.liveMu.Lock()
	defer s.liveMu.Unlock()
	delete(s.live, conn)
}

// closeLive closes every tracked connection and reports how many there were.
//
// The set is copied before anything is closed: each handler removes itself on
// the way out, and holding the lock across the closes would have them queue
// behind it for no reason.
func (s *TCPServer) closeLive() int {
	s.liveMu.Lock()
	conns := make([]*net.TCPConn, 0, len(s.live))
	for c := range s.live {
		conns = append(conns, c)
	}
	s.liveMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	return len(conns)
}

// waitTimeout waits for wg, reporting whether it finished within d.
func waitTimeout(wg *sync.WaitGroup, d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	if d <= 0 {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}

	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// Addr reports the bound address, which differs from the configured one when
// the port was zero.
func (s *TCPServer) Addr() net.Addr {
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// match picks the route a hostname selects. Explicit hostnames win over the
// catch-all regardless of config order, so adding a specific route never
// depends on where in the file it was written.
func (s *TCPServer) match(host string) *Route {
	var catchAll *Route
	for _, r := range s.routes {
		if len(r.Cfg().Hostnames) == 0 {
			catchAll = r
			continue
		}
		if r.Cfg().MatchHost(host) {
			return r
		}
	}
	return catchAll
}

// handle runs one client connection from accept to close.
func (s *TCPServer) handle(conn *net.TCPConn) {
	defer conn.Close()

	// Registered before anything can block, so a connection is reachable by
	// shutdown for its whole life rather than only once it is relaying.
	s.track(conn)
	defer s.untrack(conn)

	remote, ok := addrPortOf(conn.RemoteAddr())
	if !ok {
		return
	}
	client := remote.Addr().Unmap()

	release, reason := s.primary.Guard.Acquire(client)
	if release == nil {
		s.primary.Counters.Drop(reason)
		s.collector.Submit(stats.Event{
			Kind: stats.KindDrop, Route: s.primary.Name, Proto: "tcp",
			Edition: stats.EditionJava, Client: client, Reason: reason,
		})
		return
	}
	defer release()

	// Arrival rate, checked after the concurrency slot so that a peer holding
	// its allowance is refused by the cap rather than counted as a flood.
	if !s.primary.ConnRate.Allow(client) {
		s.drop(s.primary, client, "", stats.ReasonConnRateIP)
		return
	}
	if !s.primary.PrefixRate.Allow(client) {
		s.drop(s.primary, client, "", stats.ReasonConnRatePrefix)
		return
	}

	s.primary.Counters.Open()
	defer s.primary.Counters.Close()

	_ = conn.SetNoDelay(true)
	limits := s.primary.Cfg().Limits
	handshake := s.primary.Mitigation.HandshakeTimeout(limits.HandshakeTimeout.Or(5 * time.Second))
	_ = conn.SetDeadline(time.Now().Add(handshake))

	r := newPacketReader(conn, maxPreRelayBuffer)

	head, err := r.peek()
	if err != nil {
		// Nothing was ever sent. This is the shape of a port scan or a
		// connection the network dropped, and it is not worth a log line.
		s.drop(s.primary, client, "", reasonForReadError(err))
		return
	}

	if mc.IsLegacyPing(head) {
		s.serveLegacyPing(conn, s.primary, client)
		return
	}

	h, err := r.readHandshake()
	if err != nil {
		s.drop(s.primary, client, "", reasonForReadError(err))
		return
	}

	route := s.match(h.Host)
	if route == nil {
		s.drop(s.primary, client, h.Host, stats.ReasonNoRoute)
		return
	}
	// A route may narrow admission beyond what the socket's primary allows.
	if reason := route.Guard.Listed(client); reason != stats.ReasonNone {
		s.drop(route, client, h.Host, reason)
		return
	}

	if h.IsLogin() {
		s.serveLogin(conn, r, route, h, remote)
		return
	}
	s.serveStatus(conn, r, route, h, client)
}

// serveStatus answers or relays a server-list ping.
func (s *TCPServer) serveStatus(conn *net.TCPConn, r *packetReader, route *Route, h *mc.Handshake, client netip.Addr) {
	// Route-wide, so a ping flood spread across too many addresses for the
	// per-source limiter to notice still has a ceiling.
	if !route.StatusRate.Allow() {
		s.drop(route, client, h.Host, stats.ReasonStatusRate)
		return
	}
	route.Counters.Ping()
	s.collector.Submit(stats.Event{
		Kind: stats.KindStatus, Route: route.Name, Proto: "tcp",
		Edition: stats.EditionJava, Client: client, Host: h.Host,
		Protocol: h.Protocol, Version: mc.JavaVersion(h.Protocol),
	})

	if route.Cfg().Status.Mode == "passthrough" {
		s.relay(conn, r, route, h, netip.AddrPort{}, nil)
		return
	}

	// Answering here is what makes a ping flood cost the backend nothing: the
	// conversation ends at the proxy, and the backend never learns it happened.
	frame, err := r.readFrame()
	if err != nil || frame.ID != 0x00 {
		return
	}
	if _, err := conn.Write(mc.BuildStatusResponse(route.Health.JavaStatus(h.Protocol))); err != nil {
		return
	}

	// The client may follow with a ping it uses to measure latency, or may
	// simply close. Both are normal.
	frame, err = r.readFrame()
	if err != nil || frame.ID != 0x01 {
		return
	}
	payload, err := mc.ParsePingPayload(frame.Payload)
	if err != nil {
		return
	}
	_, _ = conn.Write(mc.BuildPong(payload))
}

// serveLegacyPing answers a pre-1.7 client.
func (s *TCPServer) serveLegacyPing(conn *net.TCPConn, route *Route, client netip.Addr) {
	route.Counters.Ping()
	s.collector.Submit(stats.Event{
		Kind: stats.KindStatus, Route: route.Name, Proto: "tcp",
		Edition: stats.EditionJava, Client: client, Version: "legacy",
	})

	snap := route.Health.Snapshot()
	motd := route.Cfg().Status.Offline.MOTD
	if snap.Up {
		// The legacy format carries plain text, so a modern chat-component
		// MOTD cannot be forwarded. The version string is the honest thing to
		// show an ancient client that cannot join anyway.
		motd = snap.Version
	}
	_, _ = conn.Write(mc.BuildLegacyPong(127, snap.Version, motd, snap.Online, snap.Max))
}

// serveLogin hands a joining player to the backend.
func (s *TCPServer) serveLogin(conn *net.TCPConn, r *packetReader, route *Route, h *mc.Handshake, remote netip.AddrPort) {
	client := remote.Addr().Unmap()

	// The username is wanted for statistics, not for admission. A client whose
	// login packet we cannot read is still relayed: Floodgate prefixes and
	// future protocol revisions both produce names this proxy has no business
	// judging, and refusing them would break players to gain nothing.
	var name, uuid string
	if ls, err := r.readLoginStart(h.Protocol); err == nil {
		name = ls.Name
		if ls.HasUUID {
			uuid = formatUUID(ls.UUID)
		}
	}

	if !route.LoginRate.Allow() {
		s.drop(route, client, h.Host, stats.ReasonLoginRate)
		_, _ = conn.Write(mc.BuildLoginDisconnect(route.Health.OfflineKick()))
		return
	}

	// Every attempt is observed, including the ones about to be refused: the
	// rate that decides the mitigation level has to be what is arriving, not
	// what survived the earlier checks, or mitigation would relax exactly
	// because the fixed limits were already working.
	route.Mitigation.Observe()
	if !route.Mitigation.Admit(route.Trusted(client)) {
		s.drop(route, client, h.Host, stats.ReasonMitigated)
		_, _ = conn.Write(mc.BuildLoginDisconnect(route.Health.OfflineKick()))
		return
	}

	// The login is not counted here. It is counted where the login event is
	// submitted — once the backend has accepted the relay — so the counter and
	// the panel's player list answer to the same rule. Counting attempts here
	// made logins_total include every player the backend then refused.
	if !route.Health.Up() {
		route.Counters.Drop(stats.ReasonBackendDown)
		s.collector.Submit(stats.Event{
			Kind: stats.KindDrop, Route: route.Name, Proto: "tcp",
			Edition: stats.EditionJava, Client: client, Host: h.Host, Name: name,
			Protocol: h.Protocol, Version: mc.JavaVersion(h.Protocol),
			Reason: stats.ReasonBackendDown,
		})
		_, _ = conn.Write(mc.BuildLoginDisconnect(route.Health.OfflineKick()))
		return
	}

	// The login is not announced here. A player is only "online" once the
	// backend has actually accepted the relay, and relay reports it at that
	// point — paired with the session end, so the two cannot diverge.
	s.relay(conn, r, route, h, remote, &sessionInfo{
		id: s.collector.NextSession(), name: name, uuid: uuid, host: h.Host,
		protocol: h.Protocol, version: mc.JavaVersion(h.Protocol),
	})
}

// sessionInfo carries what a relayed session should report when it ends.
type sessionInfo struct {
	id       uint64
	name     string
	uuid     string
	host     string
	protocol int32
	version  string
}

// relay connects to the backend and splices the two connections together.
func (s *TCPServer) relay(client *net.TCPConn, r *packetReader, route *Route, h *mc.Handshake, remote netip.AddrPort, sess *sessionInfo) {
	addr := remote.Addr().Unmap()
	limits := route.Cfg().Limits

	// The limit that guards the backend rather than this proxy. Every relayed
	// login costs the origin a connection, so without a ceiling here a flood of
	// perfectly valid handshakes is forwarded faithfully until the origin falls
	// over — with the proxy as the thing delivering it.
	if !route.DialRate.Allow() {
		route.Counters.Drop(stats.ReasonBackendDialRate)
		if sess != nil {
			s.collector.Submit(stats.Event{
				Kind: stats.KindDrop, Route: route.Name, Proto: "tcp",
				Edition: stats.EditionJava, Client: addr, Host: h.Host,
				Name: sess.name, Protocol: sess.protocol, Version: sess.version,
				Reason: stats.ReasonBackendDialRate,
			})
			_, _ = client.Write(mc.BuildLoginDisconnect(route.Health.OfflineKick()))
		}
		return
	}

	dialer := &net.Dialer{Timeout: limits.DialTimeout.Or(5 * time.Second)}
	upstream, err := dialer.Dial("tcp", route.Cfg().Backend)
	if err != nil {
		route.Counters.Drop(stats.ReasonDialFailed)
		s.log.Warn("backend dial failed",
			"route", route.Name, "backend", route.Cfg().Backend, "error", err)
		if sess != nil {
			s.collector.Submit(stats.Event{
				Kind: stats.KindDrop, Route: route.Name, Proto: "tcp",
				Edition: stats.EditionJava, Client: addr, Host: h.Host,
				Name: sess.name, Protocol: sess.protocol, Version: sess.version,
				Reason: stats.ReasonDialFailed,
			})
			// The player is already past the handshake, so a disconnect packet
			// tells them what happened instead of dropping them to a bare
			// "connection lost".
			_, _ = client.Write(mc.BuildLoginDisconnect(route.Health.OfflineKick()))
		}
		return
	}
	defer upstream.Close()

	backend, ok := upstream.(*net.TCPConn)
	if !ok {
		return
	}
	_ = backend.SetNoDelay(true)

	opening := s.openingBytes(route, h, r, remote, backend)
	if _, err := backend.Write(opening); err != nil {
		// The origin accepted the connection and then hung up on the opening
		// bytes. That is a different failure from a dial that never connected,
		// and it used to be recorded as one — silently, with no event and no
		// message to the player, which made it invisible from the panel and
		// indistinguishable from an unreachable origin.
		route.Counters.Drop(stats.ReasonBackendReset)
		s.log.Warn("backend accepted the connection then closed it on the opening bytes; "+
			"check that PROXY protocol is enabled and this proxy is trusted on the backend, "+
			"and that a connection throttle is not rejecting it",
			"route", route.Name, "backend", route.Cfg().Backend,
			"proxy_protocol", route.Cfg().ProxyProtocol, "error", err)
		if sess != nil {
			s.collector.Submit(stats.Event{
				Kind: stats.KindDrop, Route: route.Name, Proto: "tcp",
				Edition: stats.EditionJava, Client: addr, Host: h.Host,
				Name: sess.name, Protocol: sess.protocol, Version: sess.version,
				Reason: stats.ReasonBackendReset,
			})
			_, _ = client.Write(mc.BuildLoginDisconnect(route.Health.OfflineKick()))
		}
		return
	}

	// The backend has accepted the stream, so the player is genuinely online
	// now. Announcing it here rather than before the dial means no failed
	// connection can leave a phantom player in the panel.
	//
	// The end event is deferred immediately after, so the pair is structural:
	// every path out of this function from this point on reports the session
	// closing, however it exits. An earlier version announced the login up
	// front and submitted the end event only on the success path, which left a
	// player listed as online forever whenever the backend refused the stream.
	started := time.Now()
	var toBackend, toClient int64

	if sess != nil {
		route.Counters.Login()
		s.collector.Submit(stats.Event{
			Kind: stats.KindLogin, Route: route.Name, Proto: "tcp",
			Edition: stats.EditionJava, Client: addr, Host: sess.host,
			Name: sess.name, UUID: sess.uuid, Protocol: sess.protocol,
			Version: sess.version, Session: sess.id,
		})
		defer func() {
			// Recorded on the way out, so what counts is time actually spent
			// relayed. Counting the login instead would let anyone build a
			// trusted address by connecting and dropping in a loop — which is
			// what a flood already does.
			route.RecordSession(addr, sess.name, time.Since(started))
			s.collector.Submit(stats.Event{
				Kind: stats.KindSessionEnd, Route: route.Name, Proto: "tcp",
				Edition: stats.EditionJava, Client: addr, Host: sess.host,
				Name: sess.name, UUID: sess.uuid, Protocol: sess.protocol,
				Version: sess.version, Session: sess.id,
				BytesIn: toBackend, BytesOut: toClient, Duration: time.Since(started),
			})
		}()
	}

	// From here the proxy stops interpreting anything. Deadlines come off
	// because a player may idle for hours, and keepalives take over the job of
	// noticing a peer that disappeared.
	for _, c := range []*net.TCPConn{client, backend} {
		_ = c.SetDeadline(time.Time{})
		_ = c.SetKeepAlive(true)
		_ = c.SetKeepAlivePeriod(keepAlivePeriod)
	}

	toBackend, toClient = splice(client, backend)
	// The handshake and login bytes were relayed too, and a player's traffic
	// accounting should not omit them.
	toBackend += int64(len(opening))
	route.Counters.Bytes(toBackend, toClient)
}

// openingBytes assembles what the backend must see first: a PROXY header if
// the route emits one, then everything already read from the client.
func (s *TCPServer) openingBytes(route *Route, h *mc.Handshake, r *packetReader, remote netip.AddrPort, backend *net.TCPConn) []byte {
	var out []byte

	if route.Cfg().ProxyProtocol.Enabled() {
		// The destination is the backend's own address, which is what a
		// backend comparing against its listening socket expects to see.
		local, _ := addrPortOf(backend.RemoteAddr())
		out = proxyproto.Append(out, remote, local, proxyproto.TransportStream)
	}

	buffered := r.all()
	if route.Cfg().RewriteHost == "" {
		// The default path forwards the client's own bytes untouched. That is
		// what keeps Velocity virtual hosts, Forge's FML markers and Geyser's
		// forward-hostname working: they all read the address field the client
		// sent, and any rewrite here would change what they see.
		return append(out, buffered...)
	}

	rebuilt := mc.BuildHandshake(h.Protocol, route.Cfg().RewriteHost, h.ServerPort, h.NextState)
	out = append(out, rebuilt...)
	return append(out, buffered[len(h.Raw):]...)
}

// splice copies in both directions until either side closes, returning the
// byte counts.
//
// On Linux io.Copy between two TCP connections is serviced by splice(2), so
// once a player is relayed their traffic never enters user space: the proxy
// costs two file descriptors and a goroutine, not a copy per packet.
func splice(client, backend *net.TCPConn) (toBackend, toClient int64) {
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		toBackend, _ = io.Copy(backend, client)
		// Half-close rather than close: the backend may still have data to
		// flush, and closing outright would truncate a disconnect message.
		_ = backend.CloseWrite()
	}()

	toClient, _ = io.Copy(client, backend)
	_ = client.CloseWrite()

	wg.Wait()
	return toBackend, toClient
}

// drop records a refused connection.
func (s *TCPServer) drop(route *Route, client netip.Addr, host string, reason stats.DropReason) {
	if reason == stats.ReasonNone {
		return
	}
	route.Counters.Drop(reason)
	s.collector.Submit(stats.Event{
		Kind: stats.KindDrop, Route: route.Name, Proto: "tcp",
		Edition: stats.EditionJava, Client: client, Host: host, Reason: reason,
	})
}

// reasonForReadError classifies why the pre-relay conversation failed.
func reasonForReadError(err error) stats.DropReason {
	switch {
	case errors.Is(err, mc.ErrMalformed), errors.Is(err, ErrTooLarge):
		return stats.ReasonMalformed
	case errors.Is(err, io.EOF), errors.Is(err, net.ErrClosed):
		// The peer hung up before saying anything. A scanner, or a network
		// that dropped the connection; either way not a refusal by us.
		return stats.ReasonNone
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return stats.ReasonHandshakeTimeout
	}
	return stats.ReasonNone
}

// addrPortOf converts a net.Addr to a netip.AddrPort.
func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.AddrPort(), v.IP != nil
	case *net.UDPAddr:
		return v.AddrPort(), v.IP != nil
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap, err == nil
}

// formatUUID renders a raw 128-bit UUID in its canonical hyphenated form.
func formatUUID(u [16]byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, b := range u {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hex[b>>4], hex[b&0x0F])
	}
	return string(out)
}
