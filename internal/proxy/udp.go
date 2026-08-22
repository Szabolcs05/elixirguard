package proxy

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
	"github.com/Szabolcs05/elixirguard/internal/raknet"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// maxDatagram bounds a relayed datagram.
//
// Both protocols this carries stay well inside a 1500-byte path MTU — RakNet
// negotiates below it and voice packets are a fraction of it — so this is
// generous headroom rather than a real limit. It matters that it is generous:
// a datagram longer than the buffer would be silently truncated, and a
// truncated game packet is a corruption bug that would surface as random
// disconnects.
const maxDatagram = 4096

// Bounds on how often idle sessions are collected.
const (
	// maxSweepInterval keeps the sweeper cheap on a route with a long timeout.
	maxSweepInterval = 10 * time.Second
	// minSweepInterval stops a very short timeout from spinning the sweeper.
	minSweepInterval = 250 * time.Millisecond
)

// sweepInterval picks a tick that actually honours the configured timeout.
//
// A fixed interval would let sessions outlive their timeout by however long
// the tick is — a route configured to reclaim after one second would hold
// sockets for ten. Halving the timeout bounds the overshoot to the timeout
// itself.
func sweepInterval(idle time.Duration) time.Duration {
	return min(max(idle/2, minSweepInterval), maxSweepInterval)
}

// UDPServer relays datagrams for one route.
//
// Unlike TCP there is no hostname to route on, so a UDP listener serves
// exactly one route — config validation enforces that.
type UDPServer struct {
	addr      string
	route     *Route
	collector *stats.Collector
	log       *slog.Logger

	conn *net.UDPConn
	port int

	mu       sync.RWMutex
	sessions map[netip.AddrPort]*udpSession
	closed   bool

	wg sync.WaitGroup
}

// udpSession is one client's association with the backend.
//
// UDP has no connection to observe, so a session is the proxy's own invention:
// it exists from the first acceptable datagram until the idle timeout, and it
// owns the ephemeral socket that gives the backend a stable return path.
type udpSession struct {
	client netip.AddrPort
	up     *net.UDPConn

	// lastSeen is unix nanoseconds, read by the sweeper without a lock.
	lastSeen atomic.Int64
	headed   atomic.Bool // a PROXY header has been sent at least once

	bytesIn  atomic.Int64
	bytesOut atomic.Int64

	id      uint64
	started time.Time
	release func()
	once    sync.Once
}

func (s *udpSession) touch() { s.lastSeen.Store(time.Now().UnixNano()) }

func (s *udpSession) idleFor(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, s.lastSeen.Load()))
}

// NewUDPServer builds a server for a single UDP route.
func NewUDPServer(addr string, route *Route, collector *stats.Collector, log *slog.Logger) *UDPServer {
	return &UDPServer{
		addr:      addr,
		route:     route,
		collector: collector,
		log:       log.With("listener", addr, "proto", "udp", "route", route.Name),
		sessions:  map[netip.AddrPort]*udpSession{},
	}
}

// Listen binds the address.
func (s *UDPServer) Listen(ctx context.Context) error {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", s.addr)
	if err != nil {
		return err
	}
	s.conn = pc.(*net.UDPConn)
	if ap, ok := addrPortOf(s.conn.LocalAddr()); ok {
		s.port = int(ap.Port())
	}
	return nil
}

// Serve relays datagrams until ctx is cancelled.
func (s *UDPServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.sweep(ctx)
	}()

	buf := make([]byte, maxDatagram)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || s.isClosed() {
				s.wg.Wait()
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			s.log.Error("udp read failed", "error", err)
			continue
		}
		s.dispatch(buf[:n], from)
	}
}

// Close stops the listener and tears down every session.
func (s *UDPServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessions := make([]*udpSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.sessions = map[netip.AddrPort]*udpSession{}
	s.mu.Unlock()

	for _, sess := range sessions {
		s.finish(sess)
	}
	if s.conn != nil {
		_ = s.conn.Close()
	}
	s.wg.Wait()
	return nil
}

// Addr reports the bound address.
func (s *UDPServer) Addr() net.Addr {
	if s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

func (s *UDPServer) isClosed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closed
}

// dispatch routes one inbound datagram.
func (s *UDPServer) dispatch(pkt []byte, from netip.AddrPort) {
	s.mu.RLock()
	sess, known := s.sessions[from]
	s.mu.RUnlock()

	if known {
		sess.touch()
		s.forward(sess, pkt)
		return
	}

	client := from.Addr().Unmap()
	if reason := s.route.Guard.Listed(client); reason != stats.ReasonNone {
		s.drop(client, reason)
		return
	}

	if s.route.Cfg().RakNet {
		switch raknet.ClassifyOpening(pkt) {
		case raknet.OpeningPing:
			if s.route.Cfg().Status.Mode == config.StatusCache {
				s.answerPing(pkt, from)
				return
			}
		case raknet.OpeningConnect:
			// Fall through and open a session.
		default:
			// Nothing that cannot begin a Bedrock conversation gets state
			// allocated for it. This one check discards essentially all
			// generic UDP flood traffic at the cost of a byte comparison.
			s.drop(client, stats.ReasonRakNetInvalid)
			return
		}
	}

	sess = s.open(from, pkt)
	if sess == nil {
		return
	}
	s.forward(sess, pkt)
}

// answerPing replies to an unconnected ping from the proxy itself.
func (s *UDPServer) answerPing(pkt []byte, from netip.AddrPort) {
	client := from.Addr().Unmap()

	// A pong is several times the size of the ping that triggers it, so an
	// unbounded responder is a usable amplification reflector aimed at whoever
	// an attacker spoofs as the source.
	if !s.route.Pong.Allow(client) {
		s.drop(client, stats.ReasonRateLimited)
		return
	}

	ping, ok := raknet.ParsePing(pkt)
	if !ok {
		s.drop(client, stats.ReasonRakNetInvalid)
		return
	}

	info, guid := s.route.Health.BedrockInfo(s.port)
	s.route.Counters.Ping()
	// No protocol or version is recorded here. An unconnected ping carries
	// nothing about the client that sent it, and the only version in reach is
	// the one the *server* advertises — filing that under client versions
	// would invent a statistic rather than measure one.
	s.collector.Submit(stats.Event{
		Kind: stats.KindStatus, Route: s.route.Name, Proto: "udp",
		Edition: stats.EditionBedrock, Client: client,
	})

	// The echoed timestamp is what makes the client accept the reply; a pong
	// carrying anything else is discarded and the server looks unreachable.
	_, _ = s.conn.WriteToUDPAddrPort(raknet.BuildPong(ping.Time, guid, info.String()), from)
}

// open creates a session and starts its return path.
func (s *UDPServer) open(from netip.AddrPort, opening []byte) *udpSession {
	client := from.Addr().Unmap()

	release, reason := s.route.Guard.Acquire(client)
	if release == nil {
		s.drop(client, reason)
		return nil
	}

	// Session arrival rate, per source and per network block. A Bedrock client
	// that retries from a fresh source port each time looks like a new session
	// every attempt, so the rate matters here as much as the concurrency cap.
	if !s.route.ConnRate.Allow(client) {
		release()
		s.drop(client, stats.ReasonConnRateIP)
		return nil
	}
	if !s.route.PrefixRate.Allow(client) {
		release()
		s.drop(client, stats.ReasonConnRatePrefix)
		return nil
	}

	// Opening a session opens a socket to the origin, so it answers to the
	// backend dial budget exactly as a relayed TCP login does.
	if !s.route.DialRate.Allow() {
		release()
		s.drop(client, stats.ReasonBackendDialRate)
		return nil
	}

	up, err := net.Dial("udp", s.route.Cfg().Backend)
	if err != nil {
		release()
		s.route.Counters.Drop(stats.ReasonDialFailed)
		s.log.Warn("backend dial failed", "backend", s.route.Cfg().Backend, "error", err)
		return nil
	}

	sess := &udpSession{
		client:  from,
		up:      up.(*net.UDPConn),
		id:      s.collector.NextSession(),
		started: time.Now(),
		release: release,
	}
	sess.touch()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = sess.up.Close()
		release()
		return nil
	}
	if existing, raced := s.sessions[from]; raced {
		// Another datagram from the same source opened a session first.
		s.mu.Unlock()
		_ = sess.up.Close()
		release()
		return existing
	}
	s.sessions[from] = sess
	s.mu.Unlock()

	s.route.Counters.Open()
	// Counted alongside the event, exactly as the TCP path does. Without this
	// logins_total stayed at zero for every UDP route however many Bedrock
	// players joined, which reads as "nobody got in" — the opposite of what a
	// silent counter should imply while someone is debugging with it.
	s.route.Counters.Login()
	s.collector.Submit(s.openEvent(sess, client, opening))

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.returnPath(sess)
	}()
	return sess
}

// openEvent describes a new session for the statistics pipeline.
func (s *UDPServer) openEvent(sess *udpSession, client netip.Addr, opening []byte) stats.Event {
	ev := stats.Event{
		Kind: stats.KindLogin, Route: s.route.Name, Proto: "udp",
		Client: client, Session: sess.id,
	}
	if !s.route.Cfg().RakNet {
		// A plain relay — voice chat, say. There is no protocol here to read a
		// version out of, and the person on the far end is already counted as
		// a player on whichever route they are playing on.
		ev.Edition = stats.EditionOther
		return ev
	}

	ev.Edition = stats.EditionBedrock
	if v, ok := raknet.ConnectProtocol(opening); ok {
		// RakNet's own version number, not Minecraft's. Labelled for exactly
		// what it is, because the client's game version is not present
		// anywhere in the unconnected handshake.
		ev.Protocol = int32(v)
		ev.Version = "RakNet v" + strconv.Itoa(int(v))
	}
	return ev
}

// forward sends a client datagram upstream, prepending a PROXY header when the
// route asks for one.
func (s *UDPServer) forward(sess *udpSession, pkt []byte) {
	out := pkt

	if mode := s.route.Cfg().ProxyProtocol; mode.Enabled() {
		// "every" repeats the header on each datagram, which is what Geyser's
		// decoder expects; "first" sends it once, for a backend that reads the
		// header when it opens a session and treats it as sticky. Which one a
		// given build wants is not settled by the PROXY specification — it says
		// nothing about datagram transports — so it stays configurable rather
		// than guessed.
		if mode.EveryDatagram() || sess.headed.CompareAndSwap(false, true) {
			buf := make([]byte, 0, proxyproto.HeaderLen+52+len(pkt))
			backend, _ := addrPortOf(sess.up.RemoteAddr())
			buf = proxyproto.Append(buf, sess.client, backend, proxyproto.TransportDgram)

			payload := pkt
			if s.route.Cfg().RakNet {
				// An Open Connection Request 1 measures the path MTU by its
				// own length. Prepending a header without giving the padding
				// back makes the backend answer with an MTU larger than the
				// client asked for, which RakNet rejects — pings work, the
				// handshake dies.
				payload = raknet.TrimRequest1Padding(payload, len(buf))
			}
			out = append(buf, payload...)
		}
	}

	n, err := sess.up.Write(out)
	if err != nil {
		return
	}
	sess.bytesIn.Add(int64(n))
	s.route.Counters.Bytes(int64(n), 0)
}

// returnPath relays the backend's replies until the session ends.
func (s *UDPServer) returnPath(sess *udpSession) {
	buf := make([]byte, maxDatagram)
	for {
		n, err := sess.up.Read(buf)
		if err != nil {
			s.evict(sess)
			return
		}
		sess.touch()

		if _, err := s.conn.WriteToUDPAddrPort(buf[:n], sess.client); err != nil {
			s.evict(sess)
			return
		}
		sess.bytesOut.Add(int64(n))
		s.route.Counters.Bytes(0, int64(n))
	}
}

// sweep evicts sessions that have gone quiet.
func (s *UDPServer) sweep(ctx context.Context) {
	idle := s.route.Cfg().Limits.IdleTimeout.Or(60 * time.Second)

	t := time.NewTicker(sweepInterval(idle))
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.mu.Lock()
			var stale []*udpSession
			for key, sess := range s.sessions {
				if sess.idleFor(now) > idle {
					stale = append(stale, sess)
					delete(s.sessions, key)
				}
			}
			s.mu.Unlock()

			for _, sess := range stale {
				s.finish(sess)
			}
		}
	}
}

// evict removes a session from the table and tears it down.
func (s *UDPServer) evict(sess *udpSession) {
	s.mu.Lock()
	if current, ok := s.sessions[sess.client]; ok && current == sess {
		delete(s.sessions, sess.client)
	}
	s.mu.Unlock()
	s.finish(sess)
}

// finish releases a session's resources exactly once.
func (s *UDPServer) finish(sess *udpSession) {
	sess.once.Do(func() {
		_ = sess.up.Close()
		sess.release()
		s.route.Counters.Close()

		s.collector.Submit(stats.Event{
			Kind: stats.KindSessionEnd, Route: s.route.Name, Proto: "udp",
			Edition: editionFor(s.route), Client: sess.client.Addr().Unmap(),
			Session: sess.id, BytesIn: sess.bytesIn.Load(), BytesOut: sess.bytesOut.Load(),
			Duration: time.Since(sess.started),
		})
	})
}

// Sessions reports how many sessions are live, for tests and the panel.
func (s *UDPServer) Sessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// drop records a refused datagram.
func (s *UDPServer) drop(client netip.Addr, reason stats.DropReason) {
	s.route.Counters.Drop(reason)
	s.collector.Submit(stats.Event{
		Kind: stats.KindDrop, Route: s.route.Name, Proto: "udp",
		Edition: editionFor(s.route), Client: client, Reason: reason,
	})
}

func editionFor(r *Route) string {
	if r.Cfg().RakNet {
		return stats.EditionBedrock
	}
	return stats.EditionOther
}
