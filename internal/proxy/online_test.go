package proxy

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/mc"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// TestFailedBackendLeavesNoPhantomPlayer guards the bug that listed the same
// player in the panel twice.
//
// The login used to be announced before the backend was dialled, while the
// matching session-end event was submitted only on the success path. Each of
// the early returns in relay — dial refused, wrong connection type, opening
// write failed — therefore left a player listed as online forever, even though
// the connection counter correctly returned to zero. The panel showed the
// online list, so it showed the wrong number.
//
// Reaching that path takes some care: the health check has to report the
// backend as up while the dial actually fails, or serveLogin refuses the
// player earlier and the leak is never exercised. That is exactly why the
// first version of this test passed against the broken code.
func TestFailedBackendLeavesNoPhantomPlayer(t *testing.T) {
	collector := stats.NewCollector(50)
	log := slog.New(slog.DiscardHandler)

	// A backend address with nothing behind it, so every dial is refused.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	doc := `
routes:
  - name: java
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "` + deadAddr + `"
    proxy_protocol: true
    status: {mode: cache, refresh: 1h, timeout: 1s}
`
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	groups, _, err := GroupRoutes(cfg, collector, log)
	if err != nil {
		t.Fatal(err)
	}
	route := groups[0].Routes[0]

	// Force the health check to report up. Without this the login is refused
	// before the dial and the leaking path is never reached.
	route.Health = NewHealth("java", cfg.Routes[0].Status, alwaysUp{}, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go collector.Run(ctx)
	route.Health.probeOnce(ctx)

	if !route.Health.Up() {
		t.Fatal("the stubbed health check did not report up; the test would not reach the dial")
	}

	srv := NewTCPServer(groups[0].Listen, groups[0].Routes, collector, log)
	if err := srv.Listen(ctx); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	addr := srv.Addr().String()
	for i := 0; i < 5; i++ {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		opening := append(
			mc.BuildHandshake(763, "play.example.com", 25565, mc.StateLogin),
			mc.NewPacket(0x00).String("Phantom").Frame()...)
		if _, err := conn.Write(opening); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, 256)
		_, _ = conn.Read(buf) // the disconnect packet, then EOF
		_ = conn.Close()
	}

	// Every attempt failed at the dial, so nobody should be listed as online.
	waitFor(t, func() bool {
		return route.Counters.Snapshot().Drops["dial_failed"] >= 5
	}, "the dial failures were never recorded")

	if online := collector.Online(); len(online) != 0 {
		t.Errorf("%d player(s) listed as online after %d failed connections: %+v",
			len(online), 5, online)
	}

	// logins_total answers to the same rule as the online list: a player the
	// backend never accepted did not log in. It used to be incremented on the
	// attempt, which made the metric disagree with the panel beside it.
	if logins := route.Counters.Snapshot().Logins; logins != 0 {
		t.Errorf("logins_total = %d after %d connections that never reached the backend, want 0",
			logins, 5)
	}

	// And the two numbers the panel derives from must agree, once the handlers
	// have finished unwinding.
	//
	// Waited on rather than read outright: the drop counter is incremented
	// inside relay, while the open count is decremented by a deferred call
	// that runs after handle returns. Between those two points the counters
	// legitimately disagree, so reading the moment the drops appear catches a
	// connection mid-teardown and fails on a state that resolves itself
	// microseconds later.
	waitFor(t, func() bool {
		return route.Counters.Snapshot().Open == int64(len(collector.Online()))
	}, "the open connection count never settled to match the online list")
}

// TestOnlineListEmptiesWhenPlayersLeave covers the ordinary path: the pairing
// must hold when everything works too.
func TestOnlineListEmptiesWhenPlayersLeave(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	conns := make([]net.Conn, 0, 3)
	for i := 0; i < 3; i++ {
		conns = append(conns, login(t, h.addr, "play.example.com", "Player", 763))
	}
	waitFor(t, func() bool { return len(h.collector.Online()) == 3 },
		"not every player appeared online")

	for _, c := range conns {
		_ = c.Close()
	}
	waitFor(t, func() bool { return len(h.collector.Online()) == 0 },
		"players stayed listed as online after disconnecting")

	if open := h.route("java").Counters.Snapshot().Open; open != 0 {
		t.Errorf("open connections = %d after everyone left, want 0", open)
	}
}

// TestBackendResetIsDistinctFromDialFailure covers an origin that accepts the
// connection and then hangs up on the opening bytes — the shape of a backend
// with PROXY protocol disabled, or one whose connection throttle is rejecting
// the proxy.
//
// That used to be recorded as "dial_failed", with no log line, no event and no
// message to the player, which made a misconfigured origin indistinguishable
// from an unreachable one. Both halves are asserted here: the reason must be
// backend_reset and not dial_failed, and the player must be told.
//
// The backend resets with SO_LINGER 0 so the peer sees RST rather than FIN; a
// write to a socket that has merely received FIN still succeeds. Several
// attempts are made because that RST racing the proxy's write is a race by
// nature — on loopback it is won consistently, but not by construction.
func TestBackendResetIsDistinctFromDialFailure(t *testing.T) {
	collector := stats.NewCollector(50)
	log := slog.New(slog.DiscardHandler)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Linger 0 turns the close into an RST, which is what makes the
			// proxy's next write fail rather than silently buffer.
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
		}
	}()

	doc := `
routes:
  - name: java
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "` + ln.Addr().String() + `"
    proxy_protocol: true
    status: {mode: cache, refresh: 1h, timeout: 1s}
`
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	groups, _, err := GroupRoutes(cfg, collector, log)
	if err != nil {
		t.Fatal(err)
	}
	route := groups[0].Routes[0]

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go collector.Run(ctx)

	// The real prober would call this backend down, and the login would be
	// refused before ever reaching the relay.
	route.Health = NewHealth("java", cfg.Routes[0].Status, alwaysUp{}, log)
	route.Health.probeOnce(ctx)
	if !route.Health.Up() {
		t.Fatal("the stubbed health check did not report up; the test would not reach the relay")
	}

	srv := NewTCPServer(groups[0].Listen, groups[0].Routes, collector, log)
	if err := srv.Listen(ctx); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	told := 0
	for i := 0; i < 20; i++ {
		conn, err := net.DialTimeout("tcp", srv.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		opening := append(
			mc.BuildHandshake(763, "play.example.com", 25565, mc.StateLogin),
			mc.NewPacket(0x00).String("Resetty").Frame()...)
		if _, err := conn.Write(opening); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, 256)
		if n, _ := conn.Read(buf); n > 0 {
			told++
		}
		_ = conn.Close()
	}

	waitFor(t, func() bool {
		return route.Counters.Snapshot().Drops["backend_reset"] > 0
	}, "a backend that accepts then resets was never recorded as backend_reset")

	// Only that backend_reset happens at all is asserted, because that is the
	// whole regression: before the fix this path incremented dial_failed and
	// backend_reset was never reached, so a non-zero count here can only come
	// from the reset being recognised.
	//
	// dial_failed is deliberately not required to be zero. A backend that is
	// RST-ing every connection also causes some of these attempts to fail at
	// connect rather than at the write, which is a real dial failure and
	// correctly counted as one. Insisting otherwise made this fail on Linux
	// while passing thirty runs on Windows.
	drops := route.Counters.Snapshot().Drops
	if drops["backend_reset"] == 0 {
		t.Errorf("no attempt was recorded as backend_reset; drops were %v", drops)
	}
	if told == 0 {
		t.Error("no attempt received a disconnect packet; a player whose backend reset the " +
			"connection was dropped with no explanation")
	}
	// An attempt whose write lands before the RST does start a real session,
	// which then ends immediately. That end travels through the collector, so
	// the list has to be waited on rather than read the instant the loop ends.
	waitFor(t, func() bool { return len(collector.Online()) == 0 },
		"a player was left listed as online after the backend reset the connection")
}
