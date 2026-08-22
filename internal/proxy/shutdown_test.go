package proxy

import (
	"net"
	"testing"
	"time"
)

// TestShutdownDoesNotHangOnLivePlayers pins the bound on stopping the proxy.
//
// A relayed session sits in io.Copy until one side closes, and nothing used to
// interrupt it: Close closed the listener and then waited for every handler,
// so with players connected it blocked until they happened to leave. In
// practice that meant systemd waited out TimeoutStopSec and sent SIGKILL —
// which loses the pending session-end events and any unflushed history, and
// makes an ordinary "systemctl restart" take a minute and a half.
//
// Stopping cannot be made invisible to players; a proxy that is going away
// takes their connection with it. What it can do is take a bounded, known
// amount of time and end cleanly, which is what this asserts.
func TestShutdownDoesNotHangOnLivePlayers(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	conns := make([]net.Conn, 0, 3)
	for i := 0; i < 3; i++ {
		conns = append(conns, login(t, h.addr, "play.example.com", "Player", 763))
	}
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})

	waitFor(t, func() bool { return len(h.collector.Online()) == 3 },
		"the players never came online, so the test would not exercise a live relay")

	var srv *TCPServer
	for _, s := range h.tcp {
		srv = s
	}
	if srv == nil {
		t.Fatal("no TCP server in the harness")
	}

	// Generous next to the 5s default grace, so this fails on "blocks
	// forever" rather than on a slow machine.
	const limit = 20 * time.Second

	started := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Close()
	}()

	select {
	case <-done:
		t.Logf("Close returned in %v with 3 players connected", time.Since(started))
	case <-time.After(limit):
		t.Fatalf("Close still had not returned after %v with players connected; "+
			"shutdown hangs until the service manager kills the process", limit)
	}

	// Closing the client side has to release io.Copy so each handler runs its
	// deferred session-end. A SIGKILL cannot do that, which is why the old
	// behaviour lost the last sessions from history and left them showing as
	// online in the panel's final snapshot.
	waitFor(t, func() bool { return len(h.collector.Online()) == 0 },
		"players were still listed as online after shutdown, so their session-end events were never recorded")

	if open := srv.primary.Counters.Snapshot().Open; open != 0 {
		t.Errorf("open connections = %d after shutdown, want 0", open)
	}
}
