package proxy

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// harness is a running proxy plus the collector behind it.
type harness struct {
	// addr is the first listener's bound address, which is what single-route
	// tests want.
	addr      string
	tcp       map[string]*TCPServer
	udp       map[string]*UDPServer
	groups    []*Group
	collector *stats.Collector
}

// startProxy brings up every listener a config declares, waits for the health
// checks to settle, and tears it all down at test end.
//
// The document's BACKEND placeholder is replaced with backend, and ports are
// expected to be 0 so tests never collide on a fixed port.
func startProxy(t *testing.T, doc string, backend string) *harness {
	t.Helper()

	cfg, err := config.Parse([]byte(strings.ReplaceAll(doc, "BACKEND", backend)))
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	collector := stats.NewCollector(100)
	log := slog.New(slog.DiscardHandler)

	groups, _, err := GroupRoutes(cfg, collector, log)
	if err != nil {
		t.Fatalf("GroupRoutes: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go collector.Run(ctx)

	h := &harness{
		tcp:       map[string]*TCPServer{},
		udp:       map[string]*UDPServer{},
		groups:    groups,
		collector: collector,
	}

	for _, g := range groups {
		switch g.Proto {
		case config.ProtoTCP:
			srv := NewTCPServer(g.Listen, g.Routes, collector, log)
			if err := srv.Listen(ctx); err != nil {
				cancel()
				t.Fatalf("listen tcp %s: %v", g.Listen, err)
			}
			go func() { _ = srv.Serve(ctx) }()
			h.tcp[g.Routes[0].Name] = srv
			if h.addr == "" {
				h.addr = srv.Addr().String()
			}
		case config.ProtoUDP:
			srv := NewUDPServer(g.Listen, g.Routes[0], collector, log)
			if err := srv.Listen(ctx); err != nil {
				cancel()
				t.Fatalf("listen udp %s: %v", g.Listen, err)
			}
			go func() { _ = srv.Serve(ctx) }()
			h.udp[g.Routes[0].Name] = srv
			if h.addr == "" {
				h.addr = srv.Addr().String()
			}
		}
		for _, r := range g.Routes {
			go r.Health.Run(ctx)
		}
	}

	t.Cleanup(func() {
		cancel()
		for _, srv := range h.tcp {
			_ = srv.Close()
		}
		for _, srv := range h.udp {
			_ = srv.Close()
		}
	})

	h.waitForHealth(t, true)
	return h
}

// waitForHealth blocks until every route agrees with want.
func (h *harness) waitForHealth(t *testing.T, want bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		all := true
		for _, g := range h.groups {
			for _, r := range g.Routes {
				if r.Health.Up() != want {
					all = false
				}
			}
		}
		if all {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("backend health never became %v", want)
}

// route finds a runtime route by name.
func (h *harness) route(name string) *Route {
	for _, g := range h.groups {
		for _, r := range g.Routes {
			if r.Name == name {
				return r
			}
		}
	}
	return nil
}

// udpAddr returns the bound address of a named UDP listener.
func (h *harness) udpAddr(name string) string {
	srv, ok := h.udp[name]
	if !ok {
		return ""
	}
	return srv.Addr().String()
}

// waitFor polls cond until it holds or the test times out.
func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(msg)
}
