package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/reputation"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// Server owns every listener the configuration declares.
type Server struct {
	log       *slog.Logger
	Collector *stats.Collector

	mu     sync.RWMutex
	cfg    *config.Config
	groups []*Group
	// failed holds routes that could not start, so the panel can show them
	// instead of leaving an operator wondering where a route went.
	failed []RouteFailure
	tcp    map[string]*TCPServer
	udp    map[string]*UDPServer

	started bool
	wg      sync.WaitGroup
}

// ErrRestartRequired means a reload asked for a change no running proxy can
// make in place: binding a different port, or adding or removing a listener —
// which is what enabling or disabling a route does.
//
// Everything else in the same edit is applied regardless, so this is a report
// that part of a change is pending, not that the change was rejected.
var ErrRestartRequired = errors.New("this change needs a restart")

// New builds the listeners a configuration describes, without binding them.
func New(cfg *config.Config, collector *stats.Collector, log *slog.Logger) (*Server, error) {
	groups, failed, err := GroupRoutes(cfg, collector, log)
	if err != nil {
		return nil, err
	}

	s := &Server{
		log:       log,
		Collector: collector,
		cfg:       cfg,
		groups:    groups,
		failed:    failed,
		tcp:       map[string]*TCPServer{},
		udp:       map[string]*UDPServer{},
	}

	for _, g := range groups {
		switch g.Proto {
		case config.ProtoTCP:
			tcp := NewTCPServer(g.Listen, g.Routes, collector, log)
			tcp.SetShutdownGrace(cfg.ShutdownGrace.D())
			s.tcp[g.Key()] = tcp
		case config.ProtoUDP:
			// Config validation guarantees a UDP listener has exactly one
			// route, since a datagram carries no hostname to choose between them.
			s.udp[g.Key()] = NewUDPServer(g.Listen, g.Routes[0], collector, log)
		}
	}
	return s, nil
}

// Start binds every listener and begins serving.
//
// Binding happens up front and synchronously so that a port already in use is
// reported as a startup failure, rather than as a listener that silently never
// came up.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return errors.New("proxy: already started")
	}

	bound := make([]func() error, 0, len(s.tcp)+len(s.udp))
	unbind := func() {
		for _, close := range bound {
			_ = close()
		}
	}

	for key, srv := range s.tcp {
		if err := srv.Listen(ctx); err != nil {
			unbind()
			return fmt.Errorf("listen %s: %w", key, err)
		}
		bound = append(bound, srv.Close)
	}
	for key, srv := range s.udp {
		if err := srv.Listen(ctx); err != nil {
			unbind()
			return fmt.Errorf("listen %s: %w", key, err)
		}
		bound = append(bound, srv.Close)
	}

	for _, srv := range s.tcp {
		s.serve(ctx, srv.Serve)
		s.log.Info("listening", "addr", srv.Addr().String(), "proto", "tcp")
	}
	for _, srv := range s.udp {
		s.serve(ctx, srv.Serve)
		s.log.Info("listening", "addr", srv.Addr().String(), "proto", "udp")
	}

	// Health checkers and mitigation controllers read their settings live, so
	// a reload never has to restart them; they run for the lifetime of the
	// server.
	for _, g := range s.groups {
		for _, r := range g.Routes {
			route := r
			s.wg.Add(2)
			go func() {
				defer s.wg.Done()
				route.Health.Run(ctx)
			}()
			go func() {
				defer s.wg.Done()
				route.Mitigation.Run(ctx)
			}()
		}
	}

	s.started = true
	return nil
}

func (s *Server) serve(ctx context.Context, fn func(context.Context) error) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := fn(ctx); err != nil {
			s.log.Error("listener stopped", "error", err)
		}
	}()
}

// Reload applies a new configuration to the running proxy.
//
// Settings that the data plane reads per connection — MOTD, offline banner,
// limits, access lists, hostnames, backend address — take effect immediately
// and leave current players untouched. Anything that would require rebinding a
// socket returns ErrRestartRequired and changes nothing, so a bad reload can
// never leave the proxy half-configured.
func (s *Server) Reload(cfg *config.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Active(), not Routes: a disabled route binds nothing, so it is not part
	// of the listener set this compares against. Iterating every route counted
	// the disabled ones too, which made the totals disagree for any file that
	// had one — and every reload then reported "restart required" for changes
	// as small as a kick message, telling an operator to disconnect their
	// players for nothing.
	incoming := map[string]map[string]*config.Route{}
	for _, rc := range cfg.Active() {
		key := rc.Proto + "/" + rc.Listen
		if incoming[key] == nil {
			incoming[key] = map[string]*config.Route{}
		}
		incoming[key][rc.Name] = rc
	}

	// Verify the whole change is applicable before applying any of it.
	if len(incoming) != len(s.groups) {
		return fmt.Errorf("%w: the set of listeners changed", ErrRestartRequired)
	}
	for _, g := range s.groups {
		routes, ok := incoming[g.Key()]
		if !ok {
			return fmt.Errorf("%w: listener %s was removed", ErrRestartRequired, g.Key())
		}
		if len(routes) != len(g.Routes) {
			return fmt.Errorf("%w: the routes on listener %s changed", ErrRestartRequired, g.Key())
		}
		for _, r := range g.Routes {
			if _, ok := routes[r.Name]; !ok {
				return fmt.Errorf("%w: route %q was removed or renamed", ErrRestartRequired, r.Name)
			}
		}
	}

	for _, g := range s.groups {
		for _, r := range g.Routes {
			if err := r.Apply(incoming[g.Key()][r.Name]); err != nil {
				return err
			}
		}
	}

	s.cfg = cfg
	s.log.Info("configuration reloaded", "routes", len(cfg.Routes))
	return nil
}

// Close stops every listener and waits for in-flight work.
func (s *Server) Close() error {
	s.mu.Lock()
	servers := make([]func() error, 0, len(s.tcp)+len(s.udp))
	for _, srv := range s.tcp {
		servers = append(servers, srv.Close)
	}
	for _, srv := range s.udp {
		servers = append(servers, srv.Close)
	}
	s.started = false
	s.mu.Unlock()

	var firstErr error
	for _, close := range servers {
		if err := close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	s.wg.Wait()
	return firstErr
}

// SetReputation attaches the shared history of which addresses have played
// here, and the policy for what counts as enough.
//
// Called once before Start. The data plane reads these without
// synchronisation, which is safe only because they never change afterwards.
func (s *Server) SetReputation(store *reputation.Store, policy reputation.Policy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.groups {
		for _, r := range g.Routes {
			r.Reputation = store
			r.Policy = policy
		}
	}
}

// Config returns the configuration currently in force.
func (s *Server) Config() *config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Routes lists every runtime route, in config order.
func (s *Server) Routes() []*Route {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []*Route
	for _, g := range s.groups {
		out = append(out, g.Routes...)
	}
	return out
}

// RouteStatus is the panel's view of one route.
type RouteStatus struct {
	Name          string   `json:"name"`
	Proto         string   `json:"proto"`
	Listen        string   `json:"listen"`
	Backend       string   `json:"backend"`
	Hostnames     []string `json:"hostnames,omitempty"`
	ProxyProtocol string   `json:"proxy_protocol"`
	RakNet        bool     `json:"raknet"`
	StatusMode    string   `json:"status_mode"`
	// Mitigation is the level this route has escalated to, and the login rate
	// that decided it.
	Mitigation     int                   `json:"mitigation"`
	MitigationRate int                   `json:"mitigation_rate"`
	Health         HealthSnapshot        `json:"health"`
	Counters       stats.CounterSnapshot `json:"counters"`
}

// Status assembles the per-route view the panel renders.
func (s *Server) Status() []RouteStatus {
	routes := s.Routes()

	out := make([]RouteStatus, 0, len(routes))
	for _, r := range routes {
		cfg := r.Cfg()
		out = append(out, RouteStatus{
			Name:           r.Name,
			Proto:          cfg.Proto,
			Listen:         cfg.Listen,
			Backend:        cfg.Backend,
			Hostnames:      cfg.Hostnames,
			ProxyProtocol:  cfg.ProxyProtocol.Mode,
			RakNet:         cfg.RakNet,
			StatusMode:     cfg.Status.Mode,
			Mitigation:     r.Mitigation.Level(),
			MitigationRate: r.Mitigation.Rate(),
			Health:         r.Health.Snapshot(),
			Counters:       r.Counters.Snapshot(),
		})
	}
	return out
}

// Failed lists routes that were configured but could not be started.
func (s *Server) Failed() []RouteFailure {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]RouteFailure(nil), s.failed...)
}

// Sessions reports the live UDP session count across every UDP listener.
func (s *Server) Sessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var n int
	for _, srv := range s.udp {
		n += srv.Sessions()
	}
	return n
}
