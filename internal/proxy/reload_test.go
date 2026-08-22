package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// startServer brings up a full Server, the way the daemon does.
func startServer(t *testing.T, doc, backend string) (*Server, string) {
	t.Helper()

	cfg, err := config.Parse([]byte(strings.ReplaceAll(doc, "BACKEND", backend)))
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	collector := stats.NewCollector(100)
	srv, err := New(cfg, collector, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go collector.Run(ctx)
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})

	addr := srv.tcp["tcp/127.0.0.1:0"].Addr().String()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Routes()[0].Health.Up() {
			return srv, addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("backend never became healthy")
	return nil, ""
}

// reparse builds a config from a document, applying the same substitutions.
func reparse(t *testing.T, doc, backend string) *config.Config {
	t.Helper()

	cfg, err := config.Parse([]byte(strings.ReplaceAll(doc, "BACKEND", backend)))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return cfg
}

func TestReloadChangesOfflineBannerWithoutDroppingPlayers(t *testing.T) {
	// The reason live reload exists: editing an MOTD from the panel must not
	// cost every connected player their session.
	backend := startFakeBackend(t, true)
	srv, addr := startServer(t, tcpRouteDoc, backend.addr())

	player := login(t, addr, "play.example.com", "Notch", 763)
	if _, err := player.Write([]byte("still here")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len("still here"))
	if _, err := io.ReadFull(player, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}

	edited := strings.Replace(tcpRouteDoc, "Down for maintenance", "Back at 18:00 UTC", 1)
	if err := srv.Reload(reparse(t, edited, backend.addr())); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// The existing session survives the reload untouched.
	if _, err := player.Write([]byte("after reload")); err != nil {
		t.Fatalf("write after reload: %v", err)
	}
	got = make([]byte, len("after reload"))
	if _, err := io.ReadFull(player, got); err != nil {
		t.Fatalf("the reload disconnected a live player: %v", err)
	}
	if string(got) != "after reload" {
		t.Errorf("echo = %q after reload", got)
	}

	// And the new banner is what a disconnected backend now shows.
	backend.Close()
	waitFor(t, func() bool { return !srv.Routes()[0].Health.Up() },
		"backend never went down")

	body := string(ping(t, addr, "play.example.com", 763).JSON())
	if !strings.Contains(body, "Back at 18:00 UTC") {
		t.Errorf("offline MOTD = %s, want the reloaded text", body)
	}
}

func TestReloadTightensLimits(t *testing.T) {
	backend := startFakeBackend(t, true)
	srv, addr := startServer(t, tcpRouteDoc, backend.addr())

	// Hold one connection, then forbid the address entirely.
	login(t, addr, "play.example.com", "Notch", 763)

	denied := tcpRouteDoc + "    limits:\n      deny: [\"127.0.0.0/8\", \"::1/128\"]\n"
	if err := srv.Reload(reparse(t, denied, backend.addr())); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Error("a newly denied address was still accepted")
	}
}

func TestReloadRejectsChangesNeedingARestart(t *testing.T) {
	backend := startFakeBackend(t, true)
	srv, addr := startServer(t, tcpRouteDoc, backend.addr())

	cases := []struct {
		name string
		doc  string
	}{
		{
			name: "different listen port",
			doc:  strings.Replace(tcpRouteDoc, `listen: "127.0.0.1:0"`, `listen: "127.0.0.1:25599"`, 1),
		},
		{
			name: "renamed route",
			doc:  strings.Replace(tcpRouteDoc, "name: java", "name: java2", 1),
		},
		{
			name: "extra listener",
			doc: tcpRouteDoc + `
  - name: second
    listen: "127.0.0.1:25598"
    proto: tcp
    backend: "BACKEND"
`,
		},
	}

	for _, c := range cases {
		err := srv.Reload(reparse(t, c.doc, backend.addr()))
		if !errors.Is(err, ErrRestartRequired) {
			t.Errorf("%s: got %v, want ErrRestartRequired", c.name, err)
		}
	}

	// A refused reload must change nothing, so the proxy is never left half
	// configured.
	if _, _, ok := ping(t, addr, "play.example.com", 763).Players(); !ok {
		t.Error("the proxy stopped answering after a refused reload")
	}
	if got := srv.Routes()[0].Cfg().Name; got != "java" {
		t.Errorf("route name = %q, want the original config still in force", got)
	}
}

func TestReloadRepointsBackend(t *testing.T) {
	first := startFakeBackend(t, true)
	second := startFakeBackend(t, true)
	srv, addr := startServer(t, tcpRouteDoc, first.addr())

	moved := strings.ReplaceAll(tcpRouteDoc, "BACKEND", second.addr())
	if err := srv.Reload(reparse(t, moved, second.addr())); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// The health checker must re-probe before players are sent anywhere: a
	// cached response from the old backend would be actively misleading.
	waitFor(t, func() bool { return srv.Routes()[0].Health.Up() },
		"the route never became healthy against the new backend")

	login(t, addr, "play.example.com", "Mover", 763)
	waitFor(t, func() bool { return len(second.loginNames()) == 1 },
		"the player did not reach the new backend")

	if names := first.loginNames(); len(names) != 0 {
		t.Errorf("old backend saw %v after the reload, want none", names)
	}
}

func TestStatusReportsRoutes(t *testing.T) {
	backend := startFakeBackend(t, true)
	srv, addr := startServer(t, tcpRouteDoc, backend.addr())

	ping(t, addr, "play.example.com", 763)

	waitFor(t, func() bool {
		for _, rs := range srv.Status() {
			if rs.Name == "java" && rs.Counters.Pings > 0 {
				return true
			}
		}
		return false
	}, "the route status never reflected a ping")

	st := srv.Status()[0]
	if st.Proto != "tcp" || st.Backend != backend.addr() {
		t.Errorf("status = %+v, want the configured route", st)
	}
	if !st.Health.Up {
		t.Error("health reported down for a healthy backend")
	}
	if st.ProxyProtocol != config.ProxyEvery {
		t.Errorf("proxy_protocol = %q, want %q", st.ProxyProtocol, config.ProxyEvery)
	}
}

func TestStartFailsOnAPortAlreadyInUse(t *testing.T) {
	// A listener that silently never came up is far worse than a refusal to
	// start, so binding happens synchronously and reports failures.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer taken.Close()

	backend := startFakeBackend(t, true)
	doc := strings.Replace(tcpRouteDoc, `listen: "127.0.0.1:0"`,
		`listen: "`+taken.Addr().String()+`"`, 1)

	cfg, err := config.Parse([]byte(strings.ReplaceAll(doc, "BACKEND", backend.addr())))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	srv, err := New(cfg, stats.NewCollector(10), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer srv.Close()

	if err := srv.Start(context.Background()); err == nil {
		t.Fatal("Start succeeded on a port already in use")
	} else if !strings.Contains(err.Error(), "listen") {
		t.Errorf("error = %v, want it to name the failing listener", err)
	}
}

// TestReloadWithADisabledRouteAppliesLive pins a bug that made the panel
// useless for its main job.
//
// GroupRoutes builds listeners from the enabled routes, but Reload compared
// against every route in the file, disabled ones included. The two counts then
// disagreed for any configuration carrying a switched-off Geyser or voice
// block — which is what the starter config ships — so every reload returned
// ErrRestartRequired. Changing an offline kick message told the operator to
// restart the proxy and disconnect everyone, for an edit that needs nothing of
// the sort.
func TestReloadWithADisabledRouteAppliesLive(t *testing.T) {
	const doc = `
routes:
  - name: java
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "127.0.0.1:25600"
    status:
      mode: cache
      offline:
        kick: "§cfirst"
  - name: bedrock
    enabled: false
    listen: "127.0.0.1:19199"
    proto: udp
    backend: "127.0.0.1:19200"
`
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	collector := stats.NewCollector(10)
	log := slog.New(slog.DiscardHandler)
	srv, err := New(cfg, collector, log)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	next, err := config.Parse([]byte(strings.Replace(doc, `kick: "§cfirst"`, `kick: "§csecond"`, 1)))
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	if err := srv.Reload(next); err != nil {
		t.Fatalf("reloading a kick message reported %v; a disabled route is not a listener change", err)
	}
	if got := srv.Routes()[0].Cfg().Status.Offline.Kick; got != "§csecond" {
		t.Errorf("kick = %q, want the reloaded value", got)
	}
}
