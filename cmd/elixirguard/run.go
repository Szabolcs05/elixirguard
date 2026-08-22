package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/panel"
	"github.com/Szabolcs05/elixirguard/internal/proxy"
	"github.com/Szabolcs05/elixirguard/internal/reputation"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// cmdRun starts the proxy and, if enabled, the panel.
func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	path := configFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Lenient: a route that cannot start is skipped with a loud error rather
	// than stopping the proxy. One misconfigured backend should cost you that
	// backend, not every other route on the box — and a hard failure here just
	// becomes a systemd restart loop serving nobody.
	cfg, err := config.LoadLenient(*path)
	if err != nil {
		return err
	}

	log := newLogger(cfg.Log)
	log.Info("starting", "version", version, "config", *path)

	for _, problem := range cfg.Problems() {
		log.Error("configuration problem", "error", problem)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	collector := stats.NewCollector(cfg.Stats.RecentLimit)

	// Named dbPath, not path: the config file path is already in scope, and
	// shadowing it here would be a quiet way to open the wrong file.
	if dbPath := cfg.Stats.DBPath; dbPath != "" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return fmt.Errorf("history directory: %w", err)
		}
		store, err := stats.OpenStore(dbPath, cfg.Stats.Retention.D())
		if err != nil {
			// History is a convenience, not a prerequisite. Refusing to start
			// over it would turn a full disk into an outage.
			log.Error("history disabled: could not open the database", "path", dbPath, "error", err)
		} else {
			defer store.Close()
			collector.SetStore(store)
			log.Info("history enabled", "path", dbPath, "retention", cfg.Stats.Retention.D())
		}
	}

	// The collector runs on its own context rather than the signal one, so that
	// it is still accepting events while the proxy closes its connections.
	// Shutting both down on the same signal raced: the collector returned
	// first, and the session-end events produced by closing those connections
	// were submitted to a channel nobody was reading — recording the players
	// who were online at shutdown as though they never left.
	//
	// The deferred stop below is registered after the store's and before the
	// proxy's, which on LIFO unwinding gives exactly the order this needs:
	// close the proxy, then stop the collector, then close the database.
	collectorCtx, stopCollector := context.WithCancel(context.Background())
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		collector.Run(collectorCtx)
	}()
	defer func() {
		stopCollector()
		<-collectorDone
	}()

	srv, err := proxy.New(cfg, collector, log)
	if err != nil {
		return err
	}

	// The record of who has played here is what lets mitigation tighten on
	// strangers without touching the regulars. Without it every escalation
	// treats everyone alike, which is survivable but much blunter.
	if rc := cfg.Reputation; rc.Enabled && rc.DBPath != "" {
		if err := os.MkdirAll(filepath.Dir(rc.DBPath), 0o750); err != nil {
			return fmt.Errorf("reputation directory: %w", err)
		}
		store, err := reputation.Open(rc.DBPath, rc.Retention.D())
		if err != nil {
			// Same reasoning as history: this improves decisions, it is not a
			// prerequisite for relaying traffic. Refusing to start over it
			// would turn a full disk into an outage.
			log.Error("reputation disabled: could not open the database", "path", rc.DBPath, "error", err)
		} else {
			defer store.Close()
			srv.SetReputation(store, reputation.Policy{
				MinSessions: rc.TrustedSessions,
				MinPlaytime: rc.TrustedPlaytime.D(),
			})
			go store.Run(ctx, 30*time.Second)
			log.Info("reputation enabled", "path", rc.DBPath, "known_addresses", store.Len(),
				"trusted_after", fmt.Sprintf("%d sessions and %s", rc.TrustedSessions, rc.TrustedPlaytime.D()))
		}
	}
	if err := srv.Start(ctx); err != nil {
		return err
	}
	defer srv.Close()

	// reload re-reads the file and applies it. Both SIGHUP and the panel's
	// save button go through here, so the two can never diverge.
	var reloadMu sync.Mutex
	var panelSrv *panel.Server

	reload := func() error {
		reloadMu.Lock()
		defer reloadMu.Unlock()

		// Lenient for the same reason as startup: a bad route must not stop
		// an unrelated fix in the same file from taking effect.
		next, err := config.LoadLenient(*path)
		if err != nil {
			// Not "unparseable": this fails for anything that stops the file
			// being loaded, and the one that actually happens in practice is a
			// permission change after an edit as root. Naming only parsing
			// sends the reader to look for a YAML mistake that is not there.
			log.Error("reload rejected: the file could not be read or parsed", "path", *path, "error", err)
			return err
		}
		for _, problem := range next.Problems() {
			log.Error("configuration problem", "error", problem)
		}

		setAuth := func(config.Panel) {}
		if panelSrv != nil {
			setAuth = panelSrv.SetAuth
		}
		return applyReload(next, srv.Reload, setAuth, log)
	}

	if cfg.Panel.Enabled {
		panelSrv = panel.New(cfg.Panel, panel.Deps{
			Proxy:      srv,
			Collector:  collector,
			ConfigPath: *path,
			Reload:     reload,
			Prometheus: cfg.Stats.Prometheus,
		}, log)

		if err := panelSrv.Listen(ctx); err != nil {
			return fmt.Errorf("panel: %w", err)
		}
		go func() {
			if err := panelSrv.Serve(ctx); err != nil {
				log.Error("panel stopped", "error", err)
			}
		}()

		log.Info("panel listening", "addr", panelSrv.Addr().String())
		if !isLoopback(cfg.Panel.Listen) {
			// Not an error: a TLS reverse proxy in front of it is a perfectly
			// good arrangement. But the panel has no TLS of its own, so if
			// nothing is in front, the admin password and session cookie are
			// crossing the internet in the clear.
			log.Warn("the panel is reachable from outside this machine and serves plain HTTP; "+
				"put TLS in front of it, or bind it to 127.0.0.1 and reach it over an SSH tunnel",
				"listen", cfg.Panel.Listen)
		}
		if cfg.Panel.AdminHash == "" {
			log.Warn("no administrator password is set; the panel will refuse every login until you run: elixirguard admin passwd")
		}
		printPanelHint(cfg.Panel.Listen)
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return nil
		case <-hup:
			log.Info("reloading configuration", "config", *path)
			if err := reload(); err != nil && errors.Is(err, proxy.ErrRestartRequired) {
				log.Warn("this edit adds, removes or moves a listener, which needs a restart: " +
					"systemctl restart elixirguard. Everything else in the edit is already live.")
			}
		}
	}
}

// printPanelHint tells the operator how to reach a loopback-bound panel,
// which is the default and the point at which people otherwise get stuck.
func printPanelHint(listen string) {
	if !isLoopback(listen) {
		return
	}
	fmt.Printf("\n  The panel is bound to %s, so it is not reachable from outside this machine.\n"+
		"  Open a tunnel from your workstation:\n\n"+
		"      ssh -N -L 8080:%s <user>@<this-server>\n\n"+
		"  then browse to http://127.0.0.1:8080\n\n", listen, listen)
}

func isLoopback(listen string) bool {
	host, _, err := splitHostPort(listen)
	if err != nil {
		return false
	}
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// newLogger builds the structured logger the configuration asks for.
func newLogger(cfg config.Log) *slog.Logger {
	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	opts := &slog.HandlerOptions{Level: level}
	if cfg.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}
