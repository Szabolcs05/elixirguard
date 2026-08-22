package main

import (
	"log/slog"

	"github.com/Szabolcs05/elixirguard/internal/config"
)

// applyReload pushes a freshly loaded configuration into the running process.
//
// The order is the point. The panel's credentials are applied first and
// unconditionally, because they have nothing to do with the route topology:
// enabling a route changes the set of listeners, which needs a restart, and an
// earlier version returned on that error before touching the panel. The result
// was a password that reached disk, reported success, and then silently failed
// to work — with the panel still holding whatever it had at startup.
//
// A change that cannot be applied to the data plane is still reported to the
// caller, so the operator learns a restart is needed. It just no longer takes
// unrelated settings down with it.
func applyReload(cfg *config.Config, reloadProxy func(*config.Config) error,
	setAuth func(config.Panel), log *slog.Logger) error {

	setAuth(cfg.Panel)

	if err := reloadProxy(cfg); err != nil {
		log.Warn("reload not fully applied; other settings from this edit did take effect",
			"error", err)
		return err
	}
	return nil
}
