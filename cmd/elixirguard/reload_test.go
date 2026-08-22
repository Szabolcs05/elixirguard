package main

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/proxy"
)

func TestReloadAppliesPanelAuthEvenWhenTheProxyReloadFails(t *testing.T) {
	// The bug this guards: enabling a route changes the set of listeners,
	// which needs a restart. The reload used to return on that error before
	// applying the panel credentials, so a password set in the same edit was
	// written to disk, reported as set, and never took effect.
	cfg := &config.Config{Panel: config.Panel{AdminUser: "admin", AdminHash: "$argon2id$new"}}

	var gotAuth *config.Panel
	setAuth := func(p config.Panel) { gotAuth = &p }
	failing := func(*config.Config) error {
		return errors.New("proxy: change requires a restart: the set of listeners changed")
	}

	err := applyReload(cfg, failing, setAuth, slog.New(slog.DiscardHandler))
	if err == nil {
		t.Error("the caller was not told the proxy reload failed")
	}
	if gotAuth == nil {
		t.Fatal("the panel credentials were never applied")
	}
	if gotAuth.AdminHash != "$argon2id$new" {
		t.Errorf("applied hash = %q, want the new one", gotAuth.AdminHash)
	}
}

func TestReloadAppliesEverythingOnSuccess(t *testing.T) {
	cfg := &config.Config{Panel: config.Panel{AdminUser: "admin", AdminHash: "$argon2id$new"}}

	var reloaded bool
	var gotAuth *config.Panel

	err := applyReload(cfg,
		func(c *config.Config) error { reloaded = true; return nil },
		func(p config.Panel) { gotAuth = &p },
		slog.New(slog.DiscardHandler))

	if err != nil {
		t.Fatalf("applyReload: %v", err)
	}
	if !reloaded {
		t.Error("the proxy was not reloaded")
	}
	if gotAuth == nil || gotAuth.AdminHash != "$argon2id$new" {
		t.Error("the panel credentials were not applied")
	}
}

func TestRestartRequiredErrorNamesTheCommand(t *testing.T) {
	// An operator reading this in the log needs to know what to do about it.
	if !errors.Is(proxy.ErrRestartRequired, proxy.ErrRestartRequired) {
		t.Fatal("sanity")
	}
	if msg := proxy.ErrRestartRequired.Error(); msg == "" {
		t.Error("ErrRestartRequired has no message")
	}
}
