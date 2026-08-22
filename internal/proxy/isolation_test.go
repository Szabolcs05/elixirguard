package proxy

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// TestOneBadRouteDoesNotTakeDownTheRest guards the failure that cost a live
// server its Java players.
//
// A leftover placeholder in an unused Bedrock route made the process exit at
// startup, so systemd restarted it into the same failure 44 times while the
// perfectly good Java route served nobody. One misconfigured backend should
// cost you that backend, not your whole server — least of all during an
// attack, which is exactly when someone is editing the config under pressure.
func TestOneBadRouteDoesNotTakeDownTheRest(t *testing.T) {
	doc := `
routes:
  - name: java
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "10.0.0.5:25565"
  - name: bedrock
    listen: "127.0.0.1:0"
    proto: udp
    raknet: true
    backend: "10.0.0.5:19132"
    limits:
      deny: ["not-a-cidr"]
`
	// Parse leniently: the point is that a route which would fail validation
	// is skipped at build time rather than refused up front.
	cfg, err := config.ParseLenient([]byte(doc))
	if err != nil {
		t.Fatalf("config: %v", err)
	}

	groups, failed, err := GroupRoutes(cfg, stats.NewCollector(10), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("GroupRoutes refused to build anything: %v", err)
	}

	if len(failed) != 1 || failed[0].Name != "bedrock" {
		t.Fatalf("failed routes = %+v, want just bedrock", failed)
	}
	if !strings.Contains(failed[0].Err, "CIDR") {
		t.Errorf("failure reason = %q, want it to name the problem", failed[0].Err)
	}

	// The good route must still be there and usable.
	var names []string
	for _, g := range groups {
		for _, r := range g.Routes {
			names = append(names, r.Name)
		}
	}
	if len(names) != 1 || names[0] != "java" {
		t.Errorf("surviving routes = %v, want just java", names)
	}
}

func TestNoUsableRouteIsStillAnError(t *testing.T) {
	// Serving some routes beats serving none. Serving none is just a confusing
	// way to be down, so that case still refuses to start.
	doc := `
routes:
  - name: bedrock
    listen: "127.0.0.1:0"
    proto: udp
    raknet: true
    backend: "10.0.0.5:19132"
    limits:
      deny: ["not-a-cidr"]
`
	cfg, err := config.ParseLenient([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}

	_, failed, err := GroupRoutes(cfg, stats.NewCollector(10), slog.New(slog.DiscardHandler))
	if err == nil {
		t.Fatal("a config where nothing can start was accepted")
	}
	if !strings.Contains(err.Error(), "no route could start") {
		t.Errorf("error = %q, want it to say nothing could start", err)
	}
	if len(failed) != 1 {
		t.Errorf("failed = %+v, want the one route reported", failed)
	}
}
