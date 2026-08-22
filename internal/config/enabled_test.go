package config

import (
	"strings"
	"testing"
)

func TestDisabledRoutesAreSkippedEntirely(t *testing.T) {
	// The point of the switch: a half-filled route can sit in the file without
	// blocking anything. A placeholder in a disabled route is not a problem.
	doc := `
routes:
  - name: java
    enabled: true
    listen: "0.0.0.0:25565"
    backend: "10.0.0.5:25565"
  - name: bedrock
    enabled: false
    listen: "0.0.0.0:19132"
    proto: udp
    raknet: true
    backend: "BACKEND_IP:19132"
`
	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("a disabled route with a placeholder blocked the config: %v", err)
	}

	active := cfg.Active()
	if len(active) != 1 || active[0].Name != "java" {
		t.Fatalf("Active() = %v, want only java", names(active))
	}
	if len(cfg.Problems()) != 0 {
		t.Errorf("Problems() = %v, want none", cfg.Problems())
	}
	// The route is still in the document, so the panel can show it and the
	// operator can switch it back on.
	if len(cfg.Routes) != 2 {
		t.Errorf("the disabled route was dropped from the document")
	}
}

func TestRoutesAreEnabledByDefault(t *testing.T) {
	// Omitting the field must mean "on", so existing configs keep working.
	cfg, err := Parse([]byte("routes:\n  - name: java\n    listen: \"0.0.0.0:25565\"\n" +
		"    backend: \"10.0.0.5:25565\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Routes[0].On() {
		t.Error("a route with no enabled field defaulted to off")
	}
	if len(cfg.Active()) != 1 {
		t.Error("the route was not active")
	}
}

func TestDisabledRoutesFreeTheirPort(t *testing.T) {
	// Two routes on one UDP port is normally an error. Disabling one must
	// resolve it, which is what makes the switch useful for swapping backends.
	doc := `
routes:
  - name: bedrock-old
    enabled: false
    listen: "0.0.0.0:19132"
    proto: udp
    raknet: true
    backend: "10.0.0.5:19132"
  - name: bedrock-new
    listen: "0.0.0.0:19132"
    proto: udp
    raknet: true
    backend: "10.0.0.9:19132"
`
	if _, err := Parse([]byte(doc)); err != nil {
		t.Errorf("disabling one of two routes on a port did not resolve the clash: %v", err)
	}
}

func TestEveryRouteDisabledIsRejected(t *testing.T) {
	// A proxy with nothing switched on would start and listen on nothing,
	// which is never what anyone meant.
	doc := "routes:\n  - name: java\n    enabled: false\n    listen: \"0.0.0.0:25565\"\n" +
		"    backend: \"10.0.0.5:25565\"\n"

	_, err := Parse([]byte(doc))
	if err == nil {
		t.Fatal("a config with every route disabled was accepted")
	}
	if !strings.Contains(err.Error(), "every route is disabled") {
		t.Errorf("error %q does not explain the problem", err)
	}
}

func TestStarterConfigEnablesOnlyJava(t *testing.T) {
	// Most people run Java only, so the template should need one edit, not
	// three, and should not block on routes they will never use.
	cfg, err := Parse([]byte(ExampleFor("10.0.0.5")))
	if err != nil {
		t.Fatalf("starter config: %v", err)
	}

	active := cfg.Active()
	if len(active) != 1 || active[0].Name != "java" {
		t.Errorf("active routes = %v, want only java", names(active))
	}
	if len(cfg.Routes) != 3 {
		t.Errorf("got %d routes, want all 3 present in the file", len(cfg.Routes))
	}
}

func names(rs []*Route) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Name)
	}
	return out
}
