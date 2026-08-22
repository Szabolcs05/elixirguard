package config

import "testing"

func TestSeveralTCPRoutesMayShareAPort(t *testing.T) {
	// Fronting several backends from one port, told apart by the hostname the
	// player connected with, is the whole point of hostname routing.
	doc := `
routes:
  - name: survival
    listen: "0.0.0.0:25565"
    backend: "10.0.0.5:25565"
    hostnames: ["survival.example.com"]
  - name: creative
    listen: "0.0.0.0:25565"
    backend: "10.0.0.6:25565"
    hostnames: ["creative.example.com", "*.creative.example.com"]
  - name: fallback
    listen: "0.0.0.0:25565"
    backend: "10.0.0.7:25565"
`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(c.Routes) != 3 {
		t.Fatalf("got %d routes, want 3", len(c.Routes))
	}

	// Exactly one route may be the catch-all, and it must be the one without
	// hostnames.
	if len(c.Routes[2].Hostnames) != 0 {
		t.Error("the third route should be the catch-all")
	}
	if !c.Routes[1].MatchHost("eu.creative.example.com") {
		t.Error("wildcard hostname did not match a subdomain")
	}
	if c.Routes[0].MatchHost("creative.example.com") {
		t.Error("survival route matched a hostname belonging to creative")
	}
}
