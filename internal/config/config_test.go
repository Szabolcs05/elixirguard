package config

import (
	"strings"
	"testing"
	"time"
)

// minimal is the smallest document that should load, so tests can add one
// field at a time without repeating boilerplate.
const minimal = `
routes:
  - name: java
    listen: "0.0.0.0:25565"
    proto: tcp
    backend: "10.0.0.5:25565"
`

func TestExampleConfigLoads(t *testing.T) {
	// The template shipped by "config init" must itself be valid, or a first
	// run fails on a file the user never touched.
	c, err := Parse([]byte(ExampleFor("10.0.0.5")))
	if err != nil {
		t.Fatalf("example config: %v", err)
	}
	if len(c.Routes) != 3 {
		t.Fatalf("got %d routes, want 3 (java, bedrock, voicechat)", len(c.Routes))
	}
	if strings.Contains(ExampleFor("10.0.0.5"), "BACKEND_IP") {
		t.Error("ExampleFor left the BACKEND_IP placeholder in place")
	}
}

func TestDefaultsAreApplied(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	r := c.Routes[0]
	if r.Status.Mode != StatusCache {
		t.Errorf("status.mode = %q, want %q", r.Status.Mode, StatusCache)
	}
	if r.Status.Refresh.D() != 10*time.Second {
		t.Errorf("status.refresh = %v, want 10s", r.Status.Refresh.D())
	}
	if r.Limits.HandshakeTimeout.D() != 5*time.Second {
		t.Errorf("handshake_timeout = %v, want 5s", r.Limits.HandshakeTimeout.D())
	}
	if r.ProxyProtocol.Enabled() {
		t.Error("proxy_protocol defaulted to enabled; it must be opt-in")
	}
	if r.Status.Offline.MOTD == "" || r.Status.Offline.Kick == "" {
		t.Error("offline MOTD and kick must have defaults, or an outage shows a blank message")
	}
	if c.Panel.Listen != "127.0.0.1:8080" {
		t.Errorf("panel.listen = %q, want loopback by default", c.Panel.Listen)
	}
}

func TestProxyProtocolSpellings(t *testing.T) {
	cases := []struct {
		yaml      string
		wantMode  string
		wantEvery bool
	}{
		{"proxy_protocol: true", ProxyEvery, true},
		{"proxy_protocol: false", ProxyNone, false},
		{"proxy_protocol: every", ProxyEvery, true},
		{"proxy_protocol: first", ProxyFirst, false},
		{"proxy_protocol: none", ProxyNone, false},
		{"proxy_protocol: {mode: every}", ProxyEvery, true},
		{"proxy_protocol: {mode: first}", ProxyFirst, false},
	}

	for _, c := range cases {
		doc := minimal + "    " + c.yaml + "\n"
		cfg, err := Parse([]byte(doc))
		if err != nil {
			t.Errorf("%s: %v", c.yaml, err)
			continue
		}
		p := cfg.Routes[0].ProxyProtocol
		if p.Mode != c.wantMode {
			t.Errorf("%s: mode = %q, want %q", c.yaml, p.Mode, c.wantMode)
		}
		if p.EveryDatagram() != c.wantEvery {
			t.Errorf("%s: EveryDatagram = %v, want %v", c.yaml, p.EveryDatagram(), c.wantEvery)
		}
		if want := c.wantMode != ProxyNone; p.Enabled() != want {
			t.Errorf("%s: Enabled = %v, want %v", c.yaml, p.Enabled(), want)
		}
	}
}

func TestDurationSpellings(t *testing.T) {
	doc := minimal + "    limits:\n      handshake_timeout: 2500ms\n      dial_timeout: 3\n"

	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := c.Routes[0].Limits.HandshakeTimeout.D(); got != 2500*time.Millisecond {
		t.Errorf("handshake_timeout = %v, want 2.5s", got)
	}
	// A bare number is read as seconds, which is what someone writing "3"
	// almost certainly means.
	if got := c.Routes[0].Limits.DialTimeout.D(); got != 3*time.Second {
		t.Errorf("dial_timeout = %v, want 3s", got)
	}
}

func TestUnknownFieldIsRejected(t *testing.T) {
	// A misspelled key must not be silently ignored: the operator would
	// believe a limit is in force when it is not.
	doc := minimal + "    max_conns_per_ip: 8\n"
	if _, err := Parse([]byte(doc)); err == nil {
		t.Fatal("a misplaced key was accepted; unknown fields must be rejected")
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		doc     string
		wantSub string
	}{
		{
			name:    "no routes",
			doc:     "panel:\n  enabled: false\n",
			wantSub: "no routes",
		},
		{
			name:    "missing name",
			doc:     "routes:\n  - listen: \"0.0.0.0:25565\"\n    backend: \"10.0.0.5:25565\"\n",
			wantSub: "name is required",
		},
		{
			name:    "bad listen",
			doc:     "routes:\n  - name: a\n    listen: \"25565\"\n    backend: \"10.0.0.5:25565\"\n",
			wantSub: "listen",
		},
		{
			name: "bad proto",
			doc: "routes:\n  - name: a\n    listen: \"0.0.0.0:25565\"\n" +
				"    proto: sctp\n    backend: \"10.0.0.5:25565\"\n",
			wantSub: "want tcp or udp",
		},
		{
			name:    "unparseable duration",
			doc:     minimal + "    limits:\n      handshake_timeout: soon\n",
			wantSub: "invalid duration",
		},
		{
			name: "two catch-all routes on one port",
			doc: "routes:\n" +
				"  - name: a\n    listen: \"0.0.0.0:25565\"\n    backend: \"10.0.0.5:25565\"\n" +
				"  - name: b\n    listen: \"0.0.0.0:25565\"\n    backend: \"10.0.0.6:25565\"\n",
			wantSub: "only one route per port may be the catch-all",
		},
		{
			name: "hostname claimed twice on one port",
			doc: "routes:\n" +
				"  - name: a\n    listen: \"0.0.0.0:25565\"\n    backend: \"10.0.0.5:25565\"\n" +
				"    hostnames: [\"play.example.com\"]\n" +
				"  - name: b\n    listen: \"0.0.0.0:25565\"\n    backend: \"10.0.0.6:25565\"\n" +
				"    hostnames: [\"play.example.com\"]\n",
			wantSub: "both claim hostname",
		},
		{
			name: "shared udp port",
			doc: "routes:\n" +
				"  - name: a\n    listen: \"0.0.0.0:19132\"\n    proto: udp\n    raknet: true\n" +
				"    backend: \"10.0.0.5:19132\"\n" +
				"  - name: b\n    listen: \"0.0.0.0:19132\"\n    proto: udp\n    raknet: true\n" +
				"    backend: \"10.0.0.6:19132\"\n",
			wantSub: "carry no hostname to tell them apart",
		},
		{
			name: "duplicate name",
			doc: "routes:\n" +
				"  - name: a\n    listen: \"0.0.0.0:25565\"\n    backend: \"10.0.0.5:25565\"\n" +
				"  - name: a\n    listen: \"0.0.0.0:25566\"\n    backend: \"10.0.0.6:25565\"\n",
			wantSub: "duplicate name",
		},
		{
			name:    "raknet on tcp",
			doc:     minimal + "    raknet: true\n",
			wantSub: "udp-only",
		},
		{
			name: "hostnames on udp",
			doc: "routes:\n  - name: a\n    listen: \"0.0.0.0:19132\"\n    proto: udp\n" +
				"    backend: \"10.0.0.5:19132\"\n    raknet: true\n    hostnames: [\"a.example.com\"]\n",
			wantSub: "carry no hostname",
		},
		{
			name: "cached status on a plain udp relay",
			doc: "routes:\n  - name: voice\n    listen: \"0.0.0.0:24454\"\n    proto: udp\n" +
				"    backend: \"10.0.0.5:24454\"\n    raknet: false\n    status:\n      mode: cache\n",
			wantSub: "requires raknet: true",
		},
		{
			name:    "bad proxy mode",
			doc:     minimal + "    proxy_protocol: sometimes\n",
			wantSub: "want none, first or every",
		},
		{
			name:    "bad status mode",
			doc:     minimal + "    status:\n      mode: magic\n",
			wantSub: "want cache or passthrough",
		},
		{
			name:    "bad cidr",
			doc:     minimal + "    limits:\n      deny: [\"10.0.0.0/64\"]\n",
			wantSub: "not a valid CIDR",
		},
		{
			name:    "bad log level",
			doc:     minimal + "\nlog:\n  level: chatty\n",
			wantSub: "log.level",
		},
	}

	for _, c := range cases {
		_, err := Parse([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: expected an error", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.wantSub) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.wantSub)
		}
	}
}

func TestMatchHost(t *testing.T) {
	r := Route{Hostnames: []string{"play.example.com", "*.mc.example.net"}}
	r.applyDefaults()

	match := []string{"play.example.com", "eu.mc.example.net", "a.b.mc.example.net", "mc.example.net"}
	for _, h := range match {
		if !r.MatchHost(h) {
			t.Errorf("MatchHost(%q) = false, want true", h)
		}
	}

	noMatch := []string{"other.example.com", "example.com", "mc.example.net.evil.com", ""}
	for _, h := range noMatch {
		if r.MatchHost(h) {
			t.Errorf("MatchHost(%q) = true, want false", h)
		}
	}

	// An empty list is the single-server case and accepts anything.
	open := Route{}
	if !open.MatchHost("anything.example.com") {
		t.Error("an empty hostname list must accept any host")
	}
}

func TestHostnamesAreNormalised(t *testing.T) {
	// Clients following an SRV record send a trailing dot, and casing varies;
	// normalising at load keeps the hot path a plain comparison.
	doc := minimal + "    hostnames: [\"Play.Example.COM.\"]\n"

	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := c.Routes[0].Hostnames[0]; got != "play.example.com" {
		t.Errorf("hostname = %q, want play.example.com", got)
	}
	if !c.Routes[0].MatchHost("play.example.com") {
		t.Error("normalised hostname did not match")
	}
}
