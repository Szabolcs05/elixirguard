package config

import (
	"strings"
	"testing"
)

func TestSelfReferentialBackendIsRejected(t *testing.T) {
	// Running the proxy on the same machine as the game server and pointing
	// the backend at 127.0.0.1 makes the proxy relay to itself. The health
	// check then reports a backend that does not exist as up, and without
	// PROXY protocol every connection loops until file descriptors run out.
	loops := []struct {
		name string
		doc  string
	}{
		{
			name: "wildcard listener, loopback backend, same port",
			doc: "routes:\n  - name: java\n    listen: \"0.0.0.0:25565\"\n" +
				"    backend: \"127.0.0.1:25565\"\n",
		},
		{
			name: "localhost by name",
			doc: "routes:\n  - name: java\n    listen: \"0.0.0.0:25565\"\n" +
				"    backend: \"localhost:25565\"\n",
		},
		{
			name: "identical listen and backend",
			doc: "routes:\n  - name: java\n    listen: \"10.0.0.5:25565\"\n" +
				"    backend: \"10.0.0.5:25565\"\n",
		},
		{
			name: "ipv6 loopback",
			doc: "routes:\n  - name: java\n    listen: \"[::]:25565\"\n" +
				"    backend: \"[::1]:25565\"\n",
		},
		{
			name: "udp route",
			doc: "routes:\n  - name: bedrock\n    listen: \"0.0.0.0:19132\"\n    proto: udp\n" +
				"    raknet: true\n    backend: \"127.0.0.1:19132\"\n",
		},
	}

	for _, c := range loops {
		_, err := Parse([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: accepted a self-referential backend", c.name)
			continue
		}
		if !strings.Contains(err.Error(), "own listener") {
			t.Errorf("%s: error %q does not explain the loop", c.name, err)
		}
	}
}

func TestLegitimateBackendsAreNotFlagged(t *testing.T) {
	// The check must not fire on ordinary configurations. Sharing a port with
	// a backend on another machine is the normal case, not a loop.
	fine := []struct {
		name string
		doc  string
	}{
		{
			name: "same port, different machine",
			doc: "routes:\n  - name: java\n    listen: \"0.0.0.0:25565\"\n" +
				"    backend: \"10.0.0.5:25565\"\n",
		},
		{
			name: "loopback backend on a different port",
			doc: "routes:\n  - name: java\n    listen: \"0.0.0.0:25565\"\n" +
				"    backend: \"127.0.0.1:25566\"\n",
		},
		{
			name: "hostname backend",
			doc: "routes:\n  - name: java\n    listen: \"0.0.0.0:25565\"\n" +
				"    backend: \"origin.example.com:25565\"\n",
		},
		{
			name: "listener bound to a public address, loopback backend elsewhere",
			doc: "routes:\n  - name: java\n    listen: \"203.0.113.7:25565\"\n" +
				"    backend: \"10.0.0.5:25565\"\n",
		},
	}

	for _, c := range fine {
		if _, err := Parse([]byte(c.doc)); err != nil {
			t.Errorf("%s: rejected a valid configuration: %v", c.name, err)
		}
	}
}
