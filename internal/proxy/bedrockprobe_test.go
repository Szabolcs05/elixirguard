package proxy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
	"github.com/Szabolcs05/elixirguard/internal/raknet"
)

// geyserStub answers RakNet pings, optionally only when they carry a PROXY
// header — which is what Geyser does with enable-proxy-protocol turned on.
type geyserStub struct {
	conn         *net.UDPConn
	requireProxy bool
	done         chan struct{}
}

func startGeyserStub(t *testing.T, requireProxy bool) *geyserStub {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	g := &geyserStub{conn: conn, requireProxy: requireProxy, done: make(chan struct{})}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				close(g.done)
				return
			}
			pkt := buf[:n]

			if h, err := proxyproto.Parse(pkt); err == nil {
				if !g.requireProxy {
					continue // a Geyser without the option ignores these
				}
				pkt = pkt[h.Len:]
			} else if g.requireProxy {
				continue // headerless datagram, silently dropped
			}

			if ping, ok := raknet.ParsePing(pkt); ok {
				info := raknet.DefaultInfo("Stub", 3, 20).String()
				_, _ = conn.WriteToUDPAddrPort(raknet.BuildPong(ping.Time, 7, info), from)
			}
		}
	}()

	t.Cleanup(func() { _ = conn.Close(); <-g.done })
	return g
}

func (g *geyserStub) addr() string { return g.conn.LocalAddr().String() }

// TestBedrockProbeMatchesTheRoute guards a mismatch that reported a healthy
// backend as down.
//
// The probe has to look like the traffic. A Geyser with enable-proxy-protocol
// on drops any datagram without a header, so probing bare while the data plane
// sends headers marks the backend down — and the proxy then serves the offline
// banner to every Bedrock client while relaying their packets through fine.
func TestBedrockProbeMatchesTheRoute(t *testing.T) {
	cases := []struct {
		name          string
		geyserWants   bool
		probeSends    bool
		wantReachable bool
	}{
		{"neither uses a header", false, false, true},
		{"both use a header", true, true, true},
		{"geyser wants one, probe sends none", true, false, false},
		{"geyser wants none, probe sends one", false, true, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stub := startGeyserStub(t, c.geyserWants)
			p := &BedrockProber{Backend: stub.addr(), ProxyProtocol: c.probeSends}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			res, err := p.Probe(ctx)
			reachable := err == nil && res.Bedrock != nil

			if reachable != c.wantReachable {
				t.Errorf("reachable = %v (err %v), want %v", reachable, err, c.wantReachable)
			}
		})
	}
}

// TestProberFollowsTheRouteSetting checks the wiring, since the mismatch above
// is only reachable if proberFor forgets to pass the setting through.
func TestProberFollowsTheRouteSetting(t *testing.T) {
	for _, mode := range []string{config.ProxyNone, config.ProxyFirst, config.ProxyEvery} {
		cfg := &config.Route{
			Name: "bedrock", Proto: config.ProtoUDP, RakNet: true,
			Backend: "10.0.0.5:19132", ProxyProtocol: config.ProxyProtocol{Mode: mode},
		}
		prober, ok := proberFor(cfg).(*BedrockProber)
		if !ok {
			t.Fatalf("mode %q: proberFor did not return a BedrockProber", mode)
		}
		if want := mode != config.ProxyNone; prober.ProxyProtocol != want {
			t.Errorf("mode %q: prober sends header = %v, want %v",
				mode, prober.ProxyProtocol, want)
		}
	}
}
