package proxy

import (
	"net/netip"
	"testing"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/mc"
	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
	"github.com/Szabolcs05/elixirguard/internal/raknet"
)

// These benchmarks measure the work the proxy does per connection, separately
// from the socket overhead around it. They exist to answer a capacity
// question — how much traffic can one core absorb before the proxy itself is
// the bottleneck — and to catch a regression that quietly makes the hot path
// allocate.
//
// Run with:
//
//	go test ./internal/proxy -bench=. -benchmem -run='^$'

// BenchmarkHandshakeDecode is the first thing every connection pays for,
// legitimate or not. Under a connection flood it is the dominant cost.
func BenchmarkHandshakeDecode(b *testing.B) {
	raw := mc.BuildHandshake(776, "play.example.com", 25565, mc.StateStatus)

	b.ReportAllocs()
	for b.Loop() {
		if _, err := mc.ParseHandshake(raw); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkStatusReply is everything a cached server-list ping costs after the
// handshake: rendering the response the proxy already holds. This is the work
// a ping flood is actually asking the proxy to repeat.
func BenchmarkStatusReply(b *testing.B) {
	status := mc.NewStatus("A server", "26.2", 776, 12, 100)
	body := status.JSON()

	b.ReportAllocs()
	for b.Loop() {
		_ = mc.BuildStatusResponse(body)
	}
}

// BenchmarkProxyHeader is paid once per TCP connection, and once per datagram
// on a Bedrock route — which is why it matters that it does not allocate more
// than the buffer it writes into.
func BenchmarkProxyHeader(b *testing.B) {
	src := netip.MustParseAddrPort("203.0.113.7:54321")
	dst := netip.MustParseAddrPort("10.0.0.5:25565")
	buf := make([]byte, 0, 64)

	b.ReportAllocs()
	for b.Loop() {
		_ = proxyproto.Append(buf[:0], src, dst, proxyproto.TransportStream)
	}
}

// BenchmarkRakNetClassify is the filter every UDP datagram from an unknown
// source passes through. It is the cheapest thing in the proxy on purpose:
// under a UDP flood it runs on every packet that arrives.
func BenchmarkRakNetClassify(b *testing.B) {
	pkt := append([]byte{raknet.IDOpenConnectionRequest1}, raknet.Magic[:]...)
	pkt = append(pkt, 11)
	pkt = append(pkt, make([]byte, 1400)...)

	b.ReportAllocs()
	for b.Loop() {
		if raknet.ClassifyOpening(pkt) != raknet.OpeningConnect {
			b.Fatal("classifier rejected a valid connect request")
		}
	}
}

// BenchmarkRakNetReject measures the flood case rather than the happy path:
// a datagram that is not RakNet at all must be discarded before any state is
// allocated for its sender.
func BenchmarkRakNetReject(b *testing.B) {
	junk := make([]byte, 1400)

	b.ReportAllocs()
	for b.Loop() {
		if raknet.ClassifyOpening(junk) != raknet.OpeningInvalid {
			b.Fatal("classifier accepted junk")
		}
	}
}

// BenchmarkGuardAcquire covers the admission check every connection takes,
// including the map write that tracks per-address concurrency.
func BenchmarkGuardAcquire(b *testing.B) {
	g, err := NewGuard(configLimitsForBench())
	if err != nil {
		b.Fatal(err)
	}
	addr := netip.MustParseAddr("203.0.113.7")

	b.ReportAllocs()
	for b.Loop() {
		release, reason := g.Acquire(addr)
		if release == nil {
			b.Fatalf("acquire refused: %v", reason)
		}
		release()
	}
}

// configLimitsForBench returns limits with a per-address cap in force, so the
// benchmark exercises the counting path rather than an early return.
func configLimitsForBench() config.Limits {
	return config.Limits{MaxConnsPerIP: 1000, MaxConns: 100000}
}
