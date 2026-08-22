package proxy

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRouteLimiterSpendsItsBurstThenRefuses(t *testing.T) {
	l := NewRouteLimiter(5)

	for i := 0; i < 5; i++ {
		if !l.Allow() {
			t.Fatalf("attempt %d was refused inside the burst of 5", i+1)
		}
	}
	if l.Allow() {
		t.Error("a sixth attempt was allowed with the burst spent")
	}
}

func TestRouteLimiterRefills(t *testing.T) {
	l := NewRouteLimiter(100) // 100/s, so a token every 10ms
	for l.Allow() {
	}

	time.Sleep(60 * time.Millisecond)
	if !l.Allow() {
		t.Error("no token had refilled after 60ms at 100/s")
	}
}

// TestRateOfZeroMeansUnlimited pins the reload behaviour. A limiter is built
// even when its rate is zero, because the data plane reads these fields
// without a lock and so they cannot be swapped on a live route — returning nil
// would mean switching a limit on later silently did nothing until a restart.
func TestRateOfZeroMeansUnlimited(t *testing.T) {
	route := NewRouteLimiter(0)
	if route == nil {
		t.Fatal("NewRouteLimiter(0) returned nil; a later SetRate could not switch it on")
	}
	for i := 0; i < 1000; i++ {
		if !route.Allow() {
			t.Fatalf("an unlimited route limiter refused attempt %d", i+1)
		}
	}

	// And it can be switched on without rebuilding it.
	route.SetRate(2)
	if !route.Allow() || !route.Allow() {
		t.Fatal("the burst was not available after switching the limit on")
	}
	if route.Allow() {
		t.Error("the limit did not take effect after SetRate")
	}

	per := NewRateLimiter(0)
	if per == nil {
		t.Fatal("NewRateLimiter(0) returned nil")
	}
	addr := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 1000; i++ {
		if !per.Allow(addr) {
			t.Fatalf("an unlimited per-address limiter refused attempt %d", i+1)
		}
	}
}

// TestPrefixLimiterGroupsAnAttackersAddresses is the point of the prefix tier:
// spreading a flood across a /24 defeats a per-address limit entirely, and
// across an IPv6 /64 it is not even an inconvenience.
func TestPrefixLimiterGroupsAnAttackersAddresses(t *testing.T) {
	l := NewPrefixLimiter(10, 24, 64)

	allowed := 0
	for i := 0; i < 200; i++ {
		addr := netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 256)})
		if l.Allow(addr) {
			allowed++
		}
	}
	if allowed > 11 {
		t.Errorf("%d connections allowed from one /24 against a limit of 10; "+
			"the addresses were not being grouped", allowed)
	}
	if l.Tracked() != 1 {
		t.Errorf("the /24 produced %d buckets, want 1", l.Tracked())
	}
}

func TestPrefixLimiterKeepsSeparateBlocksApart(t *testing.T) {
	l := NewPrefixLimiter(2, 24, 64)

	// One block spends its allowance.
	a := netip.MustParseAddr("198.51.100.1")
	for l.Allow(a) {
	}

	// A different /24 must be unaffected — otherwise one noisy network would
	// take everybody else down with it.
	b := netip.MustParseAddr("203.0.113.1")
	if !l.Allow(b) {
		t.Error("an unrelated /24 was refused because another block was over its limit")
	}
}

func TestPrefixLimiterGroupsIPv6By64(t *testing.T) {
	l := NewPrefixLimiter(5, 24, 64)

	allowed := 0
	for i := 0; i < 100; i++ {
		// Same /64, different host bits — free to generate in any real
		// allocation, which is exactly why per-address limits do not work here.
		addr := netip.MustParseAddr("2001:db8::" + itoa16(i) + ":1")
		if l.Allow(addr) {
			allowed++
		}
	}
	if allowed > 6 {
		t.Errorf("%d connections allowed from one /64 against a limit of 5", allowed)
	}
}

func itoa16(n int) string {
	const digits = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{digits[n%16]}, b...)
		n /= 16
	}
	return string(b)
}

func TestPrefixLimiterFallsBackToSaneBlockSizes(t *testing.T) {
	for _, bits := range []struct{ v4, v6 int }{{0, 0}, {-1, -1}, {33, 129}} {
		l := NewPrefixLimiter(1, bits.v4, bits.v6)
		if int(l.v4Bits.Load()) != DefaultPrefixV4 || int(l.v6Bits.Load()) != DefaultPrefixV6 {
			t.Errorf("prefix sizes (%d, %d) produced (%d, %d), want the defaults (%d, %d)",
				bits.v4, bits.v6, l.v4Bits.Load(), l.v6Bits.Load(), DefaultPrefixV4, DefaultPrefixV6)
		}
	}
}

// backendDialRouteDoc caps how fast the proxy may open connections to the
// origin, and leaves every other limit off so this test measures one thing.
const backendDialRouteDoc = `
routes:
  - name: java
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "BACKEND"
    proxy_protocol: true
    status:
      mode: cache
      refresh: 50ms
      timeout: 1s
      failures_to_offline: 1
      offline:
        motd: "Down for maintenance"
        kick: "Come back soon"
    limits:
      backend_dials_per_second: 5
`

// TestBackendDialRateShieldsTheOrigin is the reason this limit exists.
//
// Every well-formed login earns a connection to the origin, so a flood of
// perfectly valid handshakes is relayed faithfully — and the proxy becomes the
// thing delivering the attack to the server it was put there to protect. No
// other limit here catches that: the traffic is valid, it can come from as many
// addresses as the attacker likes, and the per-address caps are all satisfied.
func TestBackendDialRateShieldsTheOrigin(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, backendDialRouteDoc, backend.addr())

	const attempts = 40
	for i := 0; i < attempts; i++ {
		conn := login(t, h.addr, "play.example.com", "Flood", 763)
		_ = conn.Close()
	}

	route := h.route("java")
	waitFor(t, func() bool {
		return route.Counters.Snapshot().Drops["backend_dial_rate"] > 0
	}, "no login was refused by the backend dial limit")

	drops := route.Counters.Snapshot().Drops["backend_dial_rate"]
	reached := len(backend.loginNames())

	// The burst is one second's worth, so a handful get through; the point is
	// that the origin sees a bounded number rather than all forty.
	if reached > 12 {
		t.Errorf("%d of %d logins reached the origin against a limit of 5/s; "+
			"the backend was not shielded", reached, attempts)
	}
	if drops == 0 {
		t.Error("nothing was recorded as backend_dial_rate")
	}
	if int(drops)+reached < attempts/2 {
		t.Errorf("only %d relayed and %d refused out of %d; the rest went unaccounted for",
			reached, drops, attempts)
	}
	t.Logf("%d of %d logins reached the origin, %d refused by the dial limit",
		reached, attempts, drops)
}

// TestConnRatePerIPRefusesAFastRepeatOffender covers the per-source arrival
// rate, which is distinct from the concurrency cap: a peer that connects,
// disconnects and reconnects never holds more than one slot, so MaxConnsPerIP
// never sees it.
func TestConnRatePerIPRefusesAFastRepeatOffender(t *testing.T) {
	doc := `
routes:
  - name: java
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "BACKEND"
    proxy_protocol: true
    status: {mode: cache, refresh: 50ms, timeout: 1s, offline: {motd: "x"}}
    limits:
      max_conns_per_ip: 1000
      conns_per_second_per_ip: 5
`
	backend := startFakeBackend(t, true)
	h := startProxy(t, doc, backend.addr())

	for i := 0; i < 40; i++ {
		c, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
		if err != nil {
			continue
		}
		_ = c.Close()
	}

	route := h.route("java")
	waitFor(t, func() bool {
		return route.Counters.Snapshot().Drops["conn_rate_ip"] > 0
	}, "a source reconnecting far faster than its rate limit was never refused")
}
