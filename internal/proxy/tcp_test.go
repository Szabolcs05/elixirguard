package proxy

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/mc"
)

// tcpRouteDoc is a single-route config with the knobs tests vary.
const tcpRouteDoc = `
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
`

// ping performs a full server-list ping against addr and returns the response.
func ping(t *testing.T, addr, host string, protocol int32) *mc.Status {
	t.Helper()

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	opening := append(
		mc.BuildHandshake(protocol, host, 25565, mc.StateStatus),
		mc.BuildStatusRequest()...)
	if _, err := conn.Write(opening); err != nil {
		t.Fatalf("write: %v", err)
	}

	r := newPacketReader(conn, mc.MaxClientFrame)
	frame, err := r.readFrame()
	if err != nil {
		t.Fatalf("read status response: %v", err)
	}
	status, err := mc.ParseStatusResponse(frame.Payload)
	if err != nil {
		t.Fatalf("parse status: %v", err)
	}
	return status
}

// login opens a connection through to the backend and returns it, so a test
// can push bytes and watch them come back.
func login(t *testing.T, addr, host, name string, protocol int32) net.Conn {
	t.Helper()

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	opening := append(
		mc.BuildHandshake(protocol, host, 25565, mc.StateLogin),
		mc.NewPacket(0x00).String(name).Frame()...)
	if _, err := conn.Write(opening); err != nil {
		t.Fatalf("write: %v", err)
	}
	return conn
}

func TestLoginForwardsRealClientAddress(t *testing.T) {
	// The whole point of the project: the backend must see the player's
	// address, not the proxy's.
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	conn := login(t, h.addr, "play.example.com", "Notch", 763)

	// The echo proves the relay is live in both directions.
	const payload = "hello backend"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != payload {
		t.Errorf("echo = %q, want %q", got, payload)
	}

	hdr, ok := backend.lastProxyHeader()
	if !ok {
		t.Fatal("backend received no PROXY header")
	}

	local, _ := addrPortOf(conn.LocalAddr())
	if hdr.Src.Addr().Unmap() != local.Addr().Unmap() || hdr.Src.Port() != local.Port() {
		t.Errorf("PROXY source = %v, want the client's own address %v", hdr.Src, local)
	}
	if hdr.Dst.String() != backend.addr() {
		t.Errorf("PROXY destination = %v, want the backend address %v", hdr.Dst, backend.addr())
	}
	if hdr.Tp != 1 {
		t.Errorf("transport = %d, want STREAM for a tcp route", hdr.Tp)
	}

	if names := backend.loginNames(); len(names) != 1 || names[0] != "Notch" {
		t.Errorf("backend saw logins %v, want [Notch]", names)
	}
}

func TestHandshakeReachesBackendUnmodified(t *testing.T) {
	// Velocity virtual hosts, Forge's FML markers and Geyser's forward-hostname
	// all read the address field the client sent. Rewriting it by default
	// would silently break every one of them.
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	const sent = "play.example.com\x00FML2\x00"
	login(t, h.addr, sent, "Notch", 763)

	waitFor(t, func() bool {
		hs, ok := backend.lastHandshake()
		return ok && hs.ServerAddr == sent
	}, "backend never saw the original server address")

	hs, _ := backend.lastHandshake()
	if hs.Protocol != 763 {
		t.Errorf("protocol = %d, want 763", hs.Protocol)
	}
	if hs.ServerPort != 25565 {
		t.Errorf("port = %d, want 25565", hs.ServerPort)
	}
}

func TestStatusIsAnsweredWithoutTouchingBackend(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	// One handshake so far, from the health checker.
	backend.mu.Lock()
	before := len(backend.handshake)
	backend.mu.Unlock()

	for i := 0; i < 20; i++ {
		status := ping(t, h.addr, "play.example.com", 763)
		if online, max, _ := status.Players(); online != 3 || max != 100 {
			t.Fatalf("players = %d/%d, want the cached 3/100", online, max)
		}
	}

	backend.mu.Lock()
	after := len(backend.handshake)
	backend.mu.Unlock()

	// Absorbing pings is the point: twenty of them must not become twenty
	// backend connections. Only the health checker's own refreshes may appear.
	if grew := after - before; grew > 4 {
		t.Errorf("backend saw %d new connections during 20 pings; pings are not being absorbed", grew)
	}
}

func TestCachedStatusPreservesBackendFields(t *testing.T) {
	// A cached response must be the backend's own, not a reconstruction: a
	// modded client refuses to connect if forgeData goes missing.
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	status := ping(t, h.addr, "play.example.com", 763)
	if !strings.Contains(string(status.JSON()), "forgeData") {
		t.Errorf("cached status dropped forgeData: %s", status.JSON())
	}
	if status.VersionName() != "1.20.1" {
		t.Errorf("version = %q, want the backend's own 1.20.1", status.VersionName())
	}
}

func TestCacheRefreshPicksUpAnEditedMOTD(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	backend.setStatus("Brand new MOTD")

	waitFor(t, func() bool {
		return strings.Contains(string(ping(t, h.addr, "play.example.com", 763).JSON()), "Brand new MOTD")
	}, "the edited MOTD never reached players")
}

func TestOfflineBannerAndKick(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	backend.Close()
	h.waitForHealth(t, false)

	status := ping(t, h.addr, "play.example.com", 763)
	body := string(status.JSON())
	if !strings.Contains(body, "Down for maintenance") {
		t.Errorf("offline status = %s, want the configured MOTD", body)
	}
	if online, _, _ := status.Players(); online != 0 {
		t.Errorf("online = %d, want 0 while the backend is down", online)
	}

	// Echoing the client's protocol keeps the entry joinable, so the player
	// reads the maintenance message instead of a version-mismatch cross.
	var version struct {
		Protocol int32 `json:"protocol"`
	}
	if err := decodeMember(body, "version", &version); err != nil {
		t.Fatalf("decode version: %v", err)
	}
	if version.Protocol != 763 {
		t.Errorf("version.protocol = %d, want the client's own 763", version.Protocol)
	}

	// A player trying to join gets the kick message, not a bare disconnect.
	conn := login(t, h.addr, "play.example.com", "Notch", 763)
	r := newPacketReader(conn, mc.MaxClientFrame)
	frame, err := r.readFrame()
	if err != nil {
		t.Fatalf("read disconnect: %v", err)
	}
	reason, err := mc.NewBuf(frame.Payload).ReadString(4096)
	if err != nil {
		t.Fatalf("decode disconnect: %v", err)
	}
	if !strings.Contains(reason, "Come back soon") {
		t.Errorf("kick message = %q, want the configured text", reason)
	}
}

func TestLegacyPingIsAnsweredLocally(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	conn, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write([]byte{mc.LegacyPingID, 0x01}); err != nil {
		t.Fatalf("write: %v", err)
	}

	head := make([]byte, 3)
	if _, err := io.ReadFull(conn, head); err != nil {
		t.Fatalf("read legacy response: %v", err)
	}
	if head[0] != 0xFF {
		t.Errorf("first byte = %#02x, want 0xFF", head[0])
	}
	if units := int(head[1])<<8 | int(head[2]); units == 0 {
		t.Error("legacy response declared an empty payload")
	}
}

func TestMalformedHandshakeIsDroppedNotForwarded(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	backend.mu.Lock()
	before := len(backend.handshake)
	backend.mu.Unlock()

	// The BungeeCord forwarding spoof: a client claiming to be another
	// address. A backend on legacy forwarding would believe it.
	spoof := "play.example.com\x001.2.3.4\x00" +
		"0123456789abcdef0123456789abcdef\x00[]"

	conn, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(mc.BuildHandshake(763, spoof, 25565, mc.StateLogin)); err != nil {
		t.Fatalf("write: %v", err)
	}

	// The proxy must hang up rather than relay.
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Error("proxy replied to a spoofed handshake instead of dropping it")
	}

	backend.mu.Lock()
	after := len(backend.handshake)
	backend.mu.Unlock()
	if after > before+2 {
		t.Errorf("backend saw %d new handshakes; the spoof was forwarded", after-before)
	}

	counters := h.route("java").Counters.Snapshot()
	if counters.Drops["malformed"] == 0 {
		t.Errorf("no malformed drop recorded: %v", counters.Drops)
	}
}

func TestPerIPConnectionCap(t *testing.T) {
	backend := startFakeBackend(t, true)
	doc := tcpRouteDoc + "    limits:\n      max_conns_per_ip: 2\n"
	h := startProxy(t, doc, backend.addr())

	// Hold two connections open past the handshake so the slots stay taken.
	for i := 0; i < 2; i++ {
		login(t, h.addr, "play.example.com", "Player", 763)
	}
	waitFor(t, func() bool {
		total, _ := h.route("java").Guard.Open()
		return total >= 2
	}, "the first connections never registered against the cap")

	conn, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// The third is refused immediately, before it can send anything.
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Error("a connection past the per-IP cap was accepted")
	}

	waitFor(t, func() bool {
		return h.route("java").Counters.Snapshot().Drops["per_ip_limit"] > 0
	}, "no per_ip_limit drop was recorded")
}

func TestPassthroughStatusReachesBackend(t *testing.T) {
	backend := startFakeBackend(t, true)
	doc := strings.Replace(tcpRouteDoc, "mode: cache", "mode: passthrough", 1)
	h := startProxy(t, doc, backend.addr())

	backend.mu.Lock()
	before := len(backend.handshake)
	backend.mu.Unlock()

	status := ping(t, h.addr, "play.example.com", 763)
	if !strings.Contains(string(status.JSON()), "Real backend") {
		t.Errorf("status = %s, want the backend's own response", status.JSON())
	}

	backend.mu.Lock()
	after := len(backend.handshake)
	backend.mu.Unlock()
	if after == before {
		t.Error("passthrough mode did not forward the ping to the backend")
	}
}

func TestHostnameRoutingPicksTheRightBackend(t *testing.T) {
	survival := startFakeBackend(t, true)
	creative := startFakeBackend(t, true)

	doc := `
routes:
  - name: survival
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "BACKEND"
    hostnames: ["survival.example.com"]
    proxy_protocol: true
    status: {mode: cache, refresh: 50ms, timeout: 1s, failures_to_offline: 1}
  - name: creative
    listen: "127.0.0.1:0"
    proto: tcp
    backend: "` + creative.addr() + `"
    hostnames: ["*.creative.example.com"]
    proxy_protocol: true
    status: {mode: cache, refresh: 50ms, timeout: 1s, failures_to_offline: 1}
`
	h := startProxy(t, doc, survival.addr())

	login(t, h.addr, "eu.creative.example.com", "Builder", 763)
	waitFor(t, func() bool {
		return len(creative.loginNames()) == 1
	}, "the wildcard hostname did not reach the creative backend")

	if names := survival.loginNames(); len(names) != 0 {
		t.Errorf("survival backend saw %v, want no logins", names)
	}

	login(t, h.addr, "survival.example.com", "Miner", 763)
	waitFor(t, func() bool {
		return len(survival.loginNames()) == 1
	}, "the exact hostname did not reach the survival backend")
}

func TestUnroutableHostnameIsRefused(t *testing.T) {
	backend := startFakeBackend(t, true)
	doc := strings.Replace(tcpRouteDoc,
		"    proxy_protocol: true",
		"    proxy_protocol: true\n    hostnames: [\"play.example.com\"]", 1)
	h := startProxy(t, doc, backend.addr())

	conn, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Write(mc.BuildHandshake(763, "someone-elses-domain.com", 25565, mc.StateLogin)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Error("a connection for an unconfigured hostname was accepted")
	}

	waitFor(t, func() bool {
		return h.route("java").Counters.Snapshot().Drops["no_route"] > 0
	}, "no no_route drop was recorded")
}

func TestDenyList(t *testing.T) {
	backend := startFakeBackend(t, true)
	doc := tcpRouteDoc + "    limits:\n      deny: [\"127.0.0.0/8\", \"::1/128\"]\n"
	h := startProxy(t, doc, backend.addr())

	conn, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Error("a denied address was accepted")
	}
	waitFor(t, func() bool {
		return h.route("java").Counters.Snapshot().Drops["deny_list"] > 0
	}, "no deny_list drop was recorded")
}

func TestOversizedHandshakeIsRefused(t *testing.T) {
	backend := startFakeBackend(t, true)
	h := startProxy(t, tcpRouteDoc, backend.addr())

	conn, err := net.DialTimeout("tcp", h.addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// A length prefix far past any real handshake: an attempt to make the
	// proxy buffer memory for an unauthenticated peer.
	if _, err := conn.Write(mc.AppendVarInt(nil, 1<<20)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := conn.Write(make([]byte, 4096)); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Logf("write after refusal: %v", err) // the proxy may already have hung up
	}

	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Error("an oversized handshake was accepted")
	}
}
