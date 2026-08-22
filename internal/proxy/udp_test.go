package proxy

import (
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
	"github.com/Szabolcs05/elixirguard/internal/raknet"
)

// fakeUDPBackend stands in for a Geyser instance or a voice-chat server.
//
// It answers unconnected pings so the health checker has something to talk to,
// decodes any PROXY header the proxy prepends, and echoes payloads so a test
// can prove the relay carries traffic in both directions.
type fakeUDPBackend struct {
	conn      *net.UDPConn
	speaksRak bool
	info      string

	mu       sync.Mutex
	proxied  []proxyproto.Header
	payloads [][]byte
	// headers counts PROXY headers on session traffic only. Health probes
	// carry one too when the route is configured for it, and counting those
	// would conflate the proxy's own bookkeeping with a player's datagrams.
	headers int

	wg     sync.WaitGroup
	closed chan struct{}
}

func startFakeUDPBackend(t *testing.T, speaksRakNet bool) *fakeUDPBackend {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}

	b := &fakeUDPBackend{
		conn:      conn,
		speaksRak: speaksRakNet,
		info:      raknet.DefaultInfo("Real bedrock backend", 3, 100).String(),
		closed:    make(chan struct{}),
	}
	b.wg.Add(1)
	go b.serve()
	t.Cleanup(b.Close)
	return b
}

func (b *fakeUDPBackend) addr() string { return b.conn.LocalAddr().String() }

func (b *fakeUDPBackend) serve() {
	defer b.wg.Done()

	buf := make([]byte, 4096)
	for {
		n, from, err := b.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]

		headed := false
		if h, err := proxyproto.Parse(pkt); err == nil {
			headed = true
			b.mu.Lock()
			b.proxied = append(b.proxied, *h)
			b.mu.Unlock()
			pkt = pkt[h.Len:]
		}

		if b.speaksRak {
			if ping, ok := raknet.ParsePing(pkt); ok {
				// A health probe, not session traffic.
				b.mu.Lock()
				info := b.info
				b.mu.Unlock()
				_, _ = b.conn.WriteToUDPAddrPort(raknet.BuildPong(ping.Time, 1234, info), from)
				continue
			}
		}

		if headed {
			b.mu.Lock()
			b.headers++
			b.mu.Unlock()
		}

		b.mu.Lock()
		b.payloads = append(b.payloads, append([]byte(nil), pkt...))
		b.mu.Unlock()

		// Echo so the return path is observable from the client side.
		_, _ = b.conn.WriteToUDPAddrPort(pkt, from)
	}
}

func (b *fakeUDPBackend) setInfo(motd string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.info = raknet.DefaultInfo(motd, 3, 100).String()
}

func (b *fakeUDPBackend) headerCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.headers
}

func (b *fakeUDPBackend) lastProxy() (proxyproto.Header, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.proxied) == 0 {
		return proxyproto.Header{}, false
	}
	return b.proxied[len(b.proxied)-1], true
}

func (b *fakeUDPBackend) payloadCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.payloads)
}

func (b *fakeUDPBackend) Close() {
	select {
	case <-b.closed:
		return
	default:
		close(b.closed)
	}
	_ = b.conn.Close()
	b.wg.Wait()
}

const bedrockDoc = `
routes:
  - name: bedrock
    listen: "127.0.0.1:0"
    proto: udp
    backend: "BACKEND"
    raknet: true
    proxy_protocol: {mode: every}
    status:
      mode: cache
      refresh: 50ms
      timeout: 1s
      failures_to_offline: 1
      offline:
        motd: "Bedrock is down"
    limits:
      pong_per_second: 5
`

const voiceDoc = `
routes:
  - name: voicechat
    listen: "127.0.0.1:0"
    proto: udp
    backend: "BACKEND"
    raknet: false
    proxy_protocol: {mode: none}
    status: {mode: passthrough}
    limits:
      idle_timeout: 200ms
`

// udpClient is a connected socket for talking to a proxy listener.
func udpClient(t *testing.T, addr string) *net.UDPConn {
	t.Helper()

	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	return conn
}

func TestBedrockPingIsAnsweredByTheProxy(t *testing.T) {
	backend := startFakeUDPBackend(t, true)
	h := startProxy(t, bedrockDoc, backend.addr())

	conn := udpClient(t, h.udpAddr("bedrock"))

	const nonce = int64(0xABCDEF)
	if _, err := conn.Write(raknet.BuildPing(nonce, 42)); err != nil {
		t.Fatalf("write ping: %v", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read pong: %v", err)
	}

	echoed, _, raw, ok := raknet.ParsePong(buf[:n])
	if !ok {
		t.Fatalf("reply was not a pong: % x", buf[:n])
	}
	// A client discards a reply whose timestamp is not its own, so echoing it
	// is what makes the server appear reachable at all.
	if echoed != nonce {
		t.Errorf("echoed time = %d, want %d", echoed, nonce)
	}

	info, ok := raknet.ParseServerInfo(raw)
	if !ok {
		t.Fatalf("unparseable server info %q", raw)
	}
	if info.MOTD != "Real bedrock backend" {
		t.Errorf("MOTD = %q, want the backend's own", info.MOTD)
	}

	// The advertised ports must be the proxy's. Passing the backend's through
	// would hand a client the origin address the proxy exists to hide.
	proxyPort, _ := addrPortOf(conn.RemoteAddr())
	if info.PortV4 != int(proxyPort.Port()) {
		t.Errorf("advertised port = %d, want the proxy's %d", info.PortV4, proxyPort.Port())
	}

	// No session should exist: a ping is answered and forgotten.
	if got := h.udp["bedrock"].Sessions(); got != 0 {
		t.Errorf("%d sessions after a ping, want 0", got)
	}
}

func TestBedrockOfflineBanner(t *testing.T) {
	backend := startFakeUDPBackend(t, true)
	h := startProxy(t, bedrockDoc, backend.addr())

	backend.Close()
	h.waitForHealth(t, false)

	conn := udpClient(t, h.udpAddr("bedrock"))
	if _, err := conn.Write(raknet.BuildPing(1, 2)); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read pong: %v", err)
	}
	_, _, raw, ok := raknet.ParsePong(buf[:n])
	if !ok {
		t.Fatalf("reply was not a pong: % x", buf[:n])
	}
	info, _ := raknet.ParseServerInfo(raw)
	if info.MOTD != "Bedrock is down" {
		t.Errorf("MOTD = %q, want the configured offline banner", info.MOTD)
	}
	if info.Online != 0 {
		t.Errorf("online = %d, want 0 while the backend is down", info.Online)
	}
}

func TestBedrockPingRefreshPicksUpAnEditedMOTD(t *testing.T) {
	backend := startFakeUDPBackend(t, true)
	h := startProxy(t, bedrockDoc, backend.addr())

	backend.setInfo("Edited bedrock MOTD")

	waitFor(t, func() bool {
		conn := udpClient(t, h.udpAddr("bedrock"))
		if _, err := conn.Write(raknet.BuildPing(7, 8)); err != nil {
			return false
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return false
		}
		_, _, raw, ok := raknet.ParsePong(buf[:n])
		return ok && strings.Contains(raw, "Edited bedrock MOTD")
	}, "the edited Bedrock MOTD never reached clients")
}

func TestBedrockConnectOpensSessionWithProxyHeader(t *testing.T) {
	backend := startFakeUDPBackend(t, true)
	h := startProxy(t, bedrockDoc, backend.addr())

	conn := udpClient(t, h.udpAddr("bedrock"))

	// A padded Open Connection Request 1, as a real client sends to probe MTU.
	req := append([]byte{raknet.IDOpenConnectionRequest1}, raknet.Magic[:]...)
	req = append(req, 11)
	req = append(req, make([]byte, 200)...)

	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, 4096)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}

	hdr, ok := backend.lastProxy()
	if !ok {
		t.Fatal("backend received no PROXY header on the datagram")
	}
	if hdr.Tp != proxyproto.TransportDgram {
		t.Errorf("transport = %d, want DGRAM on a udp route", hdr.Tp)
	}
	local, _ := addrPortOf(conn.LocalAddr())
	if hdr.Src.Port() != local.Port() {
		t.Errorf("PROXY source = %v, want the client's own address %v", hdr.Src, local)
	}

	waitFor(t, func() bool { return h.udp["bedrock"].Sessions() == 1 },
		"the connect request did not open a session")
}

func TestProxyHeaderRepeatsOnEveryDatagram(t *testing.T) {
	// Which of "first" and "every" a backend wants is not settled by the PROXY
	// specification, so the mode is configurable. This asserts the configured
	// mode is actually honoured.
	backend := startFakeUDPBackend(t, true)
	h := startProxy(t, bedrockDoc, backend.addr())

	conn := udpClient(t, h.udpAddr("bedrock"))
	req := append([]byte{raknet.IDOpenConnectionRequest1}, raknet.Magic[:]...)
	req = append(req, 11, 0, 0, 0)

	const datagrams = 5
	for i := 0; i < datagrams; i++ {
		if _, err := conn.Write(req); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		buf := make([]byte, 4096)
		if _, err := conn.Read(buf); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}

	if got := backend.headerCount(); got < datagrams {
		t.Errorf("backend saw %d headers across %d datagrams; mode \"every\" was not honoured",
			got, datagrams)
	}
}

func TestProxyHeaderSentOnceInFirstMode(t *testing.T) {
	backend := startFakeUDPBackend(t, true)
	doc := strings.Replace(bedrockDoc, "{mode: every}", "{mode: first}", 1)
	h := startProxy(t, doc, backend.addr())

	conn := udpClient(t, h.udpAddr("bedrock"))
	req := append([]byte{raknet.IDOpenConnectionRequest1}, raknet.Magic[:]...)
	req = append(req, 11, 0, 0, 0)

	for i := 0; i < 5; i++ {
		if _, err := conn.Write(req); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		buf := make([]byte, 4096)
		if _, err := conn.Read(buf); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}

	if got := backend.headerCount(); got != 1 {
		t.Errorf("backend saw %d headers, want exactly 1 in \"first\" mode", got)
	}
}

func TestFloodTrafficNeverAllocatesASession(t *testing.T) {
	// The reason the RakNet check exists: garbage must be discarded before any
	// state is created for its sender.
	backend := startFakeUDPBackend(t, true)
	h := startProxy(t, bedrockDoc, backend.addr())

	junk := [][]byte{
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		{0x00},
		{0x84, 0x01, 0x02, 0x03}, // claims to continue a session that never began
		make([]byte, 1400),       // a plain amplification-style payload
	}

	for _, pkt := range junk {
		conn := udpClient(t, h.udpAddr("bedrock"))
		if _, err := conn.Write(pkt); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 64)
		if _, err := conn.Read(buf); err == nil {
			t.Errorf("proxy replied to junk % x", pkt[:min(8, len(pkt))])
		} else if !isTimeout(err) && !errors.Is(err, net.ErrClosed) {
			t.Logf("read after junk: %v", err)
		}
	}

	if got := h.udp["bedrock"].Sessions(); got != 0 {
		t.Errorf("%d sessions allocated for junk traffic, want 0", got)
	}
	waitFor(t, func() bool {
		return h.route("bedrock").Counters.Snapshot().Drops["raknet_invalid"] >= uint64(len(junk))
	}, "junk datagrams were not recorded as raknet_invalid drops")

	if n := backend.payloadCount(); n != 0 {
		t.Errorf("backend received %d junk payloads, want 0", n)
	}
}

func TestPongRateLimiting(t *testing.T) {
	// The pong is larger than the ping, so an unbounded responder is an
	// amplification reflector.
	backend := startFakeUDPBackend(t, true)
	h := startProxy(t, bedrockDoc, backend.addr())

	conn := udpClient(t, h.udpAddr("bedrock"))

	const sent = 40
	for i := 0; i < sent; i++ {
		if _, err := conn.Write(raknet.BuildPing(int64(i), 1)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	answered := 0
	buf := make([]byte, 4096)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if _, _, _, ok := raknet.ParsePong(buf[:n]); ok {
			answered++
		}
	}

	// The configured burst is 5 per second; a handful of extra refills during
	// the test is expected, but nowhere near all 40.
	if answered >= sent {
		t.Errorf("answered %d of %d pings; the rate limit did nothing", answered, sent)
	}
	if answered == 0 {
		t.Error("answered no pings at all; the limiter is refusing legitimate traffic")
	}
	waitFor(t, func() bool {
		return h.route("bedrock").Counters.Snapshot().Drops["rate_limited"] > 0
	}, "no rate_limited drop was recorded")
}

func TestVoiceChatRelaysWithoutAProxyHeader(t *testing.T) {
	// Simple Voice Chat and Plasmo Voice identify a player by a secret
	// negotiated over the plugin channel, not by IP. They neither need nor
	// understand a PROXY header, and prepending one would corrupt the packet.
	backend := startFakeUDPBackend(t, false)
	h := startProxy(t, voiceDoc, backend.addr())

	conn := udpClient(t, h.udpAddr("voicechat"))

	payload := []byte("opus frame goes here")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Errorf("echo = %q, want %q", buf[:n], payload)
	}
	if got := backend.headerCount(); got != 0 {
		t.Errorf("backend saw %d PROXY headers on a plain relay, want 0", got)
	}
}

func TestIdleSessionsAreEvicted(t *testing.T) {
	backend := startFakeUDPBackend(t, false)
	h := startProxy(t, voiceDoc, backend.addr())

	conn := udpClient(t, h.udpAddr("voicechat"))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 128)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read: %v", err)
	}

	waitFor(t, func() bool { return h.udp["voicechat"].Sessions() == 1 },
		"the session never appeared")

	// A session holds a socket and a goroutine, so one that has gone quiet has
	// to be reclaimed or the table grows without bound.
	waitFor(t, func() bool { return h.udp["voicechat"].Sessions() == 0 },
		"the idle session was never evicted")

	if open := h.route("voicechat").Counters.Snapshot().Open; open != 0 {
		t.Errorf("open gauge = %d after eviction, want 0", open)
	}
	total, ips := h.route("voicechat").Guard.Open()
	if total != 0 || ips != 0 {
		t.Errorf("guard still holds %d slots across %d addresses after eviction", total, ips)
	}
}

func TestUDPDenyList(t *testing.T) {
	backend := startFakeUDPBackend(t, false)
	doc := voiceDoc + "      deny: [\"127.0.0.0/8\", \"::1/128\"]\n"
	h := startProxy(t, doc, backend.addr())

	conn := udpClient(t, h.udpAddr("voicechat"))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 128)
	if _, err := conn.Read(buf); err == nil {
		t.Error("a denied address was relayed")
	}
	waitFor(t, func() bool {
		return h.route("voicechat").Counters.Snapshot().Drops["deny_list"] > 0
	}, "no deny_list drop was recorded")
	if got := h.udp["voicechat"].Sessions(); got != 0 {
		t.Errorf("%d sessions for a denied address, want 0", got)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
