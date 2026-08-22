package proxyproto

import (
	"bytes"
	"net/netip"
	"testing"
)

// The golden vectors below are assembled by hand from the specification's
// field table rather than from this package's own output, so a mistake in the
// encoder cannot quietly become the expected value.
func TestAppendGoldenIPv4TCP(t *testing.T) {
	src := netip.MustParseAddrPort("203.0.113.7:54321")
	dst := netip.MustParseAddrPort("10.0.0.5:25565")

	want := []byte{
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, // signature
		0x21,       // version 2, PROXY
		0x11,       // AF_INET, STREAM
		0x00, 0x0C, // 12-byte address block
		203, 0, 113, 7, // source address
		10, 0, 0, 5, // destination address
		0xD4, 0x31, // source port 54321
		0x63, 0xDD, // destination port 25565
	}

	got := Append(nil, src, dst, TransportStream)
	if !bytes.Equal(got, want) {
		t.Fatalf("Append =\n% x\nwant\n% x", got, want)
	}
	if len(got) != HeaderLen+addrLen4 {
		t.Errorf("length = %d, want %d", len(got), HeaderLen+addrLen4)
	}
}

func TestAppendGoldenIPv4UDP(t *testing.T) {
	// Bedrock and the voice-chat plugins ride on datagrams, so the transport
	// nibble must be DGRAM. Geyser rejects the header otherwise.
	got := Append(nil,
		netip.MustParseAddrPort("198.51.100.9:19132"),
		netip.MustParseAddrPort("10.0.0.5:19132"),
		TransportDgram)

	if got[13] != 0x12 {
		t.Errorf("family/transport byte = %#02x, want 0x12 (AF_INET, DGRAM)", got[13])
	}
}

func TestAppendGoldenIPv6TCP(t *testing.T) {
	src := netip.MustParseAddrPort("[2001:db8::1]:54321")
	dst := netip.MustParseAddrPort("[2001:db8::2]:25565")

	want := []byte{
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x21,       // version 2, PROXY
		0x21,       // AF_INET6, STREAM
		0x00, 0x24, // 36-byte address block
		0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
		0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
		0xD4, 0x31,
		0x63, 0xDD,
	}

	if got := Append(nil, src, dst, TransportStream); !bytes.Equal(got, want) {
		t.Fatalf("Append =\n% x\nwant\n% x", got, want)
	}
}

func TestAppendLocalGolden(t *testing.T) {
	want := []byte{
		0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
		0x20,       // version 2, LOCAL
		0x00,       // AF_UNSPEC, UNSPEC
		0x00, 0x00, // no address block
	}

	if got := AppendLocal(nil); !bytes.Equal(got, want) {
		t.Fatalf("AppendLocal =\n% x\nwant\n% x", got, want)
	}
}

func TestAppendUnmapsIPv4MappedSource(t *testing.T) {
	// Go hands back ::ffff:a.b.c.d for IPv4 clients on a dual-stack listener.
	// Emitting that as AF_INET6 would show backends a v6 address for a v4
	// player, and Geyser's whitelist check would then never match.
	got := Append(nil,
		netip.MustParseAddrPort("[::ffff:203.0.113.7]:54321"),
		netip.MustParseAddrPort("10.0.0.5:25565"),
		TransportStream)

	if got[13]>>4 != famInet {
		t.Fatalf("family = %#x, want AF_INET for a v4-mapped source", got[13]>>4)
	}
	h, err := Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if h.Src.Addr().String() != "203.0.113.7" {
		t.Errorf("Src = %v, want 203.0.113.7", h.Src.Addr())
	}
}

func TestAppendMixedFamiliesKeepsClientAddress(t *testing.T) {
	// A v6 player reaching a v4 backend. The header must stay internally
	// consistent, and the client address is the field that matters.
	src := netip.MustParseAddrPort("[2001:db8::1]:54321")
	got := Append(nil, src, netip.MustParseAddrPort("10.0.0.5:25565"), TransportStream)

	h, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if h.Src != src {
		t.Errorf("Src = %v, want %v", h.Src, src)
	}
	if !h.Dst.Addr().Is6() {
		t.Errorf("Dst = %v, want a v6 address matching the source family", h.Dst)
	}
	if h.Dst.Port() != 25565 {
		t.Errorf("Dst port = %d, want the real backend port 25565", h.Dst.Port())
	}
}

func TestAppendInvalidSourceFallsBackToLocal(t *testing.T) {
	// A zero AddrPort has no family to describe. A LOCAL header keeps the
	// stream well formed and lets the backend use the socket's peer address.
	got := Append(nil, netip.AddrPort{}, netip.MustParseAddrPort("10.0.0.5:25565"), TransportStream)

	h, err := Parse(got)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !h.Local {
		t.Error("Local = false, want true")
	}
}

func TestParseRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		src, dst string
		tp       Transport
	}{
		{"v4 stream", "203.0.113.7:54321", "10.0.0.5:25565", TransportStream},
		{"v4 dgram", "198.51.100.9:19132", "10.0.0.5:19132", TransportDgram},
		{"v6 stream", "[2001:db8::1]:54321", "[2001:db8::2]:25565", TransportStream},
		{"v6 dgram", "[2001:db8::1]:19132", "[2001:db8::2]:19132", TransportDgram},
	}

	for _, c := range cases {
		src, dst := netip.MustParseAddrPort(c.src), netip.MustParseAddrPort(c.dst)
		encoded := Append(nil, src, dst, c.tp)

		h, err := Parse(encoded)
		if err != nil {
			t.Errorf("%s: Parse: %v", c.name, err)
			continue
		}
		if h.Src != src || h.Dst != dst {
			t.Errorf("%s: got %v -> %v, want %v -> %v", c.name, h.Src, h.Dst, src, dst)
		}
		if h.Tp != c.tp {
			t.Errorf("%s: transport = %d, want %d", c.name, h.Tp, c.tp)
		}
		if h.Len != len(encoded) {
			t.Errorf("%s: Len = %d, want %d", c.name, h.Len, len(encoded))
		}
	}
}

func TestParseRejectsAndWaits(t *testing.T) {
	valid := Append(nil,
		netip.MustParseAddrPort("203.0.113.7:54321"),
		netip.MustParseAddrPort("10.0.0.5:25565"),
		TransportStream)

	// Every prefix must ask for more rather than half-decode.
	for n := 0; n < len(valid); n++ {
		if _, err := Parse(valid[:n]); err != ErrNeedMore {
			t.Errorf("prefix of %d bytes: got %v, want ErrNeedMore", n, err)
		}
	}

	// A stream that is not a PROXY header at all must be rejected as soon as
	// it diverges, so a plain Minecraft handshake is never mistaken for one.
	if _, err := Parse([]byte{0x10, 0x00, 0xF9}); err != ErrNoSignature {
		t.Errorf("minecraft handshake: got %v, want ErrNoSignature", err)
	}
	if _, err := Parse([]byte{0x0D, 0x0A, 0xFF}); err != ErrNoSignature {
		t.Errorf("diverging prefix: got %v, want ErrNoSignature", err)
	}

	bad := append([]byte(nil), valid...)
	bad[12] = 0x31 // version 3
	if _, err := Parse(bad); err != ErrMalformed {
		t.Errorf("bad version: got %v, want ErrMalformed", err)
	}

	bad = append([]byte(nil), valid...)
	bad[12] = 0x2F // unknown command
	if _, err := Parse(bad); err != ErrMalformed {
		t.Errorf("bad command: got %v, want ErrMalformed", err)
	}

	bad = append([]byte(nil), valid...)
	bad[13] = 0x21 // claims IPv6 but carries a 12-byte block
	if _, err := Parse(bad); err != ErrMalformed {
		t.Errorf("family/length mismatch: got %v, want ErrMalformed", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(Append(nil,
		netip.MustParseAddrPort("203.0.113.7:54321"),
		netip.MustParseAddrPort("10.0.0.5:25565"),
		TransportStream))
	f.Add(AppendLocal(nil))
	f.Add([]byte{0x10, 0x00, 0xF9, 0x05})

	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := Parse(data)
		if err != nil {
			return
		}
		if h.Len > len(data) {
			t.Fatalf("Len is %d, longer than the %d-byte input", h.Len, len(data))
		}
	})
}
