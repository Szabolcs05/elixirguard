package raknet

import "testing"

func request1(total int) []byte {
	b := append([]byte{IDOpenConnectionRequest1}, Magic[:]...)
	b = append(b, 11)
	return append(b, make([]byte, total-len(b))...)
}

func TestTrimRequest1Padding(t *testing.T) {
	// The length is the MTU probe, so trimming the header's worth of padding
	// is what keeps the negotiated MTU honest once a header is prepended.
	pkt := request1(1200)

	got := TrimRequest1Padding(pkt, 28)
	if len(got) != 1172 {
		t.Errorf("length = %d, want 1172", len(got))
	}
	// The meaningful prefix must survive untouched.
	if got[0] != IDOpenConnectionRequest1 || !hasMagic(got, 1) || got[17] != 11 {
		t.Error("trimming damaged the packet header")
	}
	if ClassifyOpening(got) != OpeningConnect {
		t.Error("the trimmed packet no longer classifies as a connect request")
	}
}

func TestTrimRequest1PaddingLeavesOtherPacketsAlone(t *testing.T) {
	// Every other RakNet packet carries meaning in its bytes, not its length.
	ping := BuildPing(1, 2)
	if got := TrimRequest1Padding(ping, 28); len(got) != len(ping) {
		t.Errorf("an unconnected ping was trimmed from %d to %d bytes", len(ping), len(got))
	}

	connected := []byte{0x84, 0x01, 0x02, 0x03}
	if got := TrimRequest1Padding(connected, 28); len(got) != len(connected) {
		t.Error("a session datagram was trimmed")
	}

	// A request with the wrong magic is not ours to touch.
	bad := request1(600)
	bad[5] ^= 0xFF
	if got := TrimRequest1Padding(bad, 28); len(got) != len(bad) {
		t.Error("a packet with bad magic was trimmed")
	}
}

func TestTrimRequest1PaddingRefusesToUnderrun(t *testing.T) {
	// Emitting a malformed request would be worse than a slightly optimistic
	// MTU, so a probe with nothing left to give is passed through unchanged.
	small := request1(MinOpenRequest1Len + 4)
	if got := TrimRequest1Padding(small, 28); len(got) != len(small) {
		t.Errorf("length = %d, want the packet left alone at %d", len(got), len(small))
	}
	if got := TrimRequest1Padding(request1(600), 0); len(got) != 600 {
		t.Error("trimming by zero changed the packet")
	}
	if got := TrimRequest1Padding(nil, 28); got != nil {
		t.Error("nil input was altered")
	}
}
