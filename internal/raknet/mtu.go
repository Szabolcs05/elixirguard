package raknet

// TrimRequest1Padding shortens an Open Connection Request 1 by n bytes.
//
// The padding on that packet is not data — its *length* is the MTU probe. A
// client pads the datagram to the largest size it believes the path carries,
// and the server replies with an MTU derived from the size it received.
//
// A proxy that prepends a PROXY protocol header therefore inflates every
// probe by the header's length, and the server answers with an MTU larger
// than the client asked for. RakNet clients reject that as a protocol
// violation, so the connection dies during the handshake even though pings
// and every other packet pass through perfectly.
//
// Removing exactly the header's worth of padding keeps the arithmetic honest
// in both directions: the server negotiates an MTU the client can carry, and
// that MTU plus the header still fits the proxy's own path to the backend.
//
// Only Open Connection Request 1 is affected. Every other RakNet packet
// carries meaning in its bytes rather than its length, so trimming one would
// corrupt it.
func TrimRequest1Padding(b []byte, n int) []byte {
	if n <= 0 || len(b) < MinOpenRequest1Len || b[0] != IDOpenConnectionRequest1 {
		return b
	}
	if !hasMagic(b, 1) {
		return b
	}
	// Never shorten below a valid packet. A probe that small has nothing left
	// to give, and emitting a malformed request would be worse than a slightly
	// optimistic MTU.
	if len(b)-n < MinOpenRequest1Len {
		return b
	}
	return b[:len(b)-n]
}
