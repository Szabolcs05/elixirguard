package raknet

import (
	"encoding/binary"
	"net/netip"
)

// The open-connection exchange, modelled only as far as the diagnostic needs.
//
// The proxy itself relays these packets opaquely; it never builds one. They
// exist here so "elixirguard check backend" can complete a real two-datagram
// handshake against a backend, which is the only way to tell whether it wants
// a PROXY header on every datagram or just the opening one. A single ping
// cannot distinguish the two, and the difference decides whether Bedrock
// players can connect at all.

// Reply1 is the server's answer to an Open Connection Request 1.
type Reply1 struct {
	ServerGUID uint64
	MTU        uint16
	// Cookie is present only when the server enabled security, which current
	// Bedrock servers do. It has to be echoed back in Request 2.
	Cookie    []byte
	HasCookie bool
}

// BuildOpenConnectionRequest1 builds a request padded so the whole packet is
// total bytes. The padding is the MTU probe: its length is the message.
func BuildOpenConnectionRequest1(protocol byte, total int) []byte {
	b := make([]byte, 0, total)
	b = append(b, IDOpenConnectionRequest1)
	b = append(b, Magic[:]...)
	b = append(b, protocol)
	if pad := total - len(b); pad > 0 {
		b = append(b, make([]byte, pad)...)
	}
	return b
}

// ParseOpenConnectionReply1 decodes the server's reply.
func ParseOpenConnectionReply1(b []byte) (Reply1, bool) {
	// id(1) magic(16) guid(8) security(1) [cookie(4)] mtu(2)
	const fixed = 1 + 16 + 8 + 1 + 2
	if len(b) < fixed || b[0] != IDOpenConnectionReply1 || !hasMagic(b, 1) {
		return Reply1{}, false
	}

	r := Reply1{ServerGUID: binary.BigEndian.Uint64(b[17:25])}
	if b[25] != 0 {
		if len(b) < fixed+4 {
			return Reply1{}, false
		}
		r.Cookie = b[26:30]
		r.HasCookie = true
	}
	r.MTU = binary.BigEndian.Uint16(b[len(b)-2:])
	return r, true
}

// BuildOpenConnectionRequest2 continues the exchange.
func BuildOpenConnectionRequest2(reply Reply1, server netip.AddrPort, mtu int) []byte {
	b := []byte{IDOpenConnectionRequest2}
	b = append(b, Magic[:]...)
	if reply.HasCookie {
		b = append(b, reply.Cookie...)
		b = append(b, 0) // the client does not offer its own security
	}
	b = append(b, encodeAddress(server)...)
	b = binary.BigEndian.AppendUint16(b, uint16(mtu))
	return binary.BigEndian.AppendUint64(b, 0x454C495849524744) // "ELIXIRGD"
}

// IsOpenConnectionReply2 reports whether the datagram completes the exchange.
func IsOpenConnectionReply2(b []byte) bool {
	return len(b) > 0 && b[0] == IDOpenConnectionReply2 && hasMagic(b, 1)
}

// encodeAddress writes RakNet's address form: a version byte, the address, and
// a big-endian port.
func encodeAddress(ap netip.AddrPort) []byte {
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		v4 := addr.As4()
		out := []byte{4}
		// RakNet stores IPv4 octets complemented.
		for _, o := range v4 {
			out = append(out, ^o)
		}
		return binary.BigEndian.AppendUint16(out, ap.Port())
	}
	v6 := addr.As16()
	out := []byte{6, 0, 23} // family AF_INET6 as RakNet writes it
	out = binary.BigEndian.AppendUint16(out, ap.Port())
	out = append(out, 0, 0, 0, 0)
	out = append(out, v6[:]...)
	return append(out, 0, 0, 0, 0)
}
