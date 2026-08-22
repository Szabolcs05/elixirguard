// Package raknet implements the small part of RakNet that Minecraft: Bedrock
// Edition uses before a connection exists.
//
// Only the unconnected handshake is modelled — pings, pongs and the two
// open-connection requests. Once a session is established the proxy relays
// datagrams opaquely, so the reliability layer, packet ordering and the game
// protocol itself are all outside this package.
//
// The reason to understand even this much is filtering. A UDP listener that
// allocates a session for any datagram is trivially exhausted by garbage
// traffic; requiring the first datagram to be a well-formed RakNet packet
// carrying the correct magic discards essentially all of it before any state
// is created.
package raknet

import (
	"encoding/binary"
)

// Magic is the constant every unconnected RakNet packet carries. It is not a
// secret and provides no security, but it is a cheap, precise way to tell
// Minecraft traffic from an arbitrary UDP flood.
var Magic = [16]byte{
	0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE,
	0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56, 0x78,
}

// Packet identifiers used before a session exists.
const (
	IDUnconnectedPing          = 0x01
	IDUnconnectedPingOpenConns = 0x02
	IDOpenConnectionRequest1   = 0x05
	IDOpenConnectionReply1     = 0x06
	IDOpenConnectionRequest2   = 0x07
	IDOpenConnectionReply2     = 0x08
	IDUnconnectedPong          = 0x1C
)

// flagValid marks a datagram belonging to an established session. Every online
// RakNet datagram sets it; no unconnected packet does.
const flagValid = 0x80

// MinPingLen is the smallest valid unconnected ping: id, timestamp, magic and
// the client GUID.
const MinPingLen = 1 + 8 + 16 + 8

// MinOpenRequest1Len is the smallest valid Open Connection Request 1: id,
// magic and the RakNet protocol version. Real ones are padded far beyond this
// because the padding is how the client discovers the path MTU.
const MinOpenRequest1Len = 1 + 16 + 1

// OpeningKind classifies the first datagram seen from an unknown source.
type OpeningKind int

// Kinds of opening datagram.
const (
	// OpeningInvalid means the datagram cannot start a Bedrock conversation
	// and no state should be allocated for its sender.
	OpeningInvalid OpeningKind = iota
	// OpeningPing is a server-list query, which the proxy may answer itself.
	OpeningPing
	// OpeningConnect is a genuine attempt to join.
	OpeningConnect
)

// ClassifyOpening inspects the first datagram from an address the proxy has
// not seen before.
//
// It is deliberately strict. A session table entry costs a socket and a
// goroutine, so nothing gets one until the sender has proved it speaks RakNet.
// Datagrams belonging to an established session are rejected here too: a
// sender whose first packet claims to continue a conversation that never
// started is either spoofed or stale.
func ClassifyOpening(b []byte) OpeningKind {
	if len(b) == 0 {
		return OpeningInvalid
	}
	switch b[0] {
	case IDUnconnectedPing, IDUnconnectedPingOpenConns:
		if len(b) >= MinPingLen && hasMagic(b, 9) {
			return OpeningPing
		}
	case IDOpenConnectionRequest1:
		if len(b) >= MinOpenRequest1Len && hasMagic(b, 1) {
			return OpeningConnect
		}
	case IDOpenConnectionRequest2:
		// Request 2 legitimately follows Request 1, but only within a session
		// this proxy already tracks. Arriving first, it is not something to
		// open a session for.
		return OpeningInvalid
	}
	return OpeningInvalid
}

// IsConnected reports whether a datagram belongs to an established session.
func IsConnected(b []byte) bool {
	return len(b) > 0 && b[0]&flagValid != 0
}

// hasMagic reports whether the magic constant appears at the given offset.
func hasMagic(b []byte, off int) bool {
	if len(b) < off+len(Magic) {
		return false
	}
	return [16]byte(b[off:off+16]) == Magic
}

// Ping is a decoded unconnected ping.
type Ping struct {
	// Time is the client's clock reading. The pong must echo it verbatim, or
	// the client discards the reply and shows the server as unreachable.
	Time int64
	// GUID identifies the client instance.
	GUID uint64
}

// ParsePing decodes an unconnected ping, reporting false if b is not one.
func ParsePing(b []byte) (Ping, bool) {
	if len(b) < MinPingLen {
		return Ping{}, false
	}
	if b[0] != IDUnconnectedPing && b[0] != IDUnconnectedPingOpenConns {
		return Ping{}, false
	}
	if !hasMagic(b, 9) {
		return Ping{}, false
	}
	return Ping{
		Time: int64(binary.BigEndian.Uint64(b[1:9])),
		GUID: binary.BigEndian.Uint64(b[25:33]),
	}, true
}

// BuildPing encodes an unconnected ping. The health checker sends one to learn
// whether a Bedrock backend is alive and what it is advertising.
func BuildPing(now int64, guid uint64) []byte {
	b := make([]byte, 0, MinPingLen)
	b = append(b, IDUnconnectedPing)
	b = binary.BigEndian.AppendUint64(b, uint64(now))
	b = append(b, Magic[:]...)
	return binary.BigEndian.AppendUint64(b, guid)
}

// BuildPong encodes an unconnected pong carrying a server-info string.
func BuildPong(pingTime int64, serverGUID uint64, info string) []byte {
	b := make([]byte, 0, 1+8+8+16+2+len(info))
	b = append(b, IDUnconnectedPong)
	b = binary.BigEndian.AppendUint64(b, uint64(pingTime))
	b = binary.BigEndian.AppendUint64(b, serverGUID)
	b = append(b, Magic[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(info)))
	return append(b, info...)
}

// ParsePong decodes an unconnected pong, returning the echoed ping time, the
// server's GUID and its info string.
func ParsePong(b []byte) (pingTime int64, serverGUID uint64, info string, ok bool) {
	const fixed = 1 + 8 + 8 + 16 + 2
	if len(b) < fixed || b[0] != IDUnconnectedPong || !hasMagic(b, 17) {
		return 0, 0, "", false
	}
	n := int(binary.BigEndian.Uint16(b[33:35]))
	if len(b) < fixed+n {
		return 0, 0, "", false
	}
	return int64(binary.BigEndian.Uint64(b[1:9])),
		binary.BigEndian.Uint64(b[9:17]),
		string(b[fixed : fixed+n]),
		true
}

// ConnectProtocol reports the RakNet protocol version carried by an Open
// Connection Request 1.
//
// This is RakNet's own version number, not Minecraft's. It moves rarely and
// only tracks Bedrock releases loosely, so it is worth recording as a coarse
// signal and worth labelling as exactly what it is — the client's actual game
// version is not present anywhere in the unconnected handshake.
func ConnectProtocol(b []byte) (byte, bool) {
	if len(b) < MinOpenRequest1Len || b[0] != IDOpenConnectionRequest1 || !hasMagic(b, 1) {
		return 0, false
	}
	return b[17], true
}
