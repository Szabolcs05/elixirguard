package mc

import (
	"strings"
)

// Connection states requested by the handshake's next-state field.
const (
	StateStatus   = 1
	StateLogin    = 2
	StateTransfer = 3 // 1.20.5+, behaves like Login for our purposes
)

// MaxHandshakeFrame bounds the handshake packet. A real handshake is well
// under 300 bytes; anything approaching this is either a broken client or an
// attempt to make us buffer memory on an unauthenticated connection.
const MaxHandshakeFrame = 4096

// MaxHostLen is the protocol limit on the handshake's server-address field.
const MaxHostLen = 255

// MaxNameLen bounds a username. Mojang caps names at 16 characters, all ASCII.
const MaxNameLen = 16

// Handshake is the first packet of every Minecraft connection.
type Handshake struct {
	Protocol   int32
	ServerAddr string // exactly as the client sent it, NUL-delimited extras included
	ServerPort uint16
	NextState  int32

	// Host is ServerAddr reduced to a routing key: extras stripped, trailing
	// dot removed, lowercased.
	Host string

	// Extras are the NUL-delimited fields the client appended to ServerAddr.
	Extras []string

	// Raw is the complete framed packet. The proxy replays these bytes to the
	// backend unmodified so that virtual-host routing on Velocity, Paper and
	// Geyser continues to see what the client actually sent.
	Raw []byte
}

// forgeMarkers are the NUL-delimited suffixes Forge appends to the server
// address. They are benign and must not be mistaken for a spoofing attempt.
var forgeMarkers = map[string]bool{
	"":      true, // a trailing NUL leaves an empty final field
	"FML":   true,
	"FML2":  true,
	"FML3":  true,
	"FORGE": true,
}

// ParseHandshake decodes a handshake from b.
//
// It returns ErrNeedMore if b does not yet hold the whole packet, and
// ErrMalformed if the packet is invalid or carries a forged IP-forwarding
// payload. On success the Handshake's Raw field aliases b.
func ParseHandshake(b []byte) (*Handshake, error) {
	r := NewBuf(b)

	frameLen, err := r.ReadVarInt()
	if err != nil {
		return nil, err
	}
	if frameLen <= 0 || frameLen > MaxHandshakeFrame {
		return nil, ErrMalformed
	}
	headerLen := r.Pos()
	// Wait for the whole frame before decoding, so Raw is exact and a partial
	// read can never be mistaken for a short packet.
	if len(b)-headerLen < int(frameLen) {
		return nil, ErrNeedMore
	}

	id, err := r.ReadVarInt()
	if err != nil {
		return nil, err
	}
	if id != 0x00 {
		return nil, ErrMalformed
	}

	h := &Handshake{}
	// The protocol number is not validated. It is just a label: vanilla
	// accepts anything, and -1 is the established convention for "I am only
	// pinging, do not judge my version" that ping tools and this proxy's own
	// health checker both send. Rejecting it would break chaining two proxies.
	if h.Protocol, err = r.ReadVarInt(); err != nil {
		return nil, err
	}
	if h.ServerAddr, err = r.ReadString(MaxHostLen); err != nil {
		return nil, err
	}
	if h.ServerPort, err = r.ReadUint16(); err != nil {
		return nil, err
	}
	// The next-state value is deliberately not checked against a fixed set.
	// Mojang has added one before — transfer, in 1.20.5 — and a proxy that
	// rejects an unfamiliar value would stop a future Minecraft release from
	// connecting at all, on a version this binary predates. An unknown state
	// is relayed to the backend, which is the party that knows what it means.
	if h.NextState, err = r.ReadVarInt(); err != nil {
		return nil, err
	}

	h.Host, h.Extras = splitHost(h.ServerAddr)
	if !extrasAreBenign(h.Extras) {
		// The client appended fields only a proxy is supposed to add. This is
		// the BungeeCord IP-forwarding spoof, "host\x00ip\x00uuid\x00props";
		// a backend running legacy forwarding would trust it verbatim.
		return nil, ErrMalformed
	}

	h.Raw = b[:headerLen+int(frameLen)]
	return h, nil
}

// splitHost separates the routing hostname from any NUL-delimited extras.
func splitHost(addr string) (host string, extras []string) {
	parts := strings.Split(addr, "\x00")
	host = normalizeHost(parts[0])
	if len(parts) > 1 {
		extras = parts[1:]
	}
	return host, extras
}

// normalizeHost reduces a server address to a stable routing key.
func normalizeHost(h string) string {
	h = strings.TrimSuffix(h, ".") // clients following an SRV record send an FQDN
	return strings.ToLower(h)
}

// extrasAreBenign reports whether every NUL-delimited extra is a known Forge
// marker. Anything else is treated as a forwarding-payload injection.
func extrasAreBenign(extras []string) bool {
	for _, e := range extras {
		if !forgeMarkers[e] {
			return false
		}
	}
	return true
}

// IsStatus reports whether the handshake asks for a server-list ping — the
// only state the proxy ever answers on the backend's behalf.
func (h *Handshake) IsStatus() bool {
	return h.NextState == StateStatus
}

// IsLogin reports whether the handshake should be relayed to the backend.
//
// Everything that is not a status request is relayed, including next-state
// values this proxy does not recognise. Relaying an unknown state costs a
// backend connection that the backend then refuses; guessing that it meant
// "status" and answering it here would silently break a real player.
func (h *Handshake) IsLogin() bool {
	return !h.IsStatus()
}

// LoginStart is the client's opening packet in the Login state.
type LoginStart struct {
	Name    string
	UUID    [16]byte
	HasUUID bool

	// Raw is the complete framed packet, replayed to the backend unmodified.
	Raw []byte
}

// MaxLoginStartFrame bounds the Login Start packet. On 1.19 and 1.19.2 it may
// carry an RSA public key and signature, so it is larger than a handshake.
const MaxLoginStartFrame = 8192

// ParseLoginStart decodes the Login Start packet for the given protocol
// version.
//
// Only Name is required to succeed. The UUID and the 1.19-era signature block
// are decoded on a best-effort basis: they exist for statistics, and a client
// whose trailer we cannot parse should still be allowed to play.
func ParseLoginStart(b []byte, protocol int32) (*LoginStart, error) {
	r := NewBuf(b)

	frameLen, err := r.ReadVarInt()
	if err != nil {
		return nil, err
	}
	if frameLen <= 0 || frameLen > MaxLoginStartFrame {
		return nil, ErrMalformed
	}
	headerLen := r.Pos()
	if len(b)-headerLen < int(frameLen) {
		return nil, ErrNeedMore
	}

	id, err := r.ReadVarInt()
	if err != nil {
		return nil, err
	}
	if id != 0x00 {
		return nil, ErrMalformed
	}

	ls := &LoginStart{Raw: b[:headerLen+int(frameLen)]}
	// Mojang caps names at 16 characters; allowing 4 bytes each means a client
	// sending multi-byte junk is rejected by ValidName rather than by a decode
	// error, which would be indistinguishable from a truncated packet.
	if ls.Name, err = r.ReadString(MaxNameLen * 4); err != nil {
		return nil, err
	}

	ls.parseTrailer(r, protocol)
	return ls, nil
}

// Protocol versions at which the Login Start trailer changed shape.
const (
	protoV1_19   = 759 // adds the optional signature block
	protoV1_19_1 = 760 // adds the optional UUID after the signature block
	protoV1_19_3 = 761 // drops the signature block, keeps the optional UUID
	protoV1_20_2 = 764 // UUID becomes mandatory
)

// parseTrailer decodes whatever follows the username. The layout changed three
// times across 1.19 and 1.20, so every step is best-effort: any failure simply
// leaves the UUID unset.
func (ls *LoginStart) parseTrailer(r *Buf, protocol int32) {
	if protocol < protoV1_19 {
		return // username only
	}

	if protocol < protoV1_19_3 {
		// Optional signature block: timestamp, public key, signature.
		has, err := r.ReadBool()
		if err != nil {
			return
		}
		if has {
			if _, err := r.ReadInt64(); err != nil {
				return
			}
			if _, err := r.ReadBytes(1 << 12); err != nil {
				return
			}
			if _, err := r.ReadBytes(1 << 12); err != nil {
				return
			}
		}
		if protocol < protoV1_19_1 {
			return // 1.19.0 stops here; the UUID field does not exist yet
		}
	}

	if protocol < protoV1_20_2 {
		// The UUID is present but optional.
		has, err := r.ReadBool()
		if err != nil || !has {
			return
		}
	}

	u, err := r.ReadUUID()
	if err != nil {
		return
	}
	ls.UUID, ls.HasUUID = u, true
}

// ValidName reports whether n is a plausible Minecraft username: 1-16
// characters drawn from the set Mojang permits. Bedrock players arriving
// through Floodgate carry a configurable prefix, so a leading dot is allowed.
func ValidName(n string) bool {
	if len(n) == 0 || len(n) > MaxNameLen {
		return false
	}
	for i, c := range n {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_':
		case c == '.' && i == 0: // Floodgate prefix for Bedrock players
		default:
			return false
		}
	}
	return true
}
