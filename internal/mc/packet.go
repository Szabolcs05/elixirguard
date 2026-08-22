package mc

// Packet builds an outgoing Minecraft packet: a VarInt packet id followed by
// its payload, framed with a VarInt length prefix.
//
// Only the proxy's own replies are built this way — status responses, pongs
// and disconnects. Player traffic is relayed byte-for-byte and never passes
// through here.
type Packet struct {
	buf []byte
}

// NewPacket starts a packet with the given id.
func NewPacket(id int32) *Packet {
	return &Packet{buf: AppendVarInt(make([]byte, 0, 64), id)}
}

// VarInt appends a VarInt field.
func (p *Packet) VarInt(v int32) *Packet {
	p.buf = AppendVarInt(p.buf, v)
	return p
}

// String appends a length-prefixed UTF-8 string field.
func (p *Packet) String(s string) *Packet {
	p.buf = AppendString(p.buf, s)
	return p
}

// Int64 appends a big-endian signed long field.
func (p *Packet) Int64(v int64) *Packet {
	u := uint64(v)
	for shift := 56; shift >= 0; shift -= 8 {
		p.buf = append(p.buf, byte(u>>uint(shift)))
	}
	return p
}

// Raw appends bytes verbatim.
func (p *Packet) Raw(b []byte) *Packet {
	p.buf = append(p.buf, b...)
	return p
}

// Frame returns the packet prefixed with its VarInt length, ready to write to
// a connection.
func (p *Packet) Frame() []byte {
	n := int32(len(p.buf))
	out := make([]byte, 0, len(p.buf)+VarIntLen(n))
	out = AppendVarInt(out, n)
	return append(out, p.buf...)
}
