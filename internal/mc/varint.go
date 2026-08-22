// Package mc implements just enough of the Minecraft Java Edition protocol to
// route, inspect and answer connections without ever becoming a full server.
//
// Everything here parses hostile input: the bytes come straight off the wire
// from an unauthenticated peer. Decoders are therefore bounded, allocate
// nothing that the peer controls the size of, and distinguish "truncated, read
// more" from "malformed, hang up".
package mc

import (
	"errors"
	"math"
)

var (
	// ErrNeedMore means the buffer ended in the middle of a field. The caller
	// should read more bytes from the connection and retry the parse from the
	// start; handshakes are tiny, so re-parsing is cheaper than a resumable
	// state machine.
	ErrNeedMore = errors.New("mc: need more data")

	// ErrMalformed means the peer violated the protocol. The connection cannot
	// be recovered and must be closed.
	ErrMalformed = errors.New("mc: malformed packet")
)

// MaxVarIntLen is the number of bytes a VarInt may occupy. A 32-bit value
// needs at most ceil(32/7) = 5 groups of 7 bits.
const MaxVarIntLen = 5

// Buf is a read cursor over a byte slice. It never copies and never grows;
// the caller owns the backing array and can replay it verbatim to a backend.
type Buf struct {
	b []byte
	i int
}

// NewBuf returns a cursor over b.
func NewBuf(b []byte) *Buf { return &Buf{b: b} }

// Pos reports how many bytes have been consumed so far. After a successful
// parse this is the exact length of the frame that was read, which is what the
// proxy replays upstream.
func (r *Buf) Pos() int { return r.i }

// Len reports how many bytes remain unread.
func (r *Buf) Len() int { return len(r.b) - r.i }

// Reset rewinds the cursor to the beginning.
func (r *Buf) Reset() { r.i = 0 }

// ReadByte consumes a single byte.
func (r *Buf) ReadByte() (byte, error) {
	if r.i >= len(r.b) {
		return 0, ErrNeedMore
	}
	c := r.b[r.i]
	r.i++
	return c, nil
}

// ReadVarInt consumes a Minecraft VarInt: little-endian groups of 7 bits, high
// bit set on every byte but the last.
func (r *Buf) ReadVarInt() (int32, error) {
	var v uint32
	for i := 0; i < MaxVarIntLen; i++ {
		if r.i >= len(r.b) {
			return 0, ErrNeedMore
		}
		c := r.b[r.i]
		r.i++
		v |= uint32(c&0x7F) << (7 * i)
		if c&0x80 == 0 {
			return int32(v), nil
		}
	}
	// A continuation bit on the fifth byte would push the value past 32 bits.
	// Vanilla rejects this, and accepting it is a classic way to smuggle an
	// oversized length past a naive parser.
	return 0, ErrMalformed
}

// ReadUint16 consumes a big-endian unsigned short.
func (r *Buf) ReadUint16() (uint16, error) {
	if r.Len() < 2 {
		return 0, ErrNeedMore
	}
	v := uint16(r.b[r.i])<<8 | uint16(r.b[r.i+1])
	r.i += 2
	return v, nil
}

// ReadInt64 consumes a big-endian signed long.
func (r *Buf) ReadInt64() (int64, error) {
	if r.Len() < 8 {
		return 0, ErrNeedMore
	}
	var v uint64
	for _, c := range r.b[r.i : r.i+8] {
		v = v<<8 | uint64(c)
	}
	r.i += 8
	return int64(v), nil
}

// ReadBool consumes a single byte as a boolean. Any non-zero value is true,
// matching vanilla's lenient behaviour.
func (r *Buf) ReadBool() (bool, error) {
	c, err := r.ReadByte()
	return c != 0, err
}

// ReadUUID consumes a raw 128-bit UUID.
func (r *Buf) ReadUUID() ([16]byte, error) {
	var u [16]byte
	if r.Len() < 16 {
		return u, ErrNeedMore
	}
	copy(u[:], r.b[r.i:r.i+16])
	r.i += 16
	return u, nil
}

// ReadBytes consumes a length-prefixed byte array, rejecting any length above
// max so a peer cannot make us index far past the buffer.
func (r *Buf) ReadBytes(max int) ([]byte, error) {
	n, err := r.ReadVarInt()
	if err != nil {
		return nil, err
	}
	if n < 0 || int(n) > max {
		return nil, ErrMalformed
	}
	if r.Len() < int(n) {
		return nil, ErrNeedMore
	}
	out := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	return out, nil
}

// ReadString consumes a length-prefixed UTF-8 string. maxBytes bounds the
// encoded length; callers pass the protocol's documented limit for the field.
//
// The returned string aliases nothing: it is a fresh allocation of at most
// maxBytes, so retaining it does not pin the connection's read buffer.
func (r *Buf) ReadString(maxBytes int) (string, error) {
	b, err := r.ReadBytes(maxBytes)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Skip advances the cursor by n bytes.
func (r *Buf) Skip(n int) error {
	if n < 0 {
		return ErrMalformed
	}
	if r.Len() < n {
		return ErrNeedMore
	}
	r.i += n
	return nil
}

// VarIntLen reports how many bytes v occupies when encoded.
func VarIntLen(v int32) int {
	u := uint32(v)
	n := 1
	for u >= 0x80 {
		u >>= 7
		n++
	}
	return n
}

// AppendVarInt encodes v onto dst.
func AppendVarInt(dst []byte, v int32) []byte {
	u := uint32(v)
	for u >= 0x80 {
		dst = append(dst, byte(u)|0x80)
		u >>= 7
	}
	return append(dst, byte(u))
}

// AppendString encodes a length-prefixed UTF-8 string onto dst.
func AppendString(dst []byte, s string) []byte {
	if len(s) > math.MaxInt32 {
		s = s[:math.MaxInt32]
	}
	dst = AppendVarInt(dst, int32(len(s)))
	return append(dst, s...)
}
