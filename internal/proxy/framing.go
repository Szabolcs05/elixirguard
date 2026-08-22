package proxy

import (
	"errors"
	"io"
	"net"

	"github.com/Szabolcs05/elixirguard/internal/mc"
)

// ErrTooLarge means a peer announced more data than the proxy will buffer for
// an unauthenticated connection.
var ErrTooLarge = errors.New("proxy: packet exceeds the buffering limit")

// packetReader accumulates bytes from a connection so packets can be decoded
// incrementally.
//
// It keeps everything it has read rather than discarding consumed bytes,
// because the proxy replays the handshake and login packets to the backend
// verbatim. Reading them is inspection, not consumption.
type packetReader struct {
	conn net.Conn
	buf  []byte
	pos  int // bytes already decoded
	max  int
}

// newPacketReader reads from conn, buffering at most max bytes.
func newPacketReader(conn net.Conn, max int) *packetReader {
	return &packetReader{
		conn: conn,
		// A handshake and a login packet arrive together in one segment far
		// more often than not, so one right-sized allocation usually serves
		// the whole pre-relay conversation.
		buf: make([]byte, 0, 512),
		max: max,
	}
}

// fill reads at least one more byte from the connection.
func (r *packetReader) fill() error {
	if len(r.buf) >= r.max {
		return ErrTooLarge
	}

	// Grow towards the cap in one step rather than per-read, so a slow peer
	// dribbling bytes cannot force a reallocation per byte.
	want := len(r.buf) + 512
	if want > r.max {
		want = r.max
	}
	if cap(r.buf) < want {
		grown := make([]byte, len(r.buf), want)
		copy(grown, r.buf)
		r.buf = grown
	}

	n, err := r.conn.Read(r.buf[len(r.buf):cap(r.buf)])
	r.buf = r.buf[:len(r.buf)+n]
	if n > 0 {
		// A read that returned data is progress even if it also reported an
		// error; decode what arrived before surfacing the failure.
		return nil
	}
	if err == nil {
		err = io.ErrNoProgress
	}
	return err
}

// pending returns the bytes read but not yet decoded.
func (r *packetReader) pending() []byte { return r.buf[r.pos:] }

// consumed returns everything decoded so far. These are the exact bytes the
// proxy replays upstream.
func (r *packetReader) consumed() []byte { return r.buf[:r.pos] }

// all returns every byte read, decoded or not. Anything a client pipelined
// behind the login packet has to be forwarded too, or the stream loses data.
func (r *packetReader) all() []byte { return r.buf }

// advance marks n more bytes as decoded.
func (r *packetReader) advance(n int) { r.pos += n }

// decode runs parse against the buffer, reading more as it asks for it.
//
// The parse function is re-run from the start of the pending bytes each time,
// which is cheap for packets this small and avoids a resumable decoder whose
// partial state would be another thing to get wrong.
func decode[T any](r *packetReader, parse func([]byte) (T, error)) (T, error) {
	for {
		v, err := parse(r.pending())
		switch {
		case err == nil:
			return v, nil
		case errors.Is(err, mc.ErrNeedMore):
			if err := r.fill(); err != nil {
				var zero T
				return zero, err
			}
		default:
			var zero T
			return zero, err
		}
	}
}

// readFrame decodes the next length-prefixed packet.
func (r *packetReader) readFrame() (*mc.Frame, error) {
	f, err := decode(r, mc.ParseFrame)
	if err != nil {
		return nil, err
	}
	r.advance(f.Len)
	return f, nil
}

// readHandshake decodes the opening handshake.
func (r *packetReader) readHandshake() (*mc.Handshake, error) {
	h, err := decode(r, mc.ParseHandshake)
	if err != nil {
		return nil, err
	}
	r.advance(len(h.Raw))
	return h, nil
}

// readLoginStart decodes the Login Start packet for a protocol version.
func (r *packetReader) readLoginStart(protocol int32) (*mc.LoginStart, error) {
	ls, err := decode(r, func(b []byte) (*mc.LoginStart, error) {
		return mc.ParseLoginStart(b, protocol)
	})
	if err != nil {
		return nil, err
	}
	r.advance(len(ls.Raw))
	return ls, nil
}

// peek returns the buffered bytes, reading once if nothing has arrived yet.
// It is how the handler tells a legacy ping from a modern handshake before
// committing to either decoder.
func (r *packetReader) peek() ([]byte, error) {
	if len(r.pending()) == 0 {
		if err := r.fill(); err != nil {
			return nil, err
		}
	}
	return r.pending(), nil
}
