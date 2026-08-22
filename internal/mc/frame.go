package mc

// MaxClientFrame bounds any packet the proxy is willing to decode from an
// unauthenticated client. Only handshake- and status-state packets ever reach
// this code; once a player is relayed the bytes pass through untouched, so
// this limit never applies to gameplay traffic.
const MaxClientFrame = 32 * 1024

// Frame is one length-prefixed packet.
type Frame struct {
	ID      int32
	Payload []byte // aliases the input buffer
	Len     int    // total encoded size, including the length prefix
}

// ParseFrame decodes a single length-prefixed packet from the front of b,
// returning ErrNeedMore until the whole packet has arrived.
//
// This assumes compression is off, which holds for every packet the proxy
// decodes: compression is negotiated during login, after which the proxy has
// already handed the connection over to plain relaying.
func ParseFrame(b []byte) (*Frame, error) {
	r := NewBuf(b)

	n, err := r.ReadVarInt()
	if err != nil {
		return nil, err
	}
	if n <= 0 || n > MaxClientFrame {
		return nil, ErrMalformed
	}
	headerLen := r.Pos()
	if len(b)-headerLen < int(n) {
		return nil, ErrNeedMore
	}

	body := b[headerLen : headerLen+int(n)]
	br := NewBuf(body)
	id, err := br.ReadVarInt()
	if err != nil {
		return nil, ErrMalformed // the length claimed bytes the id did not fill
	}

	return &Frame{ID: id, Payload: body[br.Pos():], Len: headerLen + int(n)}, nil
}
