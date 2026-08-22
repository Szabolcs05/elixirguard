package mc

import (
	"bytes"
	"testing"
)

func TestVarIntRoundTrip(t *testing.T) {
	// The wire encodings here are the ones documented on the protocol wiki;
	// they are what vanilla clients actually put on the socket.
	cases := []struct {
		v    int32
		want []byte
	}{
		{0, []byte{0x00}},
		{1, []byte{0x01}},
		{2, []byte{0x02}},
		{127, []byte{0x7F}},
		{128, []byte{0x80, 0x01}},
		{255, []byte{0xFF, 0x01}},
		{25565, []byte{0xDD, 0xC7, 0x01}},
		{2097151, []byte{0xFF, 0xFF, 0x7F}},
		{2147483647, []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x07}},
		{-1, []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x0F}},
		{-2147483648, []byte{0x80, 0x80, 0x80, 0x80, 0x08}},
	}

	for _, c := range cases {
		got := AppendVarInt(nil, c.v)
		if !bytes.Equal(got, c.want) {
			t.Errorf("AppendVarInt(%d) = % x, want % x", c.v, got, c.want)
		}
		if n := VarIntLen(c.v); n != len(c.want) {
			t.Errorf("VarIntLen(%d) = %d, want %d", c.v, n, len(c.want))
		}
		back, err := NewBuf(c.want).ReadVarInt()
		if err != nil {
			t.Errorf("ReadVarInt(% x): %v", c.want, err)
			continue
		}
		if back != c.v {
			t.Errorf("ReadVarInt(% x) = %d, want %d", c.want, back, c.v)
		}
	}
}

func TestVarIntRejectsOversized(t *testing.T) {
	// A continuation bit on the fifth byte would carry the value past 32 bits.
	// Accepting it is how an oversized length gets smuggled past a parser that
	// only checks the decoded number.
	if _, err := NewBuf([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01}).ReadVarInt(); err != ErrMalformed {
		t.Errorf("6-byte VarInt: got %v, want ErrMalformed", err)
	}
}

func TestVarIntTruncated(t *testing.T) {
	if _, err := NewBuf([]byte{0x80}).ReadVarInt(); err != ErrNeedMore {
		t.Errorf("truncated VarInt: got %v, want ErrNeedMore", err)
	}
	if _, err := NewBuf(nil).ReadVarInt(); err != ErrNeedMore {
		t.Errorf("empty VarInt: got %v, want ErrNeedMore", err)
	}
}

func TestReadStringBounds(t *testing.T) {
	b := AppendString(nil, "hello")

	if s, err := NewBuf(b).ReadString(16); err != nil || s != "hello" {
		t.Errorf("ReadString = %q, %v; want \"hello\", nil", s, err)
	}
	// A length above the caller's limit must be rejected outright rather than
	// clamped, so we never index past the buffer on a hostile length prefix.
	if _, err := NewBuf(b).ReadString(4); err != ErrMalformed {
		t.Errorf("over-limit string: got %v, want ErrMalformed", err)
	}
	// A length that is in-bounds but not yet delivered is a short read.
	if _, err := NewBuf(b[:3]).ReadString(16); err != ErrNeedMore {
		t.Errorf("truncated string: got %v, want ErrNeedMore", err)
	}
}

func TestReadBytesNegativeLength(t *testing.T) {
	// -1 encodes as a full-width VarInt; as a length it must not become a huge
	// unsigned count.
	b := AppendVarInt(nil, -1)
	if _, err := NewBuf(b).ReadBytes(1024); err != ErrMalformed {
		t.Errorf("negative length: got %v, want ErrMalformed", err)
	}
}

func TestBufPosTracksFrame(t *testing.T) {
	b := AppendVarInt(nil, 300)
	b = AppendString(b, "abc")
	r := NewBuf(b)
	if _, err := r.ReadVarInt(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadString(16); err != nil {
		t.Fatal(err)
	}
	if r.Pos() != len(b) {
		t.Errorf("Pos = %d, want %d", r.Pos(), len(b))
	}
	if r.Len() != 0 {
		t.Errorf("Len = %d, want 0", r.Len())
	}
}
