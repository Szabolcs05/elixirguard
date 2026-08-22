package mc

import (
	"bytes"
	"testing"
)

// buildHandshake frames a handshake packet the way a client would.
func buildHandshake(protocol int32, addr string, port uint16, next int32) []byte {
	p := NewPacket(0x00).VarInt(protocol).String(addr)
	p.Raw([]byte{byte(port >> 8), byte(port)})
	return p.VarInt(next).Frame()
}

func TestParseHandshakeValid(t *testing.T) {
	raw := buildHandshake(765, "play.example.com", 25565, StateLogin)

	h, err := ParseHandshake(raw)
	if err != nil {
		t.Fatalf("ParseHandshake: %v", err)
	}
	if h.Protocol != 765 {
		t.Errorf("Protocol = %d, want 765", h.Protocol)
	}
	if h.Host != "play.example.com" {
		t.Errorf("Host = %q, want %q", h.Host, "play.example.com")
	}
	if h.ServerPort != 25565 {
		t.Errorf("ServerPort = %d, want 25565", h.ServerPort)
	}
	if !h.IsLogin() {
		t.Error("IsLogin = false, want true")
	}
	// Raw must cover the frame exactly: the proxy replays it upstream, so a
	// byte too few truncates the packet and a byte too many corrupts the next.
	if !bytes.Equal(h.Raw, raw) {
		t.Errorf("Raw = % x, want % x", h.Raw, raw)
	}
}

func TestParseHandshakeNormalizesHost(t *testing.T) {
	// Clients that followed an SRV record send a trailing dot, and casing
	// varies. Both must land on the same routing key.
	h, err := ParseHandshake(buildHandshake(765, "Play.Example.Com.", 25565, StateStatus))
	if err != nil {
		t.Fatalf("ParseHandshake: %v", err)
	}
	if h.Host != "play.example.com" {
		t.Errorf("Host = %q, want %q", h.Host, "play.example.com")
	}
	// The bytes forwarded upstream keep the client's original spelling.
	if h.ServerAddr != "Play.Example.Com." {
		t.Errorf("ServerAddr = %q, want the address unmodified", h.ServerAddr)
	}
}

func TestParseHandshakeAllowsForge(t *testing.T) {
	for _, marker := range []string{"FML", "FML2", "FML3", "FORGE"} {
		addr := "play.example.com\x00" + marker + "\x00"
		h, err := ParseHandshake(buildHandshake(765, addr, 25565, StateLogin))
		if err != nil {
			t.Errorf("marker %q: %v", marker, err)
			continue
		}
		if h.Host != "play.example.com" {
			t.Errorf("marker %q: Host = %q", marker, h.Host)
		}
	}
}

func TestParseHandshakeRejectsForwardingSpoof(t *testing.T) {
	// A client appending the BungeeCord forwarding payload is claiming to be
	// someone else's IP and UUID. A backend on legacy forwarding would believe
	// it, so this must never reach one.
	spoof := "play.example.com\x001.2.3.4\x00" +
		"0123456789abcdef0123456789abcdef\x00[]"

	if _, err := ParseHandshake(buildHandshake(765, spoof, 25565, StateLogin)); err != ErrMalformed {
		t.Errorf("forwarding spoof: got %v, want ErrMalformed", err)
	}
}

func TestParseHandshakeRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"empty", nil, ErrNeedMore},
		{"truncated frame", buildHandshake(765, "a.example.com", 25565, StateLogin)[:5], ErrNeedMore},
		{"zero length", []byte{0x00}, ErrMalformed},
		{"wrong packet id", NewPacket(0x01).VarInt(765).String("a").Raw([]byte{0, 0}).VarInt(1).Frame(), ErrMalformed},
		// A length prefix far larger than any real handshake is an attempt to
		// make us buffer memory for an unauthenticated peer.
		{"oversized frame", append(AppendVarInt(nil, MaxHandshakeFrame+1), make([]byte, 8)...), ErrMalformed},
	}

	for _, c := range cases {
		if _, err := ParseHandshake(c.raw); err != c.want {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestParseHandshakeAcceptsUnknownNextState(t *testing.T) {
	// Mojang added a next-state once already — transfer, in 1.20.5. Rejecting
	// an unfamiliar value would stop a future release from connecting at all,
	// so unknown states parse and are relayed to the backend instead.
	h, err := ParseHandshake(buildHandshake(776, "play.example.com", 25565, 9))
	if err != nil {
		t.Fatalf("ParseHandshake with next-state 9: %v", err)
	}
	if h.NextState != 9 {
		t.Errorf("NextState = %d, want 9", h.NextState)
	}
	if h.IsStatus() {
		t.Error("IsStatus = true for an unknown state; only state 1 may be answered here")
	}
	if !h.IsLogin() {
		t.Error("IsLogin = false for an unknown state; it must be relayed to the backend")
	}
}

func TestStatusAndLoginArePartitioned(t *testing.T) {
	// Exactly one state is answered locally. Every other value, known or not,
	// is relayed — there is no third outcome for the handler to fall through.
	cases := map[int32]bool{ // next-state -> IsStatus
		StateStatus:   true,
		StateLogin:    false,
		StateTransfer: false,
		0:             false,
		4:             false,
		99:            false,
	}
	for state, wantStatus := range cases {
		h, err := ParseHandshake(buildHandshake(776, "a.example.com", 25565, state))
		if err != nil {
			t.Errorf("state %d: %v", state, err)
			continue
		}
		if h.IsStatus() != wantStatus {
			t.Errorf("state %d: IsStatus = %v, want %v", state, h.IsStatus(), wantStatus)
		}
		if h.IsStatus() == h.IsLogin() {
			t.Errorf("state %d: IsStatus and IsLogin agree; they must partition", state)
		}
	}
}

func TestParseHandshakeAcceptsPingSentinel(t *testing.T) {
	// -1 is the convention for "only pinging". Ping tools send it, and so does
	// this proxy's own health checker, so a chained proxy must accept it.
	h, err := ParseHandshake(buildHandshake(-1, "a.example.com", 25565, StateStatus))
	if err != nil {
		t.Fatalf("ParseHandshake: %v", err)
	}
	if h.Protocol != -1 {
		t.Errorf("Protocol = %d, want -1", h.Protocol)
	}
	if got := JavaVersion(-1); got != "Unknown (proto -1)" {
		t.Errorf("JavaVersion(-1) = %q, want it to render as unknown", got)
	}
}

func TestParseHandshakeWaitsForWholeFrame(t *testing.T) {
	raw := buildHandshake(765, "play.example.com", 25565, StateLogin)
	// Every prefix short of the full frame must ask for more data, never
	// half-decode. A partial read is the normal case on a busy socket.
	for n := 0; n < len(raw); n++ {
		if _, err := ParseHandshake(raw[:n]); err != ErrNeedMore {
			t.Fatalf("prefix of %d bytes: got %v, want ErrNeedMore", n, err)
		}
	}
}

func TestParseLoginStartAcrossVersions(t *testing.T) {
	uuid := [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00}

	cases := []struct {
		name     string
		protocol int32
		build    func() []byte
		wantUUID bool
	}{
		{
			name:     "1.18 name only",
			protocol: 758,
			build:    func() []byte { return NewPacket(0x00).String("Notch").Frame() },
		},
		{
			name:     "1.19 no signature",
			protocol: protoV1_19,
			build:    func() []byte { return NewPacket(0x00).String("Notch").Raw([]byte{0}).Frame() },
		},
		{
			name:     "1.19.2 no signature, with uuid",
			protocol: protoV1_19_1,
			build: func() []byte {
				return NewPacket(0x00).String("Notch").
					Raw([]byte{0}).Raw([]byte{1}).Raw(uuid[:]).Frame()
			},
			wantUUID: true,
		},
		{
			name:     "1.19.3 optional uuid present",
			protocol: protoV1_19_3,
			build: func() []byte {
				return NewPacket(0x00).String("Notch").Raw([]byte{1}).Raw(uuid[:]).Frame()
			},
			wantUUID: true,
		},
		{
			name:     "1.19.3 optional uuid absent",
			protocol: protoV1_19_3,
			build:    func() []byte { return NewPacket(0x00).String("Notch").Raw([]byte{0}).Frame() },
		},
		{
			name:     "1.20.2 mandatory uuid",
			protocol: protoV1_20_2,
			build:    func() []byte { return NewPacket(0x00).String("Notch").Raw(uuid[:]).Frame() },
			wantUUID: true,
		},
		{
			// Calendar versioning did not reset the protocol counter, so 26.x
			// falls through the same mandatory-UUID branch as 1.20.2 onwards.
			name:     "26.2 mandatory uuid",
			protocol: 776,
			build:    func() []byte { return NewPacket(0x00).String("Notch").Raw(uuid[:]).Frame() },
			wantUUID: true,
		},
	}

	for _, c := range cases {
		ls, err := ParseLoginStart(c.build(), c.protocol)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if ls.Name != "Notch" {
			t.Errorf("%s: Name = %q, want Notch", c.name, ls.Name)
		}
		if ls.HasUUID != c.wantUUID {
			t.Errorf("%s: HasUUID = %v, want %v", c.name, ls.HasUUID, c.wantUUID)
		}
		if c.wantUUID && ls.UUID != uuid {
			t.Errorf("%s: UUID = %x, want %x", c.name, ls.UUID, uuid)
		}
	}
}

func TestParseLoginStartKeepsNameWhenTrailerIsUnparseable(t *testing.T) {
	// A client we half-understand should still be able to play. Only the
	// statistics suffer, and that is the right trade.
	raw := NewPacket(0x00).String("Notch").Raw([]byte{1, 2, 3}).Frame()

	ls, err := ParseLoginStart(raw, protoV1_20_2)
	if err != nil {
		t.Fatalf("ParseLoginStart: %v", err)
	}
	if ls.Name != "Notch" {
		t.Errorf("Name = %q, want Notch", ls.Name)
	}
	if ls.HasUUID {
		t.Error("HasUUID = true, want false for an unparseable trailer")
	}
}

func TestValidName(t *testing.T) {
	valid := []string{"Notch", "jeb_", "a", "Player_123", ".BedrockGuy", "0123456789abcdef"}
	for _, n := range valid {
		if !ValidName(n) {
			t.Errorf("ValidName(%q) = false, want true", n)
		}
	}

	invalid := []string{"", "way_too_long_a_name", "has space", "semi;colon",
		"emoji\U0001F600", "new\nline", "dot.inside", "null\x00byte"}
	for _, n := range invalid {
		if ValidName(n) {
			t.Errorf("ValidName(%q) = true, want false", n)
		}
	}
}

// FuzzParseHandshake asserts the decoder never panics. It runs against bytes
// from an unauthenticated peer, so a panic here is a remote denial of service.
func FuzzParseHandshake(f *testing.F) {
	f.Add(buildHandshake(765, "play.example.com", 25565, StateLogin))
	f.Add(buildHandshake(47, "", 0, StateStatus))
	f.Add(buildHandshake(765, "host\x00FML2\x00", 25565, StateLogin))
	f.Add([]byte{0xFE, 0x01})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := ParseHandshake(data)
		if err != nil {
			return
		}
		// A successful parse must produce a frame that lies inside the input;
		// replaying a slice past the end would corrupt the upstream stream.
		if len(h.Raw) > len(data) {
			t.Fatalf("Raw is %d bytes, longer than the %d-byte input", len(h.Raw), len(data))
		}
	})
}

// FuzzParseLoginStart asserts the trailer decoder never panics, across every
// protocol branch.
func FuzzParseLoginStart(f *testing.F) {
	f.Add(NewPacket(0x00).String("Notch").Frame(), int32(758))
	f.Add(NewPacket(0x00).String("Notch").Raw([]byte{0}).Frame(), int32(protoV1_19))
	f.Add(NewPacket(0x00).String("Notch").Raw(make([]byte, 17)).Frame(), int32(protoV1_20_2))

	f.Fuzz(func(t *testing.T, data []byte, protocol int32) {
		ls, err := ParseLoginStart(data, protocol)
		if err != nil {
			return
		}
		if len(ls.Raw) > len(data) {
			t.Fatalf("Raw is %d bytes, longer than the %d-byte input", len(ls.Raw), len(data))
		}
	})
}
