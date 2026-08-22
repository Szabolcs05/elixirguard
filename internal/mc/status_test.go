package mc

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStatusPreservesUnknownMembers(t *testing.T) {
	// A Forge server advertises its mod list in forgeData, and a modded client
	// refuses to connect if it disappears. The proxy must rewrite the MOTD
	// without understanding — or discarding — the rest of the response.
	original := `{
		"version": {"name": "1.20.1", "protocol": 763},
		"players": {"online": 5, "max": 100, "sample": [{"name": "Notch", "id": "x"}]},
		"description": {"text": "Original"},
		"favicon": "data:image/png;base64,AAAA",
		"enforcesSecureChat": false,
		"forgeData": {"channels": [], "mods": [{"modId": "forge", "modmarker": "47.2.0"}]}
	}`

	s, err := ParseStatus([]byte(original))
	if err != nil {
		t.Fatalf("ParseStatus: %v", err)
	}
	s.SetDescription("Rewritten")

	var got map[string]json.RawMessage
	if err := json.Unmarshal(s.JSON(), &got); err != nil {
		t.Fatalf("re-encode: %v", err)
	}

	for _, key := range []string{"favicon", "enforcesSecureChat", "forgeData"} {
		if _, ok := got[key]; !ok {
			t.Errorf("member %q was dropped", key)
		}
	}
	if string(got["forgeData"]) == "" || !strings.Contains(string(got["forgeData"]), "modmarker") {
		t.Errorf("forgeData = %s, want the backend's blob intact", got["forgeData"])
	}
	if !strings.Contains(string(got["description"]), "Rewritten") {
		t.Errorf("description = %s, want the override applied", got["description"])
	}
}

func TestStatusAccessors(t *testing.T) {
	s, err := ParseStatus([]byte(`{"version":{"name":"1.20.1","protocol":763},"players":{"online":5,"max":100}}`))
	if err != nil {
		t.Fatalf("ParseStatus: %v", err)
	}

	online, max, ok := s.Players()
	if !ok || online != 5 || max != 100 {
		t.Errorf("Players = %d/%d ok=%v, want 5/100 ok=true", online, max, ok)
	}
	if v := s.VersionName(); v != "1.20.1" {
		t.Errorf("VersionName = %q, want 1.20.1", v)
	}

	s.SetPlayers(7, 200)
	online, max, _ = s.Players()
	if online != 7 || max != 200 {
		t.Errorf("after SetPlayers: %d/%d, want 7/200", online, max)
	}
}

func TestStatusPlayersMissingOrPartial(t *testing.T) {
	// A backend that omits the counts must not be reported as "0 online",
	// which would look like a real reading in the panel.
	for _, body := range []string{`{}`, `{"players":{}}`, `{"players":{"online":3}}`} {
		s, err := ParseStatus([]byte(body))
		if err != nil {
			t.Fatalf("ParseStatus(%s): %v", body, err)
		}
		if _, _, ok := s.Players(); ok {
			t.Errorf("Players(%s) reported ok, want false", body)
		}
	}
}

func TestStatusCloneIsIndependent(t *testing.T) {
	// The health checker shares one cached Status across concurrent pingers,
	// so an override on a clone must not leak into the cache.
	s := NewStatus("Original", "1.20.1", 763, 5, 100)

	c := s.Clone()
	c.SetDescription("Overridden")

	if strings.Contains(string(s.JSON()), "Overridden") {
		t.Errorf("original was mutated: %s", s.JSON())
	}
	if !strings.Contains(string(c.JSON()), "Overridden") {
		t.Errorf("clone was not mutated: %s", c.JSON())
	}
}

func TestParseStatusRejectsJunk(t *testing.T) {
	for _, body := range []string{``, `not json`, `[]`, `"a string"`, `null`, `123`} {
		if _, err := ParseStatus([]byte(body)); err != ErrBadStatus {
			t.Errorf("ParseStatus(%q) = %v, want ErrBadStatus", body, err)
		}
	}
}

func TestStatusResponseRoundTrip(t *testing.T) {
	// What the proxy writes to a client must be decodable as what the health
	// checker reads back from a backend; both directions use the same frame.
	want := NewStatus("Hello", "1.20.1", 763, 5, 100)

	frame, err := ParseFrame(BuildStatusResponse(want.JSON()))
	if err != nil {
		t.Fatalf("ParseFrame: %v", err)
	}
	if frame.ID != statusResponseID {
		t.Fatalf("id = %d, want %d", frame.ID, statusResponseID)
	}

	got, err := ParseStatusResponse(frame.Payload)
	if err != nil {
		t.Fatalf("ParseStatusResponse: %v", err)
	}
	if online, max, _ := got.Players(); online != 5 || max != 100 {
		t.Errorf("players = %d/%d, want 5/100", online, max)
	}
}

func TestPingPongRoundTrip(t *testing.T) {
	const payload int64 = -0x0123456789ABCDEF

	frame, err := ParseFrame(BuildPing(payload))
	if err != nil {
		t.Fatalf("ParseFrame: %v", err)
	}
	got, err := ParsePingPayload(frame.Payload)
	if err != nil {
		t.Fatalf("ParsePingPayload: %v", err)
	}
	if got != payload {
		t.Errorf("payload = %d, want %d", got, payload)
	}

	// The pong must echo the value bit-for-bit; clients use it to measure
	// latency and drop a response whose payload does not match.
	pong, err := ParseFrame(BuildPong(payload))
	if err != nil {
		t.Fatalf("ParseFrame(pong): %v", err)
	}
	if echoed, _ := ParsePingPayload(pong.Payload); echoed != payload {
		t.Errorf("pong payload = %d, want %d", echoed, payload)
	}
}

func TestParseFrame(t *testing.T) {
	raw := NewPacket(0x07).String("body").Frame()

	f, err := ParseFrame(raw)
	if err != nil {
		t.Fatalf("ParseFrame: %v", err)
	}
	if f.ID != 0x07 {
		t.Errorf("ID = %d, want 7", f.ID)
	}
	if f.Len != len(raw) {
		t.Errorf("Len = %d, want %d", f.Len, len(raw))
	}
	if s, _ := NewBuf(f.Payload).ReadString(64); s != "body" {
		t.Errorf("payload = %q, want \"body\"", s)
	}

	for n := 0; n < len(raw); n++ {
		if _, err := ParseFrame(raw[:n]); err != ErrNeedMore {
			t.Errorf("prefix of %d: got %v, want ErrNeedMore", n, err)
		}
	}
	if _, err := ParseFrame([]byte{0x00}); err != ErrMalformed {
		t.Errorf("zero-length frame: got %v, want ErrMalformed", err)
	}
}

func TestBuildLegacyPong(t *testing.T) {
	got := BuildLegacyPong(127, "1.20.1", "§aHello§r World", 5, 100)

	if got[0] != legacyResponseID {
		t.Fatalf("first byte = %#02x, want %#02x", got[0], legacyResponseID)
	}
	units := int(got[1])<<8 | int(got[2])
	if want := (len(got) - 3) / 2; units != want {
		t.Errorf("declared %d UTF-16 units, payload holds %d", units, want)
	}

	// Decode the UTF-16BE payload back and check the field layout.
	var sb strings.Builder
	for i := 3; i+1 < len(got); i += 2 {
		sb.WriteRune(rune(int(got[i])<<8 | int(got[i+1])))
	}
	fields := strings.Split(sb.String(), "\x00")
	if len(fields) != 6 {
		t.Fatalf("got %d fields, want 6: %q", len(fields), fields)
	}
	if fields[0] != "§1" {
		t.Errorf("fields[0] = %q, want §1", fields[0])
	}
	if fields[1] != "127" || fields[2] != "1.20.1" {
		t.Errorf("version fields = %q/%q, want 127/1.20.1", fields[1], fields[2])
	}
	// Colour codes must be gone: the legacy format has no way to carry them
	// and old clients render the leftovers as literal text.
	if fields[3] != "Hello World" {
		t.Errorf("motd = %q, want \"Hello World\"", fields[3])
	}
	if fields[4] != "5" || fields[5] != "100" {
		t.Errorf("counts = %q/%q, want 5/100", fields[4], fields[5])
	}
}

func TestIsLegacyPing(t *testing.T) {
	if !IsLegacyPing([]byte{0xFE, 0x01}) {
		t.Error("0xFE 0x01 not recognised as a legacy ping")
	}
	// A modern handshake must never be mistaken for one.
	if IsLegacyPing(buildHandshake(765, "a.example.com", 25565, StateStatus)) {
		t.Error("modern handshake misread as a legacy ping")
	}
	if IsLegacyPing(nil) {
		t.Error("empty buffer misread as a legacy ping")
	}
}

func TestJavaVersion(t *testing.T) {
	cases := map[int32]string{
		47:  "1.8.x",
		340: "1.12.2",
		763: "1.20-1.20.1",
		767: "1.21-1.21.1",
		774: "1.21.11",
		// Calendar versioning, which the protocol counter carried straight
		// through: 775 follows 774 because only the naming changed.
		775: "26.1.x",
		776: "26.2",
	}
	for proto, want := range cases {
		if got := JavaVersion(proto); got != want {
			t.Errorf("JavaVersion(%d) = %q, want %q", proto, got, want)
		}
		if !KnownJavaVersion(proto) {
			t.Errorf("KnownJavaVersion(%d) = false, want true", proto)
		}
	}

	// An unfamiliar client should still be countable in the panel rather than
	// silently vanishing from the histogram.
	if got := JavaVersion(9999); got != "Unknown (proto 9999)" {
		t.Errorf("JavaVersion(9999) = %q", got)
	}
	if KnownJavaVersion(9999) {
		t.Error("KnownJavaVersion(9999) = true, want false")
	}
	if got := JavaVersion(snapshotBit | 42); got != "Snapshot 42" {
		t.Errorf("snapshot = %q, want \"Snapshot 42\"", got)
	}
}
