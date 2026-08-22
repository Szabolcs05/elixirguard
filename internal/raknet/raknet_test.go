package raknet

import (
	"encoding/binary"
	"testing"
)

// realPing assembles the datagram a Bedrock client actually sends.
func realPing(t int64, guid uint64) []byte {
	b := []byte{IDUnconnectedPing}
	b = binary.BigEndian.AppendUint64(b, uint64(t))
	b = append(b, Magic[:]...)
	return binary.BigEndian.AppendUint64(b, guid)
}

// realOpenRequest1 assembles an Open Connection Request 1, padded the way a
// client pads it to probe the path MTU.
func realOpenRequest1(mtu int) []byte {
	b := []byte{IDOpenConnectionRequest1}
	b = append(b, Magic[:]...)
	b = append(b, 11) // RakNet protocol version
	return append(b, make([]byte, mtu)...)
}

func TestClassifyOpeningAcceptsRealClients(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want OpeningKind
	}{
		{"unconnected ping", realPing(12345, 999), OpeningPing},
		{"open connection request 1", realOpenRequest1(1400), OpeningConnect},
	}

	for _, c := range cases {
		if got := ClassifyOpening(c.data); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// The open-connections variant of the ping is what the in-game server list
	// sends, and it must be accepted too.
	openConns := realPing(1, 2)
	openConns[0] = IDUnconnectedPingOpenConns
	if got := ClassifyOpening(openConns); got != OpeningPing {
		t.Errorf("open-connections ping: got %v, want OpeningPing", got)
	}
}

func TestClassifyOpeningRejectsFloodTraffic(t *testing.T) {
	// This is the filter's whole reason to exist: a session costs a socket and
	// a goroutine, so nothing that cannot start a Bedrock conversation may get
	// one.
	badMagic := realPing(1, 2)
	badMagic[10] ^= 0xFF

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"single zero byte", []byte{0x00}},
		{"random payload", []byte("GET / HTTP/1.1\r\n\r\n")},
		{"correct id, wrong magic", badMagic},
		{"correct id, truncated", realPing(1, 2)[:20]},
		{"open request 1 too short", []byte{IDOpenConnectionRequest1}},
		{"reply packets from a client", []byte{IDOpenConnectionReply1}},
		// Request 2 legitimately follows Request 1, but only inside a session
		// we already track. Arriving first it is spoofed or stale.
		{"open request 2 arriving first", append([]byte{IDOpenConnectionRequest2}, Magic[:]...)},
		// A datagram claiming to continue a session that never started.
		{"connected datagram", []byte{0x84, 0x00, 0x00, 0x00}},
	}

	for _, c := range cases {
		if got := ClassifyOpening(c.data); got != OpeningInvalid {
			t.Errorf("%s: got %v, want OpeningInvalid", c.name, got)
		}
	}
}

func TestIsConnected(t *testing.T) {
	if !IsConnected([]byte{0x84, 0x01}) {
		t.Error("a datagram with the valid flag set was not recognised")
	}
	if IsConnected(realPing(1, 2)) {
		t.Error("an unconnected ping was misread as session traffic")
	}
	if IsConnected(nil) {
		t.Error("an empty datagram was misread as session traffic")
	}
}

func TestPingRoundTrip(t *testing.T) {
	const when, guid = int64(0x0123456789ABCDEF), uint64(0xFEDCBA9876543210)

	p, ok := ParsePing(BuildPing(when, guid))
	if !ok {
		t.Fatal("ParsePing rejected a ping this package built")
	}
	if p.Time != when {
		t.Errorf("Time = %d, want %d", p.Time, when)
	}
	if p.GUID != guid {
		t.Errorf("GUID = %d, want %d", p.GUID, guid)
	}

	if _, ok := ParsePing([]byte("junk")); ok {
		t.Error("ParsePing accepted junk")
	}
}

func TestPongRoundTrip(t *testing.T) {
	const when, guid = int64(42), uint64(7)
	info := DefaultInfo("Hello", 3, 100).String()

	echoed, gotGUID, gotInfo, ok := ParsePong(BuildPong(when, guid, info))
	if !ok {
		t.Fatal("ParsePong rejected a pong this package built")
	}
	// The client discards a reply whose timestamp does not match its own ping,
	// so echoing it verbatim is what makes the server appear reachable.
	if echoed != when {
		t.Errorf("echoed time = %d, want %d", echoed, when)
	}
	if gotGUID != guid {
		t.Errorf("GUID = %d, want %d", gotGUID, guid)
	}
	if gotInfo != info {
		t.Errorf("info = %q, want %q", gotInfo, info)
	}

	if _, _, _, ok := ParsePong([]byte("junk")); ok {
		t.Error("ParsePong accepted junk")
	}
}

func TestServerInfoRoundTrip(t *testing.T) {
	const raw = "MCPE;Dedicated Server;800;1.21.80;5;100;13253860892328930865;Bedrock level;Survival;1;19132;19133;"

	info, ok := ParseServerInfo(raw)
	if !ok {
		t.Fatal("ParseServerInfo rejected a real pong string")
	}
	if info.MOTD != "Dedicated Server" {
		t.Errorf("MOTD = %q", info.MOTD)
	}
	if info.Protocol != 800 || info.VersionName != "1.21.80" {
		t.Errorf("version = %d/%q, want 800/1.21.80", info.Protocol, info.VersionName)
	}
	if info.Online != 5 || info.Max != 100 {
		t.Errorf("players = %d/%d, want 5/100", info.Online, info.Max)
	}
	if info.GUID != 13253860892328930865 {
		t.Errorf("GUID = %d", info.GUID)
	}
	if info.PortV4 != 19132 || info.PortV6 != 19133 {
		t.Errorf("ports = %d/%d, want 19132/19133", info.PortV4, info.PortV6)
	}

	if got := info.String(); got != raw {
		t.Errorf("String() =\n%q\nwant\n%q", got, raw)
	}
}

func TestParseServerInfoToleratesShortStrings(t *testing.T) {
	// Third-party server software routinely stops after the player counts.
	info, ok := ParseServerInfo("MCPE;A server;800;1.21.80;5;100")
	if !ok {
		t.Fatal("a truncated but usable info string was rejected")
	}
	if info.Max != 100 {
		t.Errorf("Max = %d, want 100", info.Max)
	}
	if info.SubMOTD != "" {
		t.Errorf("SubMOTD = %q, want empty for an absent field", info.SubMOTD)
	}

	for _, s := range []string{"", "MCPE", "MCPE;a;1;2"} {
		if _, ok := ParseServerInfo(s); ok {
			t.Errorf("ParseServerInfo(%q) accepted a string with too few fields", s)
		}
	}
}

func TestServerInfoSanitisesDelimiters(t *testing.T) {
	// The format has no escape mechanism, so a semicolon in an operator's MOTD
	// would shift every later field and corrupt the server-list entry.
	info := DefaultInfo("Welcome; enjoy your stay", 1, 10)

	round, ok := ParseServerInfo(info.String())
	if !ok {
		t.Fatal("a sanitised info string failed to parse")
	}
	if round.MOTD != "Welcome: enjoy your stay" {
		t.Errorf("MOTD = %q, want the semicolon replaced", round.MOTD)
	}
	if round.Online != 1 || round.Max != 10 {
		t.Errorf("players = %d/%d, want 1/10; fields shifted", round.Online, round.Max)
	}
}

func TestWithHelpers(t *testing.T) {
	base := DefaultInfo("Original", 1, 10)

	offline := base.WithMOTD("Offline").WithPlayers(0, 100)
	if base.MOTD != "Original" || base.Online != 1 {
		t.Error("With helpers mutated the receiver instead of returning a copy")
	}
	if offline.MOTD != "Offline" || offline.Online != 0 || offline.Max != 100 {
		t.Errorf("override = %+v", offline)
	}
	// Everything the backend said that we did not override must survive.
	if offline.Gamemode != base.Gamemode || offline.Edition != base.Edition {
		t.Error("an override discarded fields it should have preserved")
	}
}

func FuzzClassifyOpening(f *testing.F) {
	f.Add(realPing(1, 2))
	f.Add(realOpenRequest1(1400))
	f.Add([]byte("GET / HTTP/1.1"))

	f.Fuzz(func(t *testing.T, data []byte) {
		// The classifier runs on every datagram from an unknown source, so a
		// panic here is a remote denial of service via a single UDP packet.
		ClassifyOpening(data)
		ParsePing(data)
		ParsePong(data)
		IsConnected(data)
	})
}

func FuzzParseServerInfo(f *testing.F) {
	f.Add("MCPE;A;800;1.21.80;5;100;1;level;Survival;1;19132;19133;")
	f.Add(";;;;;")

	f.Fuzz(func(t *testing.T, s string) {
		info, ok := ParseServerInfo(s)
		if !ok {
			return
		}
		// Re-encoding must stay parseable, or a hostile MOTD from a
		// compromised backend could corrupt what every client is shown.
		if _, ok := ParseServerInfo(info.String()); !ok {
			t.Fatalf("re-encoding %q produced an unparseable string", s)
		}
	})
}
