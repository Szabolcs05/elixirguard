package mc

import (
	"strconv"
	"strings"
	"unicode/utf16"
)

// LegacyPingID is the first byte of a pre-1.7 server-list ping. It cannot
// collide with a modern handshake, whose first byte is a VarInt length: a
// legitimate handshake frame is far shorter than 0xFE bytes, and 0xFE has the
// continuation bit set, so a modern frame would need a second length byte that
// no real client sends.
const LegacyPingID = 0xFE

// legacyResponseID prefixes the pre-1.7 kick/response packet.
const legacyResponseID = 0xFF

// IsLegacyPing reports whether a connection opened with a pre-1.7 ping.
func IsLegacyPing(b []byte) bool {
	return len(b) > 0 && b[0] == LegacyPingID
}

// BuildLegacyPong encodes a pre-1.7 server-list response.
//
// The wire format is 0xFF, a big-endian count of UTF-16 code units, then the
// string itself in UTF-16BE. The payload uses the 1.4-and-later layout, whose
// fields are separated by NUL and introduced by a section sign and a 1; older
// clients than that are rare enough that every modern proxy answers them this
// way too.
//
// Section-sign colour codes are stripped from the MOTD because the legacy
// format uses NUL as its own delimiter and old clients render an unbalanced
// code as literal garbage.
func BuildLegacyPong(protocol int32, versionName, motd string, online, max int) []byte {
	payload := strings.Join([]string{
		"§1",
		strconv.Itoa(int(protocol)),
		versionName,
		sanitizeLegacyMOTD(motd),
		strconv.Itoa(online),
		strconv.Itoa(max),
	}, "\x00")

	units := utf16.Encode([]rune(payload))
	out := make([]byte, 0, 3+len(units)*2)
	out = append(out, legacyResponseID, byte(len(units)>>8), byte(len(units)))
	for _, u := range units {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}

// sanitizeLegacyMOTD removes the delimiters and colour codes the legacy format
// cannot carry.
func sanitizeLegacyMOTD(motd string) string {
	var b strings.Builder
	b.Grow(len(motd))

	skip := false
	for _, r := range motd {
		switch {
		case skip:
			skip = false // drop the character following a section sign
		case r == '§':
			skip = true
		case r == '\x00' || r == '\n':
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
