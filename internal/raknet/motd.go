package raknet

import (
	"strconv"
	"strings"
)

// ServerInfo is the semicolon-delimited string a Bedrock server returns in its
// unconnected pong. It is what the client renders in the server list.
//
// The layout is positional:
//
//	MCPE;motd;protocol;version;online;max;guid;subMotd;gamemode;gamemodeNum;portV4;portV6;
//
// Because the version name travels in the string itself, the proxy never needs
// a table of Bedrock protocol numbers to label a client — it can read the name
// the server already published. That is why no Bedrock equivalent of the Java
// version table exists in this codebase.
type ServerInfo struct {
	Edition     string
	MOTD        string
	Protocol    int
	VersionName string
	Online      int
	Max         int
	GUID        uint64
	SubMOTD     string
	Gamemode    string
	GamemodeNum int
	PortV4      int
	PortV6      int
}

// field indices in the server-info string.
const (
	fieldEdition = iota
	fieldMOTD
	fieldProtocol
	fieldVersion
	fieldOnline
	fieldMax
	fieldGUID
	fieldSubMOTD
	fieldGamemode
	fieldGamemodeNum
	fieldPortV4
	fieldPortV6
	fieldCount
)

// minFields is how many fields must be present to be worth reading. Older and
// third-party servers stop after the max-player count, so anything beyond that
// is optional.
const minFields = fieldMax + 1

// DefaultInfo returns a server-info record with sensible values for the fields
// a caller is unlikely to care about.
func DefaultInfo(motd string, online, max int) ServerInfo {
	return ServerInfo{
		Edition:     "MCPE",
		MOTD:        motd,
		Protocol:    0,
		VersionName: "",
		Online:      online,
		Max:         max,
		SubMOTD:     "ElixirGuard",
		Gamemode:    "Survival",
		GamemodeNum: 1,
	}
}

// ParseServerInfo decodes a pong's info string. Missing trailing fields are
// left at their zero values rather than failing the parse, because third-party
// server software routinely omits them.
func ParseServerInfo(s string) (ServerInfo, bool) {
	f := strings.Split(s, ";")
	if len(f) < minFields {
		return ServerInfo{}, false
	}

	info := ServerInfo{
		Edition:     f[fieldEdition],
		MOTD:        f[fieldMOTD],
		Protocol:    atoiOr(f[fieldProtocol], 0),
		VersionName: f[fieldVersion],
		Online:      atoiOr(f[fieldOnline], 0),
		Max:         atoiOr(f[fieldMax], 0),
	}
	if len(f) > fieldGUID {
		info.GUID, _ = strconv.ParseUint(f[fieldGUID], 10, 64)
	}
	if len(f) > fieldSubMOTD {
		info.SubMOTD = f[fieldSubMOTD]
	}
	if len(f) > fieldGamemode {
		info.Gamemode = f[fieldGamemode]
	}
	if len(f) > fieldGamemodeNum {
		info.GamemodeNum = atoiOr(f[fieldGamemodeNum], 0)
	}
	if len(f) > fieldPortV4 {
		info.PortV4 = atoiOr(f[fieldPortV4], 0)
	}
	if len(f) > fieldPortV6 {
		info.PortV6 = atoiOr(f[fieldPortV6], 0)
	}
	return info, true
}

// String encodes the record back into a pong info string.
//
// Semicolons inside free text are replaced, not escaped: the format has no
// escape mechanism, so a semicolon in an operator's MOTD would shift every
// later field by one and corrupt the whole entry in the server list.
func (s ServerInfo) String() string {
	f := make([]string, fieldCount)
	f[fieldEdition] = orDefault(s.Edition, "MCPE")
	f[fieldMOTD] = sanitize(s.MOTD)
	f[fieldProtocol] = strconv.Itoa(s.Protocol)
	f[fieldVersion] = sanitize(s.VersionName)
	f[fieldOnline] = strconv.Itoa(s.Online)
	f[fieldMax] = strconv.Itoa(s.Max)
	f[fieldGUID] = strconv.FormatUint(s.GUID, 10)
	f[fieldSubMOTD] = sanitize(s.SubMOTD)
	f[fieldGamemode] = orDefault(sanitize(s.Gamemode), "Survival")
	f[fieldGamemodeNum] = strconv.Itoa(s.GamemodeNum)
	f[fieldPortV4] = strconv.Itoa(s.PortV4)
	f[fieldPortV6] = strconv.Itoa(s.PortV6)

	// The trailing separator is what real servers emit; some clients are picky.
	return strings.Join(f, ";") + ";"
}

// WithMOTD returns a copy carrying a different description, used to swap in
// the offline banner without disturbing the rest of what the backend said.
func (s ServerInfo) WithMOTD(motd string) ServerInfo {
	s.MOTD = motd
	return s
}

// WithPlayers returns a copy carrying different player counts.
func (s ServerInfo) WithPlayers(online, max int) ServerInfo {
	s.Online, s.Max = online, max
	return s
}

func sanitize(v string) string {
	if !strings.ContainsAny(v, ";\x00") {
		return v
	}
	return strings.NewReplacer(";", ":", "\x00", "").Replace(v)
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func atoiOr(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}
