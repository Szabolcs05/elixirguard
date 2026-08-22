package mc

import (
	"encoding/json"
	"errors"
)

// Packet ids in the Status state.
const (
	statusRequestID  = 0x00
	statusResponseID = 0x00
	pingID           = 0x01
	pongID           = 0x01
)

// disconnectLoginID is the Disconnect packet in the Login state. It is how the
// proxy tells a joining player the backend is unavailable; the Status-state
// Disconnect has a different id and is not used here.
const disconnectLoginID = 0x00

// Status is a cached server-list response.
//
// It is held as decoded JSON members rather than a typed struct on purpose.
// The response carries fields the proxy has no business understanding —
// "enforcesSecureChat", Forge's "forgeData" mod list, custom fields from
// server plugins — and a modded client will refuse to connect if forgeData is
// dropped. Keeping the raw members means the proxy can rewrite the MOTD and
// player counts while passing everything else through byte-for-byte.
type Status struct {
	members map[string]json.RawMessage
}

// ErrBadStatus means the backend's status response was not usable JSON.
var ErrBadStatus = errors.New("mc: malformed status response")

// ParseStatus decodes a status response body.
func ParseStatus(b []byte) (*Status, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, ErrBadStatus
	}
	if m == nil {
		return nil, ErrBadStatus
	}
	return &Status{members: m}, nil
}

// NewStatus builds a status response from scratch. This is what players see
// when the backend has never answered — at first start, or while it is down
// and no earlier response was ever cached.
func NewStatus(motd string, versionName string, protocol int32, online, max int) *Status {
	s := &Status{members: map[string]json.RawMessage{}}
	s.SetDescription(motd)
	s.SetVersion(versionName, protocol)
	s.SetPlayers(online, max)
	return s
}

// Clone returns a deep-enough copy that mutating the result cannot affect the
// original. The values are immutable raw JSON, so copying the map suffices.
//
// The health checker hands the same cached Status to every concurrent pinger,
// so callers that override the MOTD must clone first.
func (s *Status) Clone() *Status {
	m := make(map[string]json.RawMessage, len(s.members))
	for k, v := range s.members {
		m[k] = v
	}
	return &Status{members: m}
}

// SetDescription replaces the MOTD with plain text, preserving section-sign
// colour codes. Encoding it as a "text" component rather than a bare string
// keeps modern clients happy while remaining readable to old ones.
func (s *Status) SetDescription(text string) {
	b, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return // unreachable: a map of strings always marshals
	}
	s.members["description"] = b
}

// SetVersion replaces the reported version name and protocol number.
//
// Echoing the client's own protocol number back is what makes a server appear
// joinable rather than showing a red incompatible-version cross, which matters
// for the offline banner: the player should read the maintenance message, not
// a version mismatch.
func (s *Status) SetVersion(name string, protocol int32) {
	b, err := json.Marshal(map[string]any{"name": name, "protocol": protocol})
	if err != nil {
		return
	}
	s.members["version"] = b
}

// SetPlayers replaces the online and maximum player counts, dropping any
// player-name sample the backend included.
func (s *Status) SetPlayers(online, max int) {
	b, err := json.Marshal(map[string]int{"online": online, "max": max})
	if err != nil {
		return
	}
	s.members["players"] = b
}

// Players reports the online and maximum counts the response carries.
func (s *Status) Players() (online, max int, ok bool) {
	raw, present := s.members["players"]
	if !present {
		return 0, 0, false
	}
	var p struct {
		Online *int `json:"online"`
		Max    *int `json:"max"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.Online == nil || p.Max == nil {
		return 0, 0, false
	}
	return *p.Online, *p.Max, true
}

// VersionName reports the version string the backend advertises, if any.
func (s *Status) VersionName() string {
	raw, ok := s.members["version"]
	if !ok {
		return ""
	}
	var v struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	return v.Name
}

// JSON encodes the response.
func (s *Status) JSON() []byte {
	b, err := json.Marshal(s.members)
	if err != nil {
		// Every member came from valid JSON, so this cannot fail in practice;
		// an empty object is still a parseable response if it somehow does.
		return []byte("{}")
	}
	return b
}

// BuildStatusResponse frames a Status Response packet around a JSON body.
func BuildStatusResponse(body []byte) []byte {
	return NewPacket(statusResponseID).String(string(body)).Frame()
}

// BuildPong frames a Pong Response echoing the client's ping payload.
func BuildPong(payload int64) []byte {
	return NewPacket(pongID).Int64(payload).Frame()
}

// BuildStatusRequest frames the empty Status Request packet. The health
// checker sends this to the backend.
func BuildStatusRequest() []byte {
	return NewPacket(statusRequestID).Frame()
}

// BuildPing frames a Ping Request. The health checker uses the round trip to
// measure backend latency.
func BuildPing(payload int64) []byte {
	return NewPacket(pingID).Int64(payload).Frame()
}

// BuildHandshake frames a Handshake packet. The health checker sends one to
// open a status conversation with the backend.
func BuildHandshake(protocol int32, host string, port uint16, nextState int32) []byte {
	p := NewPacket(0x00).VarInt(protocol).String(host)
	p.Raw([]byte{byte(port >> 8), byte(port)})
	return p.VarInt(nextState).Frame()
}

// BuildLoginDisconnect frames a Login-state Disconnect carrying a chat
// component. This is the kick message a player sees when the backend is down.
func BuildLoginDisconnect(text string) []byte {
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		body = []byte(`{"text":"Server unavailable"}`)
	}
	return NewPacket(disconnectLoginID).String(string(body)).Frame()
}

// ParseStatusResponse extracts the JSON body from a Status Response packet.
func ParseStatusResponse(payload []byte) (*Status, error) {
	body, err := NewBuf(payload).ReadString(MaxClientFrame)
	if err != nil {
		return nil, err
	}
	return ParseStatus([]byte(body))
}

// ParsePingPayload extracts the echo value from a Ping Request packet.
func ParsePingPayload(payload []byte) (int64, error) {
	return NewBuf(payload).ReadInt64()
}
