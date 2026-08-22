// Package config loads and validates ElixirGuard's single YAML file.
//
// The file is the whole interface for operating the proxy, so validation is
// deliberately strict and its errors name the offending route: a typo that
// silently disables filtering, or points a listener at the wrong backend, is
// worse than a refusal to start.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level document.
type Config struct {
	Panel  Panel   `yaml:"panel" json:"panel"`
	Log    Log     `yaml:"log" json:"log"`
	Stats  Stats   `yaml:"stats" json:"stats"`
	Routes []Route `yaml:"routes" json:"routes"`

	// ShutdownGrace bounds how long stopping the proxy waits for relayed
	// sessions to end before closing them. It is a bound on shutdown, not a
	// promise to players: nobody disconnects inside any tolerable window, so
	// what this buys is a stop that is quick and clean instead of one that
	// hangs until the service manager sends SIGKILL and loses the last
	// session-end events with it.
	ShutdownGrace Duration `yaml:"shutdown_grace" json:"shutdown_grace"`

	Reputation Reputation `yaml:"reputation" json:"reputation"`
}

// Reputation configures the record of which addresses have actually played.
//
// It exists for one decision: under load, who must not be thrown out. A player
// with a long history is almost certainly a person, and shedding them to save
// the server is the worst trade available.
type Reputation struct {
	// Enabled turns the record off entirely. Off, nothing is written and no
	// address is ever trusted, so every limit applies to everyone equally.
	Enabled bool `yaml:"enabled" json:"enabled"`

	// DBPath is the SQLite file holding the history.
	DBPath string `yaml:"db_path" json:"db_path"`

	// Retention forgets addresses not seen within the window. This is a
	// privacy control as much as housekeeping: the rows record which addresses
	// played and for how long, which is personal data in most jurisdictions
	// that have a view on it.
	Retention Duration `yaml:"retention" json:"retention"`

	// TrustedSessions and TrustedPlaytime are what an address must have
	// accumulated to be trusted. Both are required: session counts alone can be
	// run up by connecting and dropping, and time alone by one idle connection
	// left open. Leaving both at zero trusts nobody, which is the safe default
	// for an operator who has not thought about the numbers.
	TrustedSessions int      `yaml:"trusted_sessions" json:"trusted_sessions"`
	TrustedPlaytime Duration `yaml:"trusted_playtime" json:"trusted_playtime"`
}

// Panel configures the built-in web dashboard.
type Panel struct {
	// Enabled turns the dashboard off entirely.
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Listen defaults to loopback: the panel has no TLS of its own, so
	// exposing it directly would put an admin session on the open internet.
	Listen    string `yaml:"listen" json:"listen"`
	AdminUser string `yaml:"admin_user" json:"admin_user"`
	// AdminHash is an argon2id hash written by "elixirguard admin passwd".
	AdminHash string `yaml:"admin_hash" json:"-"`
	// SessionTTL bounds how long a panel login stays valid.
	SessionTTL Duration `yaml:"session_ttl" json:"session_ttl"`
}

// Log configures diagnostic output.
type Log struct {
	Level  string `yaml:"level" json:"level"`   // debug, info, warn, error
	Format string `yaml:"format" json:"format"` // text or json
}

// Stats configures the statistics pipeline.
type Stats struct {
	// DBPath is the SQLite file holding rolled-up history. Empty keeps
	// statistics in memory only, losing them on restart.
	DBPath string `yaml:"db_path" json:"db_path"`
	// Retention bounds how far back rolled-up history is kept.
	Retention Duration `yaml:"retention" json:"retention"`
	// GeoIPPath is an optional MaxMind GeoLite2 Country database. Without one
	// the panel simply omits the country breakdown.
	GeoIPPath string `yaml:"geoip_path" json:"geoip_path"`
	// RecentLimit bounds the in-memory ring of recent connections.
	RecentLimit int `yaml:"recent_limit" json:"recent_limit"`
	// Prometheus exposes the counters at /metrics on the panel listener.
	Prometheus bool `yaml:"prometheus" json:"prometheus"`
}

// Route is one listener and the backend it feeds.
type Route struct {
	Name string `yaml:"name" json:"name"`

	// Enabled switches the whole route off without deleting it. A disabled
	// route binds nothing, is not health-checked, and is not validated — so a
	// half-filled Geyser or voice-chat block can sit in the file harmlessly
	// until it is wanted. Absent means enabled.
	Enabled *bool `yaml:"enabled" json:"enabled"`

	Listen  string `yaml:"listen" json:"listen"`
	Proto   string `yaml:"proto" json:"proto"` // tcp or udp
	Backend string `yaml:"backend" json:"backend"`

	// Hostnames restricts a TCP route to clients that connected using one of
	// these addresses, supporting a leading "*." wildcard. Empty accepts any
	// hostname, which is what a single-server setup wants.
	Hostnames []string `yaml:"hostnames" json:"hostnames"`

	// RewriteHost replaces the address in the handshake forwarded upstream.
	// Left empty the client's own bytes are relayed untouched, which is what
	// keeps Velocity virtual hosts and Geyser's forward-hostname working.
	RewriteHost string `yaml:"rewrite_host" json:"rewrite_host"`

	ProxyProtocol ProxyProtocol `yaml:"proxy_protocol" json:"proxy_protocol"`

	// RakNet enables Bedrock-aware handling on a UDP route: datagrams that are
	// not valid RakNet are dropped before a session is allocated, and
	// unconnected pings can be answered locally.
	RakNet bool `yaml:"raknet" json:"raknet"`

	Status     StatusConfig `yaml:"status" json:"status"`
	Limits     Limits       `yaml:"limits" json:"limits"`
	Mitigation Mitigation   `yaml:"mitigation" json:"mitigation"`
}

// Mitigation tightens admission automatically while a route is under load, and
// relaxes again once it is not.
//
// The limits in Limits are fixed numbers chosen for a normal day. Choosing them
// for the worst day instead would refuse real players every other day, so the
// levels here let a route run permissively until something is clearly wrong.
//
// What each level tightens is deliberately restricted to newcomers — addresses
// with no history of having played here. An escalation that squeezed everyone
// equally would disconnect the regulars in order to survive an attack aimed at
// them, which is not surviving it.
type Mitigation struct {
	// Enabled turns escalation off, leaving the fixed limits in force.
	Enabled bool `yaml:"enabled" json:"enabled"`

	// Level1, Level2 and Level3 are login attempts per second sustained over a
	// second before that level engages. They should sit well above the busiest
	// honest minute this route sees: a restart or a streamer produces a real
	// clump, and treating that as an attack is the failure mode to avoid.
	Level1 int `yaml:"level1_logins_per_second" json:"level1_logins_per_second"`
	Level2 int `yaml:"level2_logins_per_second" json:"level2_logins_per_second"`
	Level3 int `yaml:"level3_logins_per_second" json:"level3_logins_per_second"`

	// NewcomerLogins is the budget, in logins per second, shared by every
	// address without history once level 1 engages. It halves at each level
	// above that. Trusted addresses never draw on it.
	//
	// It is a budget rather than a block on purpose. A genuine spike is often
	// real people arriving, and refusing every newcomer during one turns a busy
	// evening into an outage for exactly the players a server wants to keep.
	NewcomerLogins int `yaml:"newcomer_logins_per_second" json:"newcomer_logins_per_second"`

	// Cooldown is how long a level must be quiet before stepping down. Without
	// it the level oscillates: escalating suppresses the traffic that caused
	// it, which immediately looks like grounds to de-escalate.
	Cooldown Duration `yaml:"cooldown" json:"cooldown"`
}

// StatusConfig controls how server-list pings are handled.
type StatusConfig struct {
	// Mode is "cache" to answer pings from the proxy, or "passthrough" to
	// relay them to the backend. Caching is what absorbs ping floods.
	Mode string `yaml:"mode" json:"mode"`
	// Refresh is how often the cached response is renewed from the backend, so
	// an edited MOTD still reaches players.
	Refresh Duration `yaml:"refresh" json:"refresh"`
	// Timeout bounds a single refresh attempt.
	Timeout Duration `yaml:"timeout" json:"timeout"`
	// FailuresToOffline is how many consecutive failed refreshes mark the
	// backend down. More than one avoids flapping on a single dropped packet.
	FailuresToOffline int `yaml:"failures_to_offline" json:"failures_to_offline"`

	Offline OfflineConfig `yaml:"offline" json:"offline"`
}

// OfflineConfig is what players see while the backend is unreachable.
type OfflineConfig struct {
	// MOTD replaces the server-list description.
	MOTD string `yaml:"motd" json:"motd"`
	// Kick is the disconnect message shown to someone who tries to join.
	Kick string `yaml:"kick" json:"kick"`
	// VersionName is the version string shown in the list. Left empty the
	// proxy echoes the client's own protocol, so the entry appears joinable
	// and the player reads the MOTD instead of a version-mismatch cross.
	VersionName string `yaml:"version_name" json:"version_name"`
	// MaxPlayers is the slot count shown while offline.
	MaxPlayers int `yaml:"max_players" json:"max_players"`
}

// Limits are the per-route safety rails. Defaults are permissive: they exist
// so one peer cannot exhaust the proxy, not to filter players.
type Limits struct {
	// MaxConnsPerIP caps concurrent connections, or sessions on a UDP route,
	// from a single address. Zero disables the cap.
	MaxConnsPerIP int `yaml:"max_conns_per_ip" json:"max_conns_per_ip"`
	// MaxConns caps concurrent connections across the whole route.
	MaxConns int `yaml:"max_conns" json:"max_conns"`
	// HandshakeTimeout bounds how long an unauthenticated connection may sit
	// before it has sent something we can route on.
	HandshakeTimeout Duration `yaml:"handshake_timeout" json:"handshake_timeout"`
	// DialTimeout bounds connecting to the backend.
	DialTimeout Duration `yaml:"dial_timeout" json:"dial_timeout"`
	// IdleTimeout evicts a UDP session that has gone quiet.
	IdleTimeout Duration `yaml:"idle_timeout" json:"idle_timeout"`
	// PongPerSecond caps unconnected-ping replies per source address. The
	// reply is larger than the request, so an unbounded responder is an
	// amplification reflector.
	//
	// The cap has to clear what a real Bedrock client does, which is far more
	// than one ping a second: with the server list open a client pings every
	// entry repeatedly, and a limit set for the average makes the server
	// flicker between online and offline in the list. An earlier default of 10
	// refused hundreds of legitimate pings from a single player. The
	// amplification this guards against is modest anyway — a 143-byte pong for
	// a 61-byte ping, around 2.3x — so the cap can be generous and still do
	// its job.
	PongPerSecond int `yaml:"pong_per_second" json:"pong_per_second"`

	// ConnsPerSecondPerIP caps how fast one address may open connections, as
	// opposed to MaxConnsPerIP which caps how many it may hold at once. The two
	// catch different things: a slow drip that never exceeds the concurrency
	// cap still costs a handshake and a backend dial every time.
	ConnsPerSecondPerIP int `yaml:"conns_per_second_per_ip" json:"conns_per_second_per_ip"`

	// ConnsPerSecondPerPrefix caps the same thing per network block. One
	// address per connection is cheap for anyone holding a /24, and free for
	// anyone with an IPv6 allocation — a single /64 contains more addresses
	// than the entire IPv4 internet, so a per-address limit there is close to
	// no limit at all.
	ConnsPerSecondPerPrefix int `yaml:"conns_per_second_per_prefix" json:"conns_per_second_per_prefix"`

	// PrefixV4 and PrefixV6 set the block sizes that grouping uses. The
	// defaults, /24 and /64, are the smallest blocks routinely assigned to a
	// single customer: small enough to group one attacker's addresses, large
	// enough not to group unrelated people together.
	PrefixV4 int `yaml:"prefix_v4" json:"prefix_v4"`
	PrefixV6 int `yaml:"prefix_v6" json:"prefix_v6"`

	// LoginsPerSecond and StatusPerSecond cap the whole route rather than one
	// peer. A flood spread thinly across thousands of addresses passes every
	// per-address check while still saturating what is downstream.
	LoginsPerSecond int `yaml:"logins_per_second" json:"logins_per_second"`
	StatusPerSecond int `yaml:"status_per_second" json:"status_per_second"`

	// BackendDialsPerSecond caps how fast this proxy opens connections to the
	// origin. It is the one limit here that protects the backend rather than
	// the proxy, and the only defence against the proxy becoming the attack:
	// every well-formed handshake earns a backend dial, so a flood of valid
	// logins is relayed faithfully until the origin falls over. Refusing the
	// excess here costs those players a connection; not refusing it costs
	// everyone the server.
	BackendDialsPerSecond int `yaml:"backend_dials_per_second" json:"backend_dials_per_second"`

	// Allow, when non-empty, restricts the route to these CIDRs or addresses.
	Allow []string `yaml:"allow" json:"allow"`
	// Deny rejects these CIDRs or addresses. Deny is evaluated first.
	Deny []string `yaml:"deny" json:"deny"`
}

// Proxy-protocol emission modes.
const (
	// ProxyNone sends no header.
	ProxyNone = "none"
	// ProxyFirst sends a header only on the opening datagram of a UDP session.
	//
	// This is what Geyser wants, and the reason is in RakProxyServerHandler in
	// CloudburstMC's RakNet transport, which is what Geyser delegates to via
	// RAK_PROXY_PROTOCOL. On the first datagram from an address it decodes the
	// header, consumes those bytes, and caches sender -> real client. On every
	// later datagram it takes the cached address and forwards the packet
	// unchanged — without looking for or stripping a header.
	//
	// So a header on a later datagram is not removed: RakNet reads the PROXY
	// signature as packet data and discards it. The symptom is a server that
	// answers pings and stalls the moment a client tries to connect, because
	// Open Connection Request 2 is the first packet after the mapping exists.
	//
	// The cache is an ExpiringMap on an ACCESSED policy, so it survives as long
	// as traffic keeps flowing and expires only after a genuinely idle session.
	ProxyFirst = "first"
	// ProxyEvery sends a header on every datagram, for a backend that decodes
	// one per packet. On a TCP route this is identical to ProxyFirst, since a
	// stream has only one opening.
	ProxyEvery = "every"
)

// ProxyProtocol says whether and how to prepend a PROXY v2 header.
//
// It accepts three spellings so the common cases stay short:
//
//	proxy_protocol: true
//	proxy_protocol: every
//	proxy_protocol: {mode: every}
type ProxyProtocol struct {
	Mode string
}

// UnmarshalYAML accepts a boolean, a bare mode string, or a mapping.
func (p *ProxyProtocol) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		var b bool
		if err := n.Decode(&b); err == nil {
			p.Mode = ProxyNone
			if b {
				p.Mode = ProxyEvery
			}
			return nil
		}
		var s string
		if err := n.Decode(&s); err != nil {
			return fmt.Errorf("proxy_protocol: %w", err)
		}
		p.Mode = strings.ToLower(strings.TrimSpace(s))
		return nil

	case yaml.MappingNode:
		var m struct {
			Mode string `yaml:"mode" json:"mode"`
		}
		if err := n.Decode(&m); err != nil {
			return fmt.Errorf("proxy_protocol: %w", err)
		}
		p.Mode = strings.ToLower(strings.TrimSpace(m.Mode))
		return nil
	}
	return fmt.Errorf("proxy_protocol: expected a boolean, a mode name, or a mapping")
}

// MarshalYAML writes the short boolean form for TCP-style on/off and the
// explicit mode otherwise, so a file the panel rewrites still reads naturally.
func (p ProxyProtocol) MarshalYAML() (any, error) {
	return p.Mode, nil
}

// Enabled reports whether any header is emitted.
func (p ProxyProtocol) Enabled() bool {
	return p.Mode != "" && p.Mode != ProxyNone
}

// EveryDatagram reports whether a UDP route repeats the header on each packet.
func (p ProxyProtocol) EveryDatagram() bool {
	return p.Mode == ProxyEvery
}

// Duration is a time.Duration that reads YAML's "10s" and "5m" spellings,
// which time.Duration does not do on its own.
type Duration time.Duration

// UnmarshalYAML parses a Go duration string, or a bare number of seconds.
//
// Both spellings must be tried in turn rather than switched on the node's
// type: yaml.v3 will happily decode the scalar 3 into the string "3", so a
// string that fails to parse as a duration still has to fall through to the
// numeric reading.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err == nil {
		if v, err := time.ParseDuration(s); err == nil {
			*d = Duration(v)
			return nil
		}
	}
	var secs float64
	if err := n.Decode(&secs); err == nil {
		*d = Duration(time.Duration(secs * float64(time.Second)))
		return nil
	}
	return fmt.Errorf("invalid duration %q: want a value like \"10s\", \"500ms\" or a number of seconds", n.Value)
}

// MarshalYAML writes the duration back in its "10s" spelling.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// D converts to a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Or returns the duration, or def when unset.
func (d Duration) Or(def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return time.Duration(d)
}

// Protocol names for Route.Proto.
const (
	ProtoTCP = "tcp"
	ProtoUDP = "udp"
)

// Status modes.
const (
	StatusCache       = "cache"
	StatusPassthrough = "passthrough"
)

// Load reads, defaults and validates the config at path. This is what the
// proxy itself uses: it will not start on a configuration it cannot honour.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// LoadLenient reads and defaults the config without validating it.
//
// Diagnostic and editing commands use this. A tool whose job is to report what
// is wrong with a configuration — or to set an unrelated password inside it —
// must not refuse to run because something is wrong with it. Callers that
// intend to act on the configuration call Validate themselves.
func LoadLenient(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseLenient(b)
}

// ParseLenient decodes and defaults a config document without validating it.
func ParseLenient(b []byte) (*Config, error) {
	return parse(b, false)
}

// Parse decodes, defaults and validates a config document.
func Parse(b []byte) (*Config, error) {
	return parse(b, true)
}

func parse(b []byte, validate bool) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	// Reject unknown fields: a misspelled key would otherwise be silently
	// ignored, leaving an operator convinced a limit is in force when it is not.
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	c.applyDefaults()
	if validate {
		if err := c.Validate(); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

// applyDefaults fills unset fields with values that are safe for a first run.
func (c *Config) applyDefaults() {
	if c.Panel.Listen == "" {
		c.Panel.Listen = "127.0.0.1:8080"
	}
	if c.Panel.AdminUser == "" {
		c.Panel.AdminUser = "admin"
	}
	if c.Panel.SessionTTL == 0 {
		c.Panel.SessionTTL = Duration(12 * time.Hour)
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "text"
	}
	if c.Stats.Retention == 0 {
		c.Stats.Retention = Duration(30 * 24 * time.Hour)
	}
	if c.Stats.RecentLimit == 0 {
		c.Stats.RecentLimit = 500
	}
	if c.ShutdownGrace == 0 {
		c.ShutdownGrace = Duration(5 * time.Second)
	}
	if c.Reputation.Retention == 0 {
		c.Reputation.Retention = Duration(90 * 24 * time.Hour)
	}

	for i := range c.Routes {
		c.Routes[i].applyDefaults()
	}
}

func (r *Route) applyDefaults() {
	if r.Enabled == nil {
		on := true
		r.Enabled = &on
	}
	r.Proto = strings.ToLower(strings.TrimSpace(r.Proto))
	if r.Proto == "" {
		r.Proto = ProtoTCP
	}
	if r.ProxyProtocol.Mode == "" {
		r.ProxyProtocol.Mode = ProxyNone
	}

	if r.Status.Mode == "" {
		r.Status.Mode = StatusCache
	}
	if r.Status.Refresh == 0 {
		r.Status.Refresh = Duration(10 * time.Second)
	}
	if r.Status.Timeout == 0 {
		r.Status.Timeout = Duration(3 * time.Second)
	}
	if r.Status.FailuresToOffline == 0 {
		r.Status.FailuresToOffline = 3
	}
	if r.Status.Offline.MOTD == "" {
		r.Status.Offline.MOTD = "§cServer is currently offline"
	}
	if r.Status.Offline.Kick == "" {
		r.Status.Offline.Kick = "§cThe server is currently offline. Please try again shortly."
	}
	if r.Status.Offline.MaxPlayers == 0 {
		r.Status.Offline.MaxPlayers = 100
	}

	if r.Limits.HandshakeTimeout == 0 {
		r.Limits.HandshakeTimeout = Duration(5 * time.Second)
	}
	if r.Limits.DialTimeout == 0 {
		r.Limits.DialTimeout = Duration(5 * time.Second)
	}
	if r.Limits.IdleTimeout == 0 {
		r.Limits.IdleTimeout = Duration(60 * time.Second)
	}
	if r.Limits.PongPerSecond == 0 {
		r.Limits.PongPerSecond = 60
	}
	if r.Limits.PrefixV4 == 0 {
		r.Limits.PrefixV4 = 24
	}
	if r.Limits.PrefixV6 == 0 {
		r.Limits.PrefixV6 = 64
	}
	if r.Mitigation.Cooldown == 0 {
		r.Mitigation.Cooldown = Duration(60 * time.Second)
	}
	// The rate limits default to off. They are the controls most likely to
	// refuse a real player when set from a guess, and an operator who has not
	// chosen a number has not told us what their normal looks like. The
	// starter configuration ships them switched on with sized values and the
	// reasoning beside each one.
	// Hostname matching is case-insensitive; normalise once at load so the hot
	// path can compare directly.
	for i, h := range r.Hostnames {
		r.Hostnames[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	}
}

// Problems reports every reason the configuration would not start, rather than
// only the first. "config check" uses this so one run tells an operator
// everything they need to fix.
func (c *Config) Problems() []error {
	var out []error
	if err := c.Validate(); err != nil {
		out = append(out, err)
	}

	// Validate returns early, so walk the routes independently to surface the
	// rest. Duplicates are filtered by message.
	seen := map[string]bool{}
	for _, err := range out {
		seen[err.Error()] = true
	}
	for i, r := range c.Active() {
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("routes[%d]", i)
		}
		if err := r.validate(label); err != nil && !seen[err.Error()] {
			seen[err.Error()] = true
			out = append(out, err)
		}
	}
	return out
}

// On reports whether the route is enabled. It is safe on a route that has not
// been defaulted, where the field is still nil.
func (r *Route) On() bool { return r.Enabled == nil || *r.Enabled }

// Active returns the routes that are switched on, which is the only set the
// proxy ever acts on.
func (c *Config) Active() []*Route {
	var out []*Route
	for i := range c.Routes {
		if c.Routes[i].On() {
			out = append(out, &c.Routes[i])
		}
	}
	return out
}

// Validate reports the first problem that would make the proxy misbehave.
//
// Disabled routes are skipped entirely: an unused block is not a problem to
// report, and refusing to start because of one would defeat the point of
// having a switch.
func (c *Config) Validate() error {
	if len(c.Routes) == 0 {
		return errors.New("config: no routes defined; the proxy would listen on nothing")
	}
	if len(c.Active()) == 0 {
		return errors.New("config: every route is disabled; the proxy would listen on nothing")
	}
	if c.Panel.Enabled {
		if err := validateHostPort(c.Panel.Listen); err != nil {
			return fmt.Errorf("panel.listen: %w", err)
		}
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log.level: %q is not one of debug, info, warn, error", c.Log.Level)
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		return fmt.Errorf("log.format: %q is not one of text, json", c.Log.Format)
	}

	names := map[string]bool{}
	groups := map[string][]*Route{}

	for i, r := range c.Active() {
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("routes[%d]", i)
		}
		if err := r.validate(label); err != nil {
			return err
		}
		if names[r.Name] {
			return fmt.Errorf("routes: duplicate name %q", r.Name)
		}
		names[r.Name] = true

		key := r.Proto + "/" + r.Listen
		groups[key] = append(groups[key], r)
	}

	for key, group := range groups {
		if err := validateGroup(key, group); err != nil {
			return err
		}
	}
	return nil
}

// validateGroup checks the routes that share one listening socket.
//
// Several TCP routes may share a port and be told apart by the hostname the
// client connected with — that is how one proxy fronts several backends, the
// way TCPShield does. UDP has no equivalent field in the datagram, so a shared
// UDP port is always a mistake.
func validateGroup(key string, group []*Route) error {
	if len(group) == 1 {
		return nil
	}

	if group[0].Proto == ProtoUDP {
		return fmt.Errorf("routes: %q and %q both listen on %s, and udp datagrams "+
			"carry no hostname to tell them apart", group[0].Name, group[1].Name, key)
	}

	seen := map[string]string{}
	catchAll := ""
	for _, r := range group {
		if len(r.Hostnames) == 0 {
			if catchAll != "" {
				return fmt.Errorf("routes: %q and %q both listen on %s with no hostnames; "+
					"only one route per port may be the catch-all", catchAll, r.Name, key)
			}
			catchAll = r.Name
			continue
		}
		for _, h := range r.Hostnames {
			if other, dup := seen[h]; dup {
				return fmt.Errorf("routes: %q and %q both claim hostname %q on %s",
					other, r.Name, h, key)
			}
			seen[h] = r.Name
		}
	}
	return nil
}

func (r *Route) validate(label string) error {
	if r.Name == "" {
		return fmt.Errorf("%s: name is required", label)
	}
	if r.Proto != ProtoTCP && r.Proto != ProtoUDP {
		return fmt.Errorf("route %q: proto is %q, want tcp or udp", r.Name, r.Proto)
	}
	if err := validateHostPort(r.Listen); err != nil {
		return fmt.Errorf("route %q: listen: %w", r.Name, err)
	}
	if err := validateHostPort(r.Backend); err != nil {
		return fmt.Errorf("route %q: backend: %w", r.Name, err)
	}

	switch r.ProxyProtocol.Mode {
	case ProxyNone, ProxyFirst, ProxyEvery:
	default:
		return fmt.Errorf("route %q: proxy_protocol mode is %q, want none, first or every",
			r.Name, r.ProxyProtocol.Mode)
	}
	switch r.Status.Mode {
	case StatusCache, StatusPassthrough:
	default:
		return fmt.Errorf("route %q: status.mode is %q, want cache or passthrough",
			r.Name, r.Status.Mode)
	}

	if r.Proto == ProtoUDP {
		if len(r.Hostnames) > 0 {
			return fmt.Errorf("route %q: hostnames cannot be used on a udp route; "+
				"datagrams carry no hostname to route on", r.Name)
		}
		if r.RewriteHost != "" {
			return fmt.Errorf("route %q: rewrite_host cannot be used on a udp route", r.Name)
		}
	} else if r.RakNet {
		return fmt.Errorf("route %q: raknet is a udp-only option; "+
			"Bedrock clients do not connect over tcp", r.Name)
	}

	// Answering Bedrock pings locally means synthesising a RakNet pong, which
	// only the RakNet-aware path knows how to build.
	if r.Proto == ProtoUDP && !r.RakNet && r.Status.Mode == StatusCache {
		return fmt.Errorf("route %q: status.mode \"cache\" on a udp route requires raknet: true; "+
			"use \"passthrough\" for plain relays such as voice chat", r.Name)
	}

	// The starter config ships placeholders. Left in place they are
	// syntactically valid host:port, so nothing else here objects — the route
	// simply fails to resolve at runtime, long after the operator has stopped
	// looking. Saying so at check time is the whole point of check time.
	if strings.Contains(r.Backend, placeholderHost) {
		return fmt.Errorf("route %q: backend is still the %s placeholder from the starter config; "+
			"set it to your game server's address, or delete this route if you do not run one",
			r.Name, placeholderHost)
	}

	if err := r.validateNotSelfReferential(); err != nil {
		return err
	}

	for _, cidr := range append(append([]string{}, r.Limits.Allow...), r.Limits.Deny...) {
		if err := validatePrefix(cidr); err != nil {
			return fmt.Errorf("route %q: %w", r.Name, err)
		}
	}
	return nil
}

// validateNotSelfReferential rejects a backend that points back at the route's
// own listener.
//
// This is a real misconfiguration, not a theoretical one: running the proxy on
// the same machine as the game server and setting the backend to 127.0.0.1
// produces it, and "elixirguard config init --backend 127.0.0.1" writes it
// directly. The consequences are bad in both directions — the health check
// reports the backend as up because the proxy is answering its own probe, and
// on a route without PROXY protocol every connection is relayed straight back
// into the listener until the process runs out of file descriptors.
func (r *Route) validateNotSelfReferential() error {
	listenHost, listenPort, err := net.SplitHostPort(r.Listen)
	if err != nil {
		return nil // already reported by the listen check
	}
	backendHost, backendPort, err := net.SplitHostPort(r.Backend)
	if err != nil {
		return nil
	}

	// Different ports can never collide, whatever the addresses are. This is
	// also what keeps the common "0.0.0.0:25565 -> 10.0.0.5:25565" shape from
	// being flagged: same port, but a backend that is not this machine.
	if listenPort != backendPort {
		return nil
	}

	if r.Listen == r.Backend || (isLoopbackHost(backendHost) && listensLocally(listenHost)) {
		return fmt.Errorf("route %q: backend %s is this route's own listener, so the proxy would "+
			"relay to itself; point it at the game server's address instead, or change the "+
			"listening port", r.Name, r.Backend)
	}
	return nil
}

// isLoopbackHost reports whether a host refers to this machine's loopback.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// listensLocally reports whether a listen host accepts connections arriving on
// loopback — either because it binds every interface, or loopback itself.
func listensLocally(host string) bool {
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		return true
	}
	return isLoopbackHost(host)
}

func validateHostPort(s string) error {
	if s == "" {
		return errors.New("required")
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("%q is not host:port", s)
	}
	if port == "" {
		return fmt.Errorf("%q has no port", s)
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return fmt.Errorf("%q has an invalid port", s)
	}
	_ = host // an empty host means "all interfaces", and names resolve at dial time
	return nil
}

func validatePrefix(s string) error {
	if strings.Contains(s, "/") {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("%q is not a valid CIDR", s)
		}
		return nil
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("%q is not a valid IP address or CIDR", s)
	}
	return nil
}

// MatchHost reports whether a client-supplied hostname selects this route.
// An empty Hostnames list accepts anything, which is the single-server case.
func (r *Route) MatchHost(host string) bool {
	if len(r.Hostnames) == 0 {
		return true
	}
	for _, pattern := range r.Hostnames {
		if pattern == host {
			return true
		}
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
			// "*.example.com" matches any subdomain, and the bare apex too,
			// which is what an operator setting a wildcard expects.
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
		}
	}
	return false
}

// Validate reports whether this single route is usable, for tools that check
// routes one at a time rather than refusing the whole document.
func (r *Route) Validate() error {
	label := r.Name
	if label == "" {
		label = "route"
	}
	return r.validate(label)
}

// MarshalJSON writes the duration in the same "10s" spelling the file uses, so
// what the panel shows in a field is what an operator would type by hand.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON accepts that spelling back, and a bare number of seconds,
// matching what UnmarshalYAML allows.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q: want a value like \"10s\" or \"500ms\"", s)
		}
		*d = Duration(v)
		return nil
	}
	var secs float64
	if err := json.Unmarshal(b, &secs); err != nil {
		return fmt.Errorf("invalid duration: want a value like \"10s\" or a number of seconds")
	}
	*d = Duration(time.Duration(secs * float64(time.Second)))
	return nil
}

// MarshalJSON reduces the mode union to the single string the panel edits.
func (p ProxyProtocol) MarshalJSON() ([]byte, error) { return json.Marshal(p.Mode) }

// UnmarshalJSON reads that string back.
func (p *ProxyProtocol) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("invalid proxy_protocol: want %q, %q or %q", ProxyNone, ProxyFirst, ProxyEvery)
	}
	p.Mode = s
	return nil
}
