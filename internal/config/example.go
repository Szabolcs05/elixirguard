package config

import (
	"net"
	"strings"
)

// placeholderHost is what "config init" writes where the operator has to
// supply their own address. Validation rejects it so a forgotten placeholder
// is reported at check time rather than as a DNS failure at runtime.
const placeholderHost = "BACKEND_IP"

// Example is the starter config written by "elixirguard config init".
//
// It is a commented template rather than a marshalled struct: the comments are
// most of its value, and they explain the two settings an operator has to
// change plus the matching setting each backend needs.
const Example = `# ElixirGuard configuration
#
# Quick start:
#   1. Replace BACKEND_IP with your game server's address, in every route you
#      switch on. Only the Java route is enabled to begin with; set
#      "enabled: true" on the others if you run Geyser or a voice plugin.
#   2. Enable the matching option on the backend so it trusts the forwarded IP:
#        Paper 1.19+   config/paper-global.yml -> proxies.proxy-protocol: true
#        Velocity      velocity.toml           -> advanced.haproxy-protocol = true
#        BungeeCord    config.yml              -> proxy_protocol: true
#        Geyser        config.yml, bedrock:    -> enable-proxy-protocol: true
#   3. Firewall the backend so it only accepts traffic from this proxy's IP.
#      Without that step the origin address is still reachable and hiding it
#      achieves nothing.
#
# Note: once a backend requires PROXY protocol it stops accepting direct
# connections. That is the intended end state, but it will bite mid-migration.

panel:
  enabled: true
  # Loopback by default: the panel serves an admin session over plain HTTP, so
  # reach it with an SSH tunnel or put a TLS reverse proxy in front.
  #   ssh -N -L 8080:127.0.0.1:8080 root@this-vps
  listen: "127.0.0.1:8080"
  admin_user: admin
  admin_hash: ""            # set by: elixirguard admin passwd

log:
  level: info               # debug, info, warn, error
  format: text              # text or json

# How long stopping the proxy waits for relayed sessions to end before it
# closes them itself. This bounds shutdown; it does not spare players, who will
# not disconnect inside any window worth waiting. Left unbounded, "systemctl
# stop" with players online sat until systemd gave up and sent SIGKILL, which
# skips the flush and loses the last sessions from history.
shutdown_grace: 5s

stats:
  db_path: "/var/lib/elixirguard/stats.db"   # empty keeps history in memory only
  retention: 720h                            # 30 days
  recent_limit: 500
  prometheus: true                           # /metrics on the panel listener
  # geoip_path: "/var/lib/elixirguard/GeoLite2-Country.mmdb"

# Remembers which addresses have actually played here, so that mitigation can
# tighten on strangers without touching your regulars.
#
# Keyed on the address, never on the username or UUID a client claims: those
# arrive unverified in the login packet, and on a server that accepts unmigrated
# accounts anyone can type anyone's name. Trusting a claimed identity would hand
# the exemption to whoever asked for it.
#
# Retention is a privacy setting as much as housekeeping — these rows record
# which addresses played and for how long.
reputation:
  enabled: true
  db_path: "/var/lib/elixirguard/reputation.db"
  retention: 2160h          # 90 days
  # Both must be met. Session counts alone can be run up by connecting and
  # dropping in a loop; time alone by one idle connection left open.
  trusted_sessions: 3
  trusted_playtime: 30m

routes:
  # ---- Java Edition -------------------------------------------------------
  - name: java
    enabled: true
    listen: "0.0.0.0:25565"
    proto: tcp
    backend: "BACKEND_IP:25565"
    proxy_protocol: true
    # hostnames: ["play.example.com", "*.example.com"]   # empty accepts any
    status:
      mode: cache           # answer pings here instead of waking the backend
      refresh: 10s          # re-read the backend MOTD this often
      offline:
        motd: "§cServer is currently offline"
        kick: "§cThe server is currently offline. Please try again shortly."
    limits:
      # Concurrent connections from one address. This is a rail against a
      # single peer exhausting the proxy, not a filter — but it is also the
      # control that refuses the bulk of a connection flood, so it is a real
      # trade-off rather than a number to raise freely.
      #
      # It has to clear a whole household plus their server-list pings, since
      # a ping and a join both take a slot: admission is decided at accept,
      # before the handshake says which one this is. Three players refreshing
      # the list already pass 8.
      max_conns_per_ip: 16
      handshake_timeout: 5s

      # Arrival rate, as opposed to the concurrency cap above. A peer that
      # connects, disconnects and reconnects never holds two slots at once, so
      # the cap never sees it — but every attempt still costs a handshake and a
      # backend connection.
      conns_per_second_per_ip: 10
      # The same, per network block (/24 and /64 by default). One address per
      # connection is cheap for anyone holding a /24 and free for anyone with an
      # IPv6 allocation, so the per-address limit alone is easy to walk around.
      conns_per_second_per_prefix: 40

      # Route-wide ceilings, which catch a flood spread across too many
      # addresses for any per-source limit to notice. Size these above your
      # busiest honest minute — a restart or a streamer produces a real clump.
      logins_per_second: 30
      status_per_second: 200

      # The limit that protects your SERVER rather than this proxy. Every valid
      # login costs the origin a connection, so without a ceiling a flood of
      # well-formed handshakes is relayed faithfully until the origin falls
      # over, with this proxy delivering it. Set it a little above the fastest
      # your server genuinely fills.
      backend_dials_per_second: 30

    # Tightens admission automatically while the route is under load, and
    # relaxes once it is not. The fixed limits above are chosen for an ordinary
    # day; these let the route survive an extraordinary one without refusing
    # real players the rest of the time.
    #
    # Only newcomers — addresses with no history in the reputation database —
    # are restricted. Squeezing everyone equally would disconnect your regulars
    # in order to survive an attack aimed at them, which is not surviving it.
    mitigation:
      enabled: true
      # Login attempts per second sustained over a second before each level
      # engages. Set these well above your busiest honest minute: a restart or a
      # streamer produces a real clump, and treating that as an attack is the
      # failure to avoid. The level moves one step at a time, so a single odd
      # second cannot jump straight to the strictest setting.
      level1_logins_per_second: 50
      level2_logins_per_second: 150
      level3_logins_per_second: 400
      # The budget newcomers share once level 1 engages, halving at each level
      # above it — 20, then 10, then 5. A budget rather than a block on purpose:
      # a spike is often real people arriving, and refusing every unknown
      # address during one turns a good evening into an outage.
      newcomer_logins_per_second: 20
      # How long a level must be quiet before stepping down. Without it the
      # level oscillates, because escalating suppresses the very traffic that
      # justified it.
      cooldown: 60s

  # ---- Bedrock via Geyser -------------------------------------------------
  # Set enabled: true if you run Geyser. A disabled route binds nothing, is not
  # health-checked, and is not validated, so it can sit here half-filled.
  - name: bedrock
    enabled: false
    listen: "0.0.0.0:19132"
    proto: udp
    backend: "BACKEND_IP:19132"
    raknet: true            # drop non-RakNet datagrams before allocating state
    proxy_protocol:
      # "first" sends the header on the opening datagram only. Geyser reads it
      # there, remembers which client the session belongs to, and expects raw
      # RakNet afterwards — so "every" breaks every packet past the first, and
      # the symptom is a handshake that stalls while pings still work.
      # Requires enable-proxy-protocol: true under bedrock in the Geyser config.
      # Confirm with: elixirguard check backend --route bedrock
      mode: first
    status:
      mode: cache
      refresh: 10s
      offline:
        motd: "§cServer is currently offline"
    limits:
      # On a UDP route this caps sessions, which are keyed by address *and
      # port* — so every retry a Bedrock client makes from a fresh source port
      # is another slot, held until the idle timeout reclaims it. Carrier-grade
      # NAT puts whole neighbourhoods behind one address on top of that.
      max_conns_per_ip: 16
      # A Bedrock client pings much harder than once a second while the server
      # list is open; a cap set for the average makes the entry flicker between
      # online and offline. Guards amplification (a 143-byte pong for a 61-byte
      # ping), which a generous limit still does.
      pong_per_second: 60

  # ---- Simple Voice Chat / Plasmo Voice -----------------------------------
  # Set enabled: true if you run a voice plugin.
  #
  # Plain relay is correct here. These plugins identify a player by a secret
  # negotiated over the plugin channel, not by IP, so they neither need nor
  # understand a PROXY header. You must point the plugin at this proxy:
  #   Simple Voice Chat  voicechat/voicechat-server.properties -> voice_host=THIS_PROXY_IP:24454
  #   Plasmo Voice       [host.public] -> ip/port of this proxy
  - name: voicechat
    enabled: false
    listen: "0.0.0.0:24454"
    proto: udp
    backend: "BACKEND_IP:24454"
    raknet: false
    proxy_protocol:
      mode: none
    status:
      mode: passthrough
    limits:
      # One session per player in voice, so this is a household count.
      max_conns_per_ip: 8
      idle_timeout: 60s
`

// ExampleFor returns the starter config with the backend placeholder replaced.
//
// The placeholder is a bare host, because each route in the template already
// carries the port its protocol uses. A caller who supplies "host:port"
// therefore has the port stripped: the alternative is producing
// "host:25566:25565", which is not an address at all.
func ExampleFor(backend string) string {
	host := BackendHost(backend)
	if host == "" {
		return Example
	}
	return strings.ReplaceAll(Example, "BACKEND_IP", host)
}

// BackendHost reduces an address to its host part, leaving a bare host or an
// IPv6 literal untouched.
func BackendHost(backend string) string {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(backend); err == nil {
		// An IPv6 host must keep its brackets to remain a valid address once
		// a port is appended again.
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return backend
}
