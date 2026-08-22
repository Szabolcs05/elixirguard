# ElixirGuard

A DDoS-protection proxy for Minecraft servers. One Go binary, one YAML file.

You rent a VPS on an address that already has upstream scrubbing — a filtered
host, or anything behind NeoProtect and similar — and run ElixirGuard on it.
Players connect to that address; the proxy relays them to your real server,
whose address never appears anywhere.

- **Java, Bedrock and voice chat.** TCP for Java Edition, RakNet-aware UDP for
  Bedrock via Geyser, plain UDP relay for Simple Voice Chat and Plasmo Voice.
- **Real player addresses.** HAProxy PROXY protocol, so Paper, Velocity,
  BungeeCord and Geyser see who actually connected — not the proxy.
- **Pings never reach your server.** The proxy answers the server list itself
  from a cache it refreshes on an interval, and shows a configurable banner
  when the backend is down.
- **A panel.** Live connections, protocol-version breakdown, player counts,
  per-route health and refusal reasons, plus history that survives a restart —
  served from the same binary, with no Node toolchain and nothing to deploy
  alongside it.

## 🎯 What this does and does not do

Worth being blunt about, because the difference decides whether it helps you.

**It does not stop a volumetric flood.** Nothing running in userspace on a
single VPS does. Absorbing hundreds of gigabits is the scrubbing provider's
job, and ElixirGuard only helps if you put it on an address that already has
it. What it adds is the layer the provider cannot see:

- your origin's address stops being reachable, so it stops being attackable
- malformed and non-Minecraft traffic is discarded before it costs the backend
  anything
- server-list pings are absorbed at the proxy
- you can see who is connecting, with what client, and why anything was refused

**Three things it is on you to get right:**

1. **Firewall the origin to the proxy's address.** Until you do, the origin is
   still directly reachable and hiding it has achieved nothing. This is the
   step people skip.
2. **Check the VPS bandwidth allowance.** Every player's traffic now transits
   it.
3. **Expect a latency hop.** Put the proxy near the origin, or near the players
   — not somewhere in between.

## ❗ No guarantees

Said plainly, because you are putting this in front of a live server: nothing
here is guaranteed. It is not a service, nobody is on call for it, and it comes
with no warranty of any kind.

What can be said is narrower and honest — **set up correctly, it does what this
page describes.** It has been run against a real attack in the hundreds of
gigabits, on a filtered address, with players connected throughout. That is a
report of one deployment working, not a promise about yours. The three steps
above are the ones that decide it, and the first is the one people skip.

Read what it refuses and what it does not before you rely on it, test it with
your own server, and keep a way to point players back at the origin if you need
to.

## 📍 Where to run it

ElixirGuard only helps if the address it runs on already has upstream
scrubbing. That is the part it cannot do for you, so the host matters more than
the specification of the box — a filtered 1 vCPU VPS beats an unfiltered eight
cores for this job.

These are the providers the author uses and recommends, on the strength of
their filtering:

- **[Skrime](https://skrime.eu)**
- **[Hostealo](https://hostealo.com)**
- **[RoyaleHosting](https://royalehosting.net)**

No affiliation, no sponsorship, and no arrangement of any kind — just what has
worked. Plenty of other filtered hosts will do; [NeoProtect](https://neoprotect.net)
fronts a number of them.

Whoever you pick, check these before committing, because they are what decide
whether this works:

- **Is the filtering actually on your address**, rather than an add-on you have
  to buy separately or enable in a panel?
- **Does it pass UDP?** Java Edition is TCP, but Bedrock, voice chat and
  MCXboxBroadcast are all UDP, and some filtering is TCP-only or drops UDP on
  ports it does not recognise.
- **What is the bandwidth allowance?** Every player's traffic now transits this
  box, in both directions.
- **Where is it, relative to your origin and your players?** The hop is real.

For sizing the box itself, see [Sizing](#-sizing) — the short version is that
1 vCPU and 1 GB handles far more players than most people expect.

## 📦 Install

```bash
curl -fsSL https://raw.githubusercontent.com/Szabolcs05/elixirguard/main/install.sh | sudo bash
```

Then, in order:

```bash
sudo $EDITOR /etc/elixirguard/config.yml   # point the routes at your server
sudo elixirguard admin passwd              # set a panel password
sudo systemctl start elixirguard
```

Or build it yourself — there is no build step for the panel, so this is the
whole thing:

```bash
go build -o elixirguard ./cmd/elixirguard
```

## 🔧 Set up the backend

The proxy forwards each player's real address in a PROXY protocol header. The
backend has to be told to read it, or it will see every player arriving from
the proxy.

| Server | Setting |
|---|---|
| Paper 1.19+ | `config/paper-global.yml` → `proxies.proxy-protocol: true` |
| Velocity | `velocity.toml` → `advanced.haproxy-protocol = true` |
| BungeeCord | `config.yml` → `proxy_protocol: true` |
| Geyser | `config.yml`, `bedrock:` → `enable-proxy-protocol: true` |

**Once a backend requires PROXY protocol it stops accepting direct
connections.** That is the intended end state — it is what makes the origin
useless to anyone who finds it — but it will surprise you mid-migration if you
are still testing by connecting straight to the origin.

Confirm both ends agree:

```bash
elixirguard check backend
```

It probes each backend with and without a header and tells you which it
accepts, plus the exact setting to change if they disagree:

```
java  (tcp 10.0.0.5:25565)
  [fail] without a PROXY header             EOF
  [ ok ] with a PROXY header                answered as "Paper 1.20.1", 12/100 players, 4 ms

  The backend requires a PROXY header, which is the intended end state. The
  route is configured correctly.
```

### Bedrock, and getting the real player IP to the Java server

The chain has two hops, and only the first one is PROXY protocol:

```
Bedrock client ──PROXY v2 header──► ElixirGuard ──header on the FIRST datagram──► Geyser ──► Java server
```

1. **ElixirGuard → Geyser**: set `proxy_protocol: {mode: first}` on the bedrock
   route, and `use-haproxy-protocol: true` under `advanced/bedrock` in Geyser.
2. **Geyser → Java server**: nothing to configure. Geyser already knows the
   real address from step 1, and passes it straight through.

That second point is worth being explicit about, because the obvious-looking
setting is a trap. On Geyser-Spigot the connection to the Java server is an
in-JVM channel, and Geyser sets the address on it directly:

```java
// GeyserSession
downstream = new LocalSession(socketAddress,
    upstream.getAddress().getAddress().getHostAddress(), ...);

// LocalSession
this.spoofedRemoteAddress = new InetSocketAddress(clientIp, 0);
```

So **leave `use-haproxy-protocol` under `advanced/java` set to `false`.** Turning
it on makes Geyser prepend a PROXY header to that local channel as well, which
is not what the server is reading, and the symptom is a Bedrock session that
completes its RakNet handshake, runs for twenty or thirty seconds of login
traffic, and then dies silently.

**Why `mode: first` and not `every`.** Geyser hands PROXY handling to
CloudburstMC's RakNet transport. `RakProxyServerHandler` decodes the header on
the first datagram from an address, consumes those bytes, and caches
sender → client. On every datagram after that it uses the cached address and
forwards the packet **unchanged** — it does not look for a header, so it does
not strip one. A header on a later datagram is therefore read as packet data
and discarded. Pings still work; connecting does not.

### Voice chat

Simple Voice Chat and Plasmo Voice need no PROXY header — they identify a
player by a secret negotiated over the plugin channel, not by IP — so the route
is a plain relay. What you do have to change is where the plugin tells clients
to send audio:

- Simple Voice Chat: `voicechat-server.properties` → `voice_host=PROXY_IP:24454`
- Plasmo Voice: `[host.public]` → the proxy's address and port

## 🔩 Configure

One file, `/etc/elixirguard/config.yml`. `elixirguard config init` writes a
commented starter version. The shape:

```yaml
panel:
  enabled: true
  listen: "127.0.0.1:8080"     # loopback: reach it over an SSH tunnel
  admin_user: admin
  admin_hash: ""               # written by: elixirguard admin passwd

routes:
  - name: java
    listen: "0.0.0.0:25565"
    proto: tcp
    backend: "10.0.0.5:25565"
    proxy_protocol: true
    # hostnames: ["play.example.com", "*.example.com"]   # empty accepts any
    status:
      mode: cache              # answer pings here instead of waking the backend
      refresh: 10s             # re-read the backend's MOTD this often
      offline:
        motd: "§cServer is currently offline"
        kick: "§cBack shortly — we're doing maintenance."
    limits:
      max_conns_per_ip: 16     # a ping and a join each take a slot
      handshake_timeout: 5s

  - name: bedrock
    listen: "0.0.0.0:19132"
    proto: udp
    backend: "10.0.0.5:19132"
    raknet: true               # drop non-RakNet datagrams before allocating state
    proxy_protocol: {mode: first}   # "every" breaks Geyser — see below
    status: {mode: cache, refresh: 10s, offline: {motd: "§cOffline"}}
    limits:
      pong_per_second: 60      # the pong is bigger than the ping: cap the reply rate

  - name: voicechat
    listen: "0.0.0.0:24454"
    proto: udp
    backend: "10.0.0.5:24454"
    raknet: false
    proxy_protocol: {mode: none}
    status: {mode: passthrough}
```

### Switching routes on and off

Every route takes `enabled`. A disabled route binds nothing, is not
health-checked, and is not validated — so a half-filled Geyser or voice-chat
block can sit in the file until you want it, instead of having to be deleted
and rewritten later.

```yaml
  - name: bedrock
    enabled: false      # not running Geyser yet
```

The starter config ships with **only the Java route enabled**, because that is
what most people need. Set `enabled: true` on the others when you add Geyser or
a voice plugin.

Validate before restarting anything:

```bash
elixirguard config check
```

### Several servers behind one port

TCP routes may share a listening port and be told apart by the hostname the
player connected with. Explicit hostnames win over the catch-all regardless of
the order they appear in.

```yaml
routes:
  - name: survival
    listen: "0.0.0.0:25565"
    backend: "10.0.0.5:25565"
    hostnames: ["survival.example.com"]
    proxy_protocol: true
  - name: creative
    listen: "0.0.0.0:25565"
    backend: "10.0.0.6:25565"
    hostnames: ["*.creative.example.com"]
    proxy_protocol: true
  - name: fallback           # everything else
    listen: "0.0.0.0:25565"
    backend: "10.0.0.7:25565"
    proxy_protocol: true
```

Routes sharing a port share one socket, so admission — connection caps and
access lists — is decided once, by the first route listed. Startup logs a
warning if the others disagree, rather than ignoring them silently.

### Reloading

`systemctl reload elixirguard` (or the panel's save button) re-reads the file.

MOTDs, offline banners, limits, access lists, hostnames and backend addresses
apply **without disconnecting anyone**. Changing a listening port, adding a
route or renaming one needs a restart — the reload refuses and says so, leaving
the running configuration untouched rather than half-applied.

## 📏 Sizing

Measured on a 2 vCPU / 3.8 GB KVM VPS (Ryzen 9 9950X cores, kernel 6.8), with
the proxy relaying to a backend and the load generator on the same box:

| Concurrent players | Memory | File descriptors | CPU |
|---|---|---|---|
| idle | 10 MB | 10 | ~0 |
| 50 | 12 MB | 310 | 8% of one core |
| 100 | 14 MB | 610 | 14% of one core |
| 500 | 21 MB | 3,010 | 46% of one core |
| 1,000 | 28 MB | 6,010 | 81% of one core |

Memory grows by roughly **20 KB per player**, because on Linux the relay is
serviced by `splice(2)` and player traffic never enters user space. The CPU
column is pessimistic — the load generator and the backend were competing for
the same two cores, which a real deployment does not do.

Its own work is nowhere near the bottleneck: decoding a handshake costs about
70 ns, rejecting a non-RakNet datagram about 1 ns, and neither allocates on the
hot path. Reproduce with `go test ./internal/proxy -bench=. -benchmem -run='^$'`.

**1 vCPU and 1 GB of RAM genuinely covers 50 players**, with room for several
hundred. Take 2 vCPU if you want headroom to absorb an attack while people are
playing, since under a flood the cost moves from relaying bytes to accepting
connections — kernel work rather than proxy work.

### The two things that will actually limit you

**Bandwidth, not CPU.** Every byte crosses the proxy's network interface twice,
once inbound and once outbound, so players generating 30 KB/s each cost the
proxy 60 KB/s each. Fifty concurrent players is roughly 1–3 TB a month
depending on how busy they are, and DDoS-filtered bandwidth is usually the
expensive kind. Check the allowance before the port speed.

**File descriptors — six per player, not two.** Two are the sockets; the other
four are the pipe pair `splice(2)` uses for each direction. The pipes are
pooled and stay allocated up to the highest concurrency reached, which is why
the count settles above idle after a busy period rather than returning to it.
That is bounded, not a leak. The systemd unit sets `LimitNOFILE=1048576`; the
1024 default runs out at about 170 players.

Port speed is worth a thought too: sustained throughput is modest, but fifty
players loading chunks at once is not. 1 Gbit/s costs little and removes the
question.

## 📊 The panel

Bound to `127.0.0.1:8080` by default. It serves an admin session over plain
HTTP, so reach it through a tunnel rather than exposing it:

```bash
ssh -N -L 8080:127.0.0.1:8080 you@your-proxy
```

Then open <http://127.0.0.1:8080>.

**Overview** — live connection, login, ping and refusal rates, bandwidth, and a
breakdown of why anything was turned away.
**Routes** — per-route counters and backend health.
**History** — persisted activity over the last hours, days or weeks, including
peak concurrent players, read from the SQLite file at `stats.db_path`. Without
one configured the panel says so rather than showing an empty chart.
**Versions** — which client versions people actually join on, ranked by logins
rather than pings, because the ping histogram is mostly internet-wide scanners.
**Players** — who is connected right now, with version and address.
**Connections** — a filterable log of recent connections and refusals.
**Config** — edit and apply the YAML in place.

There is also a Prometheus endpoint at `/metrics` when `stats.prometheus` is
on. It is unauthenticated: a scraper cannot hold a session cookie, and the
exposition carries counters only — no names, no addresses.

## 🚦 What gets refused, and what does not

The rails here are the ones a proxy needs so a single peer cannot exhaust it.
They are not an anti-bot product, and the defaults are permissive on purpose: a
limit tight enough to stop a determined attacker also disconnects a family
sharing one address.

- per-address concurrent connection caps, and a per-route total
- a handshake timeout, so a connection that never says anything is reclaimed
- malformed packets and oversized length prefixes
- **handshakes carrying a forged forwarding payload.** A client can append its
  own address and UUID to the handshake in BungeeCord's format; a backend on
  legacy forwarding would believe it. Those are rejected outright, and the
  proxy never injects one itself — it uses PROXY protocol, which the client
  cannot forge.
- **UDP datagrams that are not RakNet**, on a `raknet: true` route. A session
  costs a socket and a goroutine, so nothing gets one until the sender has
  proved it speaks the protocol. This one check discards essentially all
  generic UDP flood traffic for the cost of a byte comparison.
- **unconnected-ping replies above a rate limit.** The pong is several times
  the size of the ping, so an unbounded responder is a usable amplification
  reflector aimed at whoever an attacker spoofs as the source.
- addresses on a `deny` list, or off an `allow` list.

Every refusal is counted by reason and shown in the panel.

### Rate limits, in tiers

Concurrency caps bound how much one peer holds at once. They say nothing about
how fast anyone may *try*, which is a different attack: a peer that connects,
drops and reconnects never holds two slots, so the cap never sees it, while
every attempt still costs a handshake and a connection to your server.

| Setting | Bounds |
|---|---|
| `conns_per_second_per_ip` | one address's arrival rate |
| `conns_per_second_per_prefix` | the same per `/24` and per `/64` |
| `logins_per_second` | the whole route |
| `status_per_second` | the whole route |
| `backend_dials_per_second` | **connections to your server** |

The prefix tier is worth more than it looks. A per-address limit is close to no
limit at all on IPv6 — one `/64` holds more addresses than the entire IPv4
internet — and cheap to walk around with a `/24`. Grouping by the block someone
would actually blackhole is what makes the limit bite.

**`backend_dials_per_second` is the one that protects your server rather than
this proxy**, and it is the only defence against a failure mode nothing else
here catches. Every well-formed handshake earns a connection to the origin, so
a flood of *valid* logins is relayed faithfully until the origin falls over —
with this proxy delivering it. Set it a little above the fastest your server
genuinely fills.

### Reputation, and mitigation that uses it

Fixed limits have to be chosen for an ordinary day, because limits chosen for
the worst day refuse real players on every other one. `mitigation` watches the
login rate and tightens automatically when a route leaves what it normally
sees, relaxing once things are quiet.

What it tightens is only ever **newcomers** — addresses with no history of
having played here. That distinction comes from `reputation`, a record of which
addresses have completed real sessions, and it is the difference between
surviving an attack and merely surviving it without your players:

- **Trusted addresses are never refused, at any level.** An escalation that
  squeezed everyone equally would disconnect your regulars in order to survive
  an attack aimed at them.
- **Newcomers are budgeted, not blocked** — the allowance halves at each level
  (20, then 10, then 5 logins a second) and never reaches zero. A spike is
  often real people arriving, and refusing every unknown address during one
  turns a busy evening into an outage for the players you most want to gain.
- **It escalates one step per second**, so a single odd second — a restart, a
  reconnect storm after a network blip — cannot impose the harshest setting.
- **De-escalation waits out a cooldown**, because escalating suppresses the
  traffic that justified it: the quiet immediately afterwards is evidence that
  mitigation is working, not that it can stop.

Reputation is keyed on the **client address, never on the username or UUID**.
Those arrive unverified in the login packet, and on a server that accepts
unmigrated accounts anyone can type anyone's name — so keying on a claimed
identity would let an attacker inherit a regular's exemption just by typing
their name, handing the bypass to exactly the traffic it exists to exclude.
What cannot be forged is having finished sessions from an address.

Trust needs a session count *and* total playtime, because either alone is cheap
to manufacture: counts by connecting and dropping in a loop, time by one idle
connection left open. Sessions count only when they end, so a connection that
opened and died earns nothing.

The history lives in SQLite and is held in memory, because a database query per
connection would be a new bottleneck exactly when the proxy is busiest. Its
`retention` is a privacy control as much as housekeeping — the rows record
which addresses played and for how long. Set `reputation.enabled: false` and
nothing is written, and no address is ever trusted.

The current level is on each route in the panel and exposed as
`elixirguard_mitigation_level` for alerting.

## 🚧 Known limits

Stated plainly, because finding them yourself later is worse.

- **No per-player version for Bedrock.** RakNet's unconnected handshake carries
  nothing about the client's game version — that arrives later, inside an
  encrypted, reassembled login chain. The panel shows Bedrock session counts
  and RakNet's own protocol version, labelled as such. Java version statistics
  are complete.
- **UDP real-IP works for Geyser, not for voice chat.** Geyser can decode a
  PROXY header on Bedrock datagrams; the voice plugins have no such support and
  do not need one. Voice traffic reaches the backend from the proxy's address.
- **The PROXY specification says nothing about datagram transports**, so what
  Geyser accepts had to be established against Geyser itself rather than read
  off a standard. It wants the header on the opening datagram only: the mode is
  configurable (`every`, `first`, `none`) and defaults to `first`. `every`
  looks plausible and fails in a way that wastes an afternoon — pings keep
  working while every join stalls. Run `elixirguard check backend --route
  bedrock` to confirm against your own build.
- **The PROXY header adds up to 52 bytes to each datagram**, which can push a
  full-MTU RakNet packet into fragmentation on the proxy-to-backend hop.
- **Statistics detail is sampled under extreme load.** Connection counts, byte
  totals and refusal counts are exact — they are plain atomics that can never
  be lost. The per-connection lists ride a bounded queue that drops when full,
  and the panel says so when it has.

## 🧪 Development

```bash
go test ./...                                   # everything
go test -race ./...                             # needs cgo and a C compiler
go test ./internal/mc -fuzz=FuzzParseHandshake  # the decoders parse hostile input
```

The layout:

```
cmd/elixirguard      CLI: run · config · admin · check
internal/mc          Minecraft protocol: varints, handshake, status, legacy ping
internal/raknet      RakNet's unconnected handshake, for Bedrock
internal/proxyproto  PROXY protocol v2
internal/proxy       the data plane: TCP, UDP, routing, health, limits
internal/stats       counters, event pipeline, time series
internal/panel       HTTP API and the embedded dashboard
```

The dashboard is plain HTML, CSS and JavaScript with no build step, so
`go build` produces the entire product.

### Keeping up with Minecraft releases

New releases need one line in `javaVersions` in `internal/mc/versions.go`,
taken from the wiki's [protocol-version
table](https://minecraft.wiki/w/Module:Protocol_version/Versions). Nothing else
in the proxy is version-aware:

- an unrecognised protocol number is labelled `Unknown (proto N)` in the panel
  and relayed normally, so a stale table costs a label and never a connection
- an unfamiliar handshake next-state is relayed to the backend rather than
  refused, because Mojang has added one before (transfer, in 1.20.5)
- the Login Start trailer is decoded best-effort; if a future release changes
  its shape, the username still parses and only the UUID statistic is lost

Note that 1.21.11 was the last `1.x` release. From 26.1 the names switched to
calendar versioning — two-digit year, then the drop number — but the protocol
counter carried straight through (774 → 775), because only the naming changed.

## 📄 Licence

[Apache License 2.0](LICENSE). Use it, change it, ship it — commercially or
otherwise — with one condition worth stating plainly, because it is the reason
this licence was chosen over MIT:

**If you redistribute it, credit the author.** Section 4(d) requires anyone
distributing this or a derivative work to reproduce the attribution in
[NOTICE](NOTICE) — in their own NOTICE file, their documentation, or wherever
their project shows third-party credits. Running it on your own server is not
redistribution and needs nothing from you.

The licence also grants a patent licence and, in Section 7, disclaims all
warranties — which is the legally binding version of
[No guarantees](#-no-guarantees) above.

## 🤝 Contributing

Issues and pull requests are welcome. Two things worth knowing before you send
one:

- `go test ./...` must pass, and CI additionally runs `gofmt`, `go vet`, the
  race detector and fuzzing on the wire decoders. The handshake parser is the
  one piece that reads hostile input from unauthenticated peers, so changes
  there want a test that would have caught the bug.
- Comments here explain *why*, not *what*. Several settings in this project
  look wrong until you know the reason — `proxy_protocol: first` being the
  clearest example — and the comment saying so is what stops the next person
  "fixing" it.
