package proxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
	"github.com/Szabolcs05/elixirguard/internal/raknet"
)

// CheckResult is one probe's outcome.
type CheckResult struct {
	// Label names what was tried, e.g. "with a PROXY header".
	Label   string
	OK      bool
	Detail  string
	Latency time.Duration
}

// CheckReport is everything "elixirguard check backend" learned about a route.
type CheckReport struct {
	Route   string
	Proto   string
	Backend string
	Results []CheckResult

	// Advice is a plain-language conclusion, including the configuration
	// change to make when the current settings do not match what the backend
	// actually accepts.
	Advice string
}

// checkTimeout bounds a single probe.
const checkTimeout = 4 * time.Second

// CheckBackend probes a route's backend both with and without a PROXY header
// and reports which it accepts.
//
// This exists because the PROXY protocol specification says nothing about
// datagram transports, so whether a given Geyser build wants a header on every
// datagram, on the first only, or not at all is not something to guess. Rather
// than shipping an assumption, the tool asks the backend and reports what it
// found.
func CheckBackend(ctx context.Context, cfg *config.Route) CheckReport {
	report := CheckReport{Route: cfg.Name, Proto: cfg.Proto, Backend: cfg.Backend}

	if cfg.Proto == config.ProtoUDP {
		if !cfg.RakNet {
			report.Advice = "This is a plain UDP relay with no query protocol, so there is nothing " +
				"to probe. Voice-chat servers identify players by a secret negotiated over the " +
				"plugin channel, not by IP, so they need no PROXY header — leave proxy_protocol at " +
				"\"none\" and point the plugin's public host at this proxy."
			return report
		}
		return checkBedrock(ctx, cfg, report)
	}
	return checkJava(ctx, cfg, report)
}

// checkJava probes a Java Edition backend.
func checkJava(ctx context.Context, cfg *config.Route, report CheckReport) CheckReport {
	dialer := &net.Dialer{Timeout: checkTimeout}

	plain := runProbe("without a PROXY header",
		&JavaProber{Backend: cfg.Backend, ProxyProtocol: false, Dialer: dialer}, ctx)
	headed := runProbe("with a PROXY header",
		&JavaProber{Backend: cfg.Backend, ProxyProtocol: true, Dialer: dialer}, ctx)
	report.Results = []CheckResult{plain, headed}

	configured := cfg.ProxyProtocol.Enabled()
	switch {
	case !plain.OK && !headed.OK:
		report.Advice = "The backend did not answer either probe. Check that it is running, that " +
			"the address is right, and that its firewall allows this proxy."

	case headed.OK && !plain.OK:
		report.Advice = "The backend requires a PROXY header, which is the intended end state. " +
			pick(configured,
				"The route is configured correctly.",
				"Set proxy_protocol: true on this route.")

	case plain.OK && !headed.OK:
		report.Advice = "The backend rejects a PROXY header. " +
			pick(configured,
				"Set proxy_protocol: false, or enable proxies.proxy-protocol on Paper "+
					"(advanced.haproxy-protocol on Velocity) so the backend learns real player addresses.",
				"The route is configured correctly, but the backend is seeing this proxy's IP for "+
					"every player. Enable PROXY protocol on both sides to fix that.")

	default:
		// Accepting both means the backend is not yet enforcing the header,
		// which is the normal state mid-migration.
		report.Advice = "The backend accepts connections with or without a PROXY header, so it is " +
			"not enforcing one yet. " + pick(configured,
			"Player addresses are being forwarded. Once you have confirmed they arrive correctly, "+
				"the backend can be set to require the header.",
			"Enable proxy_protocol here and on the backend so it stops seeing every player as this proxy.")
	}
	return report
}

// checkBedrock probes a Bedrock backend and works out which header mode it
// wants.
//
// A single datagram cannot answer this. An unconnected ping tells you whether
// the backend accepts a header at all, but "header on every datagram" and
// "header on the first only" look identical to it — and the difference decides
// whether players can actually connect. Geyser reads the header once, records
// the session, and expects raw RakNet afterwards, so a proxy sending one every
// time gets a working ping and a handshake that stalls.
//
// So the probe runs a two-datagram exchange: open a connection, then continue
// it, with and without a header on the second packet.
func checkBedrock(ctx context.Context, cfg *config.Route, report CheckReport) CheckReport {
	plain := runBedrockProbe(ctx, cfg.Backend, config.ProxyNone)
	headed := runBedrockProbe(ctx, cfg.Backend, config.ProxyEvery)
	report.Results = []CheckResult{plain, headed}

	mode := cfg.ProxyProtocol.Mode

	if !plain.OK && !headed.OK {
		report.Advice = "The backend answered neither probe. Check that Geyser is listening on " +
			"this address over UDP and that its firewall allows this proxy."
		return report
	}

	if plain.OK && !headed.OK {
		report.Advice = "Geyser is not expecting a PROXY header on this port. " +
			pick(mode == config.ProxyNone,
				"The route is configured correctly, but Bedrock players will appear to come "+
					"from this proxy's address. To change that, set enable-proxy-protocol: true "+
					"under bedrock in the Geyser config, then set mode: first here — in that "+
					"order, or Bedrock breaks in between.",
				"Either set proxy_protocol: {mode: none} here, or set enable-proxy-protocol: "+
					"true under bedrock in the Geyser config.")
		return report
	}

	// The backend takes a header. Now find out whether it wants one on every
	// datagram or only the opening one, which is the part that decides whether
	// the connection handshake completes.
	wants := detectHeaderMode(ctx, cfg.Backend)
	report.Results = append(report.Results, wants.result)

	switch wants.mode {
	case config.ProxyFirst:
		report.Advice = "Geyser reads the header on the opening datagram and expects raw RakNet " +
			"afterwards. " + pick(mode == config.ProxyFirst,
			"The route is configured correctly.",
			"Set proxy_protocol: {mode: first} here. With \"every\" the ping works but the "+
				"connection handshake stalls, which shows up as InitialConnection-13 in the client.")
	case config.ProxyEvery:
		report.Advice = "Geyser decodes a header on each datagram. " +
			pick(mode == config.ProxyEvery,
				"The route is configured correctly.",
				"Set proxy_protocol: {mode: every} on this route.")
	default:
		report.Advice = "The backend accepted a header on the opening datagram but the follow-up " +
			"exchange did not complete either way, so the right mode could not be determined. " +
			"Try mode: first, which is what current Geyser builds want."
	}
	return report
}

// headerModeResult is what the two-datagram probe concluded.
type headerModeResult struct {
	mode   string
	result CheckResult
}

// detectHeaderMode completes a RakNet open-connection exchange twice — once
// with a header on the second datagram, once without — and reports which one
// the backend actually answers.
func detectHeaderMode(ctx context.Context, backend string) headerModeResult {
	firstOnly := raknetExchange(ctx, backend, false)
	everyTime := raknetExchange(ctx, backend, true)

	switch {
	case firstOnly && !everyTime:
		return headerModeResult{config.ProxyFirst, CheckResult{
			Label: "header on the opening datagram only", OK: true,
			Detail: "connection handshake completed"}}
	case everyTime && !firstOnly:
		return headerModeResult{config.ProxyEvery, CheckResult{
			Label: "header on every datagram", OK: true,
			Detail: "connection handshake completed"}}
	case firstOnly && everyTime:
		// Either works; prefer the cheaper one.
		return headerModeResult{config.ProxyFirst, CheckResult{
			Label: "header on the opening datagram only", OK: true,
			Detail: "connection handshake completed either way"}}
	default:
		return headerModeResult{"", CheckResult{
			Label: "connection handshake", Detail: "did not complete with either header mode"}}
	}
}

// raknetExchange performs Open Connection Request 1 and 2 against a backend,
// putting a PROXY header on the second datagram only when headerOnSecond is
// set. It reports whether the exchange completed.
func raknetExchange(ctx context.Context, backend string, headerOnSecond bool) bool {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", backend)
	if err != nil {
		return false
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	local, _ := netip.ParseAddrPort(conn.LocalAddr().String())
	remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	header := proxyproto.Append(nil, local, remote, proxyproto.TransportDgram)

	const probeMTU = 1200
	req1 := raknet.BuildOpenConnectionRequest1(11, probeMTU-len(header))
	if _, err := conn.Write(append(append([]byte{}, header...), req1...)); err != nil {
		return false
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}
	reply, ok := raknet.ParseOpenConnectionReply1(buf[:n])
	if !ok {
		return false
	}

	req2 := raknet.BuildOpenConnectionRequest2(reply, remote, probeMTU)
	out := req2
	if headerOnSecond {
		out = append(append([]byte{}, header...), req2...)
	}
	if _, err := conn.Write(out); err != nil {
		return false
	}
	if n, err = conn.Read(buf); err != nil {
		return false
	}
	return raknet.IsOpenConnectionReply2(buf[:n])
}

// runProbe times a prober and turns its outcome into a result line.
func runProbe(label string, p Prober, ctx context.Context) CheckResult {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	start := time.Now()
	res, err := p.Probe(ctx)
	if err != nil {
		return CheckResult{Label: label, Detail: err.Error()}
	}

	detail := "answered"
	if res.Java != nil {
		online, max, ok := res.Java.Players()
		if ok {
			detail = fmt.Sprintf("answered as %q, %d/%d players", res.Java.VersionName(), online, max)
		} else {
			detail = fmt.Sprintf("answered as %q", res.Java.VersionName())
		}
	}
	return CheckResult{Label: label, OK: true, Detail: detail, Latency: time.Since(start)}
}

// runBedrockProbe sends one unconnected ping, optionally behind a PROXY header.
func runBedrockProbe(ctx context.Context, backend, mode string) CheckResult {
	label := "without a PROXY header"
	if mode != config.ProxyNone {
		label = "with a PROXY header on the datagram"
	}

	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", backend)
	if err != nil {
		return CheckResult{Label: label, Detail: err.Error()}
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	start := time.Now()
	nonce := start.UnixMilli()
	pkt := raknet.BuildPing(nonce, uint64(nonce))

	if mode != config.ProxyNone {
		local, _ := netip.ParseAddrPort(conn.LocalAddr().String())
		remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		pkt = append(proxyproto.Append(nil, local, remote, proxyproto.TransportDgram), pkt...)
	}

	if _, err := conn.Write(pkt); err != nil {
		return CheckResult{Label: label, Detail: err.Error()}
	}

	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return CheckResult{Label: label, Detail: "no reply within " + checkTimeout.String()}
		}
		echoed, _, raw, ok := raknet.ParsePong(buf[:n])
		if !ok || echoed != nonce {
			continue // an unrelated or stale datagram on the same socket
		}
		detail := "answered"
		if info, ok := raknet.ParseServerInfo(raw); ok {
			detail = fmt.Sprintf("answered as %q %s, %d/%d players",
				info.MOTD, info.VersionName, info.Online, info.Max)
		}
		return CheckResult{Label: label, OK: true, Detail: detail, Latency: time.Since(start)}
	}
}

func pick(cond bool, whenTrue, whenFalse string) string {
	if cond {
		return whenTrue
	}
	return whenFalse
}
