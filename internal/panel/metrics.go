package panel

import (
	"net/http"
	"strconv"
	"strings"
)

// handleMetrics renders the Prometheus text exposition format.
//
// The format is written by hand rather than pulled from the client library.
// The exposition is a handful of counters and gauges, and the library brings a
// large dependency tree with it — which matters for a project whose selling
// point is a single small binary you can drop on a cheap VPS.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder

	metric := func(name, help, kind string) {
		b.WriteString("# HELP elixirguard_" + name + " " + help + "\n")
		b.WriteString("# TYPE elixirguard_" + name + " " + kind + "\n")
	}
	sample := func(name string, labels map[string]string, value uint64) {
		writeSample(&b, name, labels, strconv.FormatUint(value, 10))
	}

	perRoute := s.deps.Collector.Counters.Snapshot()

	metric("connections_open", "Connections or UDP sessions currently relayed.", "gauge")
	for route, c := range perRoute {
		writeSample(&b, "connections_open", map[string]string{"route": route},
			strconv.FormatInt(c.Open, 10))
	}

	metric("connections_total", "Connections accepted since start.", "counter")
	for route, c := range perRoute {
		sample("connections_total", map[string]string{"route": route}, c.Accepted)
	}

	metric("logins_total", "Players handed to a backend since start.", "counter")
	for route, c := range perRoute {
		sample("logins_total", map[string]string{"route": route}, c.Logins)
	}

	metric("pings_total", "Server-list pings answered or relayed since start.", "counter")
	for route, c := range perRoute {
		sample("pings_total", map[string]string{"route": route}, c.Pings)
	}

	metric("drops_total", "Connections or datagrams refused, by reason.", "counter")
	for route, c := range perRoute {
		for reason, n := range c.Drops {
			sample("drops_total", map[string]string{"route": route, "reason": reason}, n)
		}
	}

	metric("bytes_total", "Bytes relayed, by direction.", "counter")
	for route, c := range perRoute {
		sample("bytes_total", map[string]string{"route": route, "direction": "in"}, c.BytesIn)
		sample("bytes_total", map[string]string{"route": route, "direction": "out"}, c.BytesOut)
	}

	metric("backend_up", "Whether a route's backend answered its last health check.", "gauge")
	for _, rs := range s.deps.Proxy.Status() {
		up := "0"
		if rs.Health.Up {
			up = "1"
		}
		writeSample(&b, "backend_up", map[string]string{"route": rs.Name}, up)
	}

	metric("mitigation_level", "Adaptive mitigation level a route has escalated to (0 normal, 3 highest).", "gauge")
	for _, rs := range s.deps.Proxy.Status() {
		writeSample(&b, "mitigation_level", map[string]string{"route": rs.Name}, strconv.Itoa(rs.Mitigation))
	}

	metric("backend_latency_seconds", "Round-trip time of the last health check.", "gauge")
	for _, rs := range s.deps.Proxy.Status() {
		// A route whose latency was never measured is left absent rather than
		// reported as zero, which would graph as an impossibly fast backend.
		if !rs.Health.LatencyKnown {
			continue
		}
		writeSample(&b, "backend_latency_seconds", map[string]string{"route": rs.Name},
			strconv.FormatFloat(rs.Health.LatencyMS/1000, 'f', -1, 64))
	}

	metric("players_online", "Sessions currently being relayed.", "gauge")
	writeSample(&b, "players_online", nil, strconv.Itoa(len(s.deps.Collector.Online())))

	metric("events_dropped_total",
		"Statistics events discarded because the queue was full. Non-zero means detail is being sampled.",
		"counter")
	writeSample(&b, "events_dropped_total", nil,
		strconv.FormatUint(s.deps.Collector.Dropped(), 10))

	metric("uptime_seconds", "Seconds since the collector started.", "gauge")
	writeSample(&b, "uptime_seconds", nil,
		strconv.FormatFloat(s.deps.Collector.Uptime().Seconds(), 'f', 3, 64))

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}

// writeSample emits one metric line with its labels.
func writeSample(b *strings.Builder, name string, labels map[string]string, value string) {
	b.WriteString("elixirguard_")
	b.WriteString(name)

	if len(labels) > 0 {
		b.WriteByte('{')
		first := true
		// Sorted so a diff between two scrapes is readable; the exposition
		// format does not require it, but a shuffling label order makes any
		// manual comparison useless.
		for _, k := range sortedKeys(labels) {
			if !first {
				b.WriteByte(',')
			}
			first = false
			b.WriteString(k)
			b.WriteString(`="`)
			b.WriteString(escapeLabel(labels[k]))
			b.WriteByte('"')
		}
		b.WriteByte('}')
	}

	b.WriteByte(' ')
	b.WriteString(value)
	b.WriteByte('\n')
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// escapeLabel escapes the three characters the exposition format reserves
// inside a label value. A route name is operator-chosen, so it can contain
// anything.
func escapeLabel(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}
