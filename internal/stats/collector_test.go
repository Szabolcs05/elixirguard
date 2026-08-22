package stats

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// javaNaming stands in for the real protocol table.
func javaNaming(p int32) string {
	if p == 763 {
		return "1.20-1.20.1"
	}
	return "Unknown"
}

// drain runs the collector until every submitted event has been folded in.
func drain(t *testing.T, c *Collector) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(c.events) == 0 {
			// One more scheduling slice so the last event is applied, not just
			// dequeued.
			time.Sleep(20 * time.Millisecond)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("collector never drained its queue")
}

func TestVersionsKeepEditionsApart(t *testing.T) {
	// Java and Bedrock number their protocols independently, and both editions
	// have used 766. Merging them would file Bedrock players under a Java
	// version name — a wrong number rendered as if it were a measurement.
	c := NewCollector(10)
	addr := netip.MustParseAddr("203.0.113.5")

	c.Submit(Event{Kind: KindLogin, Edition: EditionJava, Protocol: 763,
		Version: "1.20-1.20.1", Client: addr, Session: 1})
	c.Submit(Event{Kind: KindLogin, Edition: EditionBedrock, Protocol: 11,
		Version: "RakNet v11", Client: addr, Session: 2})
	c.Submit(Event{Kind: KindLogin, Edition: EditionBedrock, Protocol: 763,
		Version: "RakNet v763", Client: addr, Session: 3})
	drain(t, c)

	versions := c.Versions(javaNaming)
	if len(versions) != 3 {
		t.Fatalf("got %d rows, want 3 (one per edition/protocol pair): %+v", len(versions), versions)
	}

	byKey := map[string]VersionCount{}
	for _, v := range versions {
		byKey[v.Edition+"/"+itoa(v.Protocol)] = v
	}

	if got := byKey["java/763"].Version; got != "1.20-1.20.1" {
		t.Errorf("java 763 = %q, want the release name", got)
	}
	// The Bedrock row sharing protocol 763 must not borrow the Java label.
	if got := byKey["bedrock/763"].Version; got != "RakNet v763" {
		t.Errorf("bedrock 763 = %q, want the label the data plane supplied", got)
	}
	if got := byKey["bedrock/11"].Version; got != "RakNet v11" {
		t.Errorf("bedrock 11 = %q", got)
	}
}

func TestVersionsIgnoreUnknownProtocols(t *testing.T) {
	// A Bedrock unconnected ping carries nothing about the client, so the UDP
	// path records neither protocol nor version. Such an event must not
	// materialise as a "protocol 0" row.
	c := NewCollector(10)
	addr := netip.MustParseAddr("203.0.113.5")

	c.Submit(Event{Kind: KindStatus, Edition: EditionBedrock, Client: addr})
	c.Submit(Event{Kind: KindStatus, Edition: EditionJava, Protocol: 763,
		Version: "1.20-1.20.1", Client: addr})
	drain(t, c)

	versions := c.Versions(javaNaming)
	if len(versions) != 1 {
		t.Fatalf("got %d rows, want only the Java ping: %+v", len(versions), versions)
	}
	if versions[0].Pings != 1 || versions[0].Edition != EditionJava {
		t.Errorf("row = %+v, want one Java ping", versions[0])
	}
}

func TestVersionsRankByLoginsNotPings(t *testing.T) {
	// The ping histogram is dominated by internet-wide scanners. Ranking on it
	// would put whatever protocol the scanners use above the versions people
	// actually play on.
	c := NewCollector(10)
	addr := netip.MustParseAddr("203.0.113.5")

	for i := 0; i < 50; i++ {
		c.Submit(Event{Kind: KindStatus, Edition: EditionJava, Protocol: 47,
			Version: "1.8.x", Client: addr})
	}
	c.Submit(Event{Kind: KindLogin, Edition: EditionJava, Protocol: 763,
		Version: "1.20-1.20.1", Client: addr, Session: 1})
	drain(t, c)

	versions := c.Versions(javaNaming)
	if versions[0].Protocol != 763 {
		t.Errorf("top row is protocol %d with %d pings; logins must rank first",
			versions[0].Protocol, versions[0].Pings)
	}
}

func TestOnlinePlayersTrackSessions(t *testing.T) {
	c := NewCollector(10)
	addr := netip.MustParseAddr("203.0.113.5")

	c.Submit(Event{Kind: KindLogin, Edition: EditionJava, Protocol: 763,
		Name: "Notch", Client: addr, Session: 7, Route: "java"})
	drain(t, c)

	online := c.Online()
	if len(online) != 1 || online[0].Name != "Notch" {
		t.Fatalf("online = %+v, want one player", online)
	}

	c.Submit(Event{Kind: KindSessionEnd, Session: 7, Client: addr,
		BytesIn: 100, BytesOut: 200, Duration: 3 * time.Second})
	drain(t, c)

	if online := c.Online(); len(online) != 0 {
		t.Errorf("online = %+v after the session ended, want none", online)
	}

	// Both the join and the disconnect belong in the connection log.
	recent := c.Recent(10)
	if len(recent) != 2 {
		t.Fatalf("recent = %d rows, want 2", len(recent))
	}
	if recent[0].Result != "closed" || recent[1].Result != "login" {
		t.Errorf("results = %q, %q; want newest-first closed then login",
			recent[0].Result, recent[1].Result)
	}
}

func TestRecentRingDiscardsOldestFirst(t *testing.T) {
	c := NewCollector(3)
	addr := netip.MustParseAddr("203.0.113.5")

	for i := 0; i < 6; i++ {
		c.Submit(Event{Kind: KindDrop, Client: addr, Reason: ReasonMalformed,
			Name: string(rune('a' + i))})
	}
	drain(t, c)

	recent := c.Recent(100)
	if len(recent) != 3 {
		t.Fatalf("kept %d records, want the ring's capacity of 3", len(recent))
	}
	if recent[0].Name != "f" {
		t.Errorf("newest = %q, want the last event submitted", recent[0].Name)
	}
}

func TestSubmitNeverBlocks(t *testing.T) {
	// Nothing here may apply backpressure to the data plane: a statistics
	// subsystem that blocks a proxy has turned itself into the outage.
	c := NewCollector(10)
	addr := netip.MustParseAddr("203.0.113.5")

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Far more than the queue holds, with nothing draining it.
		for i := 0; i < eventQueue*3; i++ {
			c.Submit(Event{Kind: KindDrop, Client: addr, Reason: ReasonMalformed})
		}
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Submit blocked when the queue was full")
	}

	if c.Dropped() == 0 {
		t.Error("no dropped events reported; the overflow was not accounted for")
	}
}

func TestSeriesDerivesRatesFromCounters(t *testing.T) {
	// Rates come from the never-dropped counters rather than from events, so a
	// graph does not silently flatten during the flood it is meant to show.
	c := NewCollector(10)
	route := c.Counters.Route("java")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)

	// Wait for the first bucket before touching the counters. The collector
	// takes its baseline reading when Run starts, so incrementing before that
	// happens would leave the increments on the wrong side of the diff.
	deadline := time.Now().Add(3 * time.Second)
	for len(c.Series(10)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the collector never produced a bucket")
		}
		time.Sleep(20 * time.Millisecond)
	}

	for i := 0; i < 5; i++ {
		route.Open()
		route.Login()
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, b := range c.Series(10) {
			if b.Logins == 5 && b.Accepted == 5 && b.Open == 5 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the series never showed the 5 logins: %+v", c.Series(10))
}

func TestCountersAreExact(t *testing.T) {
	r := NewRegistry()
	java := r.Route("java")

	java.Open()
	java.Open()
	java.Close()
	java.Login()
	java.Ping()
	java.Drop(ReasonPerIPLimit)
	java.Drop(ReasonPerIPLimit)
	java.Bytes(100, 250)

	s := java.Snapshot()
	if s.Open != 1 || s.Accepted != 2 {
		t.Errorf("open/accepted = %d/%d, want 1/2", s.Open, s.Accepted)
	}
	if s.Logins != 1 || s.Pings != 1 {
		t.Errorf("logins/pings = %d/%d, want 1/1", s.Logins, s.Pings)
	}
	if s.Drops["per_ip_limit"] != 2 {
		t.Errorf("drops = %v, want per_ip_limit 2", s.Drops)
	}
	if s.BytesIn != 100 || s.BytesOut != 250 {
		t.Errorf("bytes = %d/%d, want 100/250", s.BytesIn, s.BytesOut)
	}
	if s.TotalDrops() != 2 {
		t.Errorf("TotalDrops = %d, want 2", s.TotalDrops())
	}

	// Registry lookups must return the same counters, not a fresh set.
	if r.Route("java") != java {
		t.Error("Route returned a different Counters for the same name")
	}
	if total := r.Totals(); total.Accepted != 2 {
		t.Errorf("Totals accepted = %d, want 2", total.Accepted)
	}
}

func itoa(v int32) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var d []byte
	for v > 0 {
		d = append([]byte{byte('0' + v%10)}, d...)
		v /= 10
	}
	if neg {
		return "-" + string(d)
	}
	return string(d)
}
