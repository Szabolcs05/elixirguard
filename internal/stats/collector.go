package stats

import (
	"context"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Kind classifies an event.
type Kind int

// Event kinds.
const (
	KindLogin      Kind = iota // a player was handed to the backend
	KindStatus                 // a server-list ping was answered or relayed
	KindDrop                   // a connection or datagram was refused
	KindSessionEnd             // a relayed session finished
)

// Edition distinguishes the two Minecraft clients, and marks everything else.
const (
	EditionJava    = "java"
	EditionBedrock = "bedrock"

	// EditionOther marks a relayed session that is not a Minecraft client at
	// all — a voice-chat plugin, say. These are tracked as sessions, with
	// their own counters and bandwidth, but never counted as players: the
	// person on the other end is already counted on the route they are
	// actually playing on, and counting the voice session too would show every
	// player twice.
	EditionOther = "other"
)

// isPlayer reports whether an edition represents a person playing, rather than
// a side-channel belonging to one.
func isPlayer(edition string) bool {
	return edition == EditionJava || edition == EditionBedrock
}

// Event is one thing worth remembering about a connection.
//
// Events are best-effort: the channel that carries them drops when full, so
// nothing here may be load-bearing for correctness. Anything that must stay
// exact belongs in Counters instead.
type Event struct {
	Kind    Kind
	At      time.Time
	Route   string
	Proto   string
	Edition string

	Client netip.Addr
	Host   string

	Protocol int32
	Version  string
	Name     string
	UUID     string

	Reason DropReason

	// Session ties a KindLogin to its later KindSessionEnd.
	Session uint64

	BytesIn  int64
	BytesOut int64
	Duration time.Duration
}

// OnlinePlayer is a session the proxy is currently relaying.
type OnlinePlayer struct {
	Session  uint64    `json:"session"`
	Name     string    `json:"name"`
	UUID     string    `json:"uuid,omitempty"`
	Route    string    `json:"route"`
	Edition  string    `json:"edition"`
	Version  string    `json:"version"`
	Protocol int32     `json:"protocol"`
	IP       string    `json:"ip"`
	Host     string    `json:"host,omitempty"`
	Since    time.Time `json:"since"`
}

// ConnRecord is one line of the recent-connections log.
type ConnRecord struct {
	At       time.Time `json:"at"`
	Route    string    `json:"route"`
	Proto    string    `json:"proto"`
	Edition  string    `json:"edition"`
	IP       string    `json:"ip"`
	Host     string    `json:"host,omitempty"`
	Name     string    `json:"name,omitempty"`
	Version  string    `json:"version,omitempty"`
	Protocol int32     `json:"protocol,omitempty"`
	Result   string    `json:"result"`
	Duration string    `json:"duration,omitempty"`
	BytesIn  int64     `json:"bytes_in,omitempty"`
	BytesOut int64     `json:"bytes_out,omitempty"`
}

// Bucket is one second of derived rates.
type Bucket struct {
	At       time.Time `json:"at"`
	Accepted uint64    `json:"accepted"`
	Logins   uint64    `json:"logins"`
	Pings    uint64    `json:"pings"`
	Drops    uint64    `json:"drops"`
	BytesIn  uint64    `json:"bytes_in"`
	BytesOut uint64    `json:"bytes_out"`
	Open     int64     `json:"open"`
}

// Tuning constants for the in-memory windows.
const (
	// eventQueue is how many events may be in flight. Sized so a burst is
	// absorbed without letting a stalled collector pin unbounded memory.
	eventQueue = 4096
	// seriesWindow is how many one-second buckets the live graphs cover.
	seriesWindow = 15 * 60
)

// Collector aggregates events and derives the live time series.
//
// It owns one goroutine. Everything the panel reads goes through Snapshot,
// which takes a read lock; the proxy only ever calls Submit, which never
// blocks and never takes a lock.
type Collector struct {
	Counters *Registry

	// store persists rolled-up history. It is optional: with no database
	// configured the panel simply shows the in-memory window only.
	store *Store

	events  chan Event
	dropped atomic.Uint64
	session atomic.Uint64

	recentLimit int

	mu       sync.RWMutex
	online   map[uint64]*OnlinePlayer
	byProto  map[protoKey]uint64 // logins per client protocol
	pingByPr map[protoKey]uint64 // pings per client protocol
	labels   map[protoKey]string // the label the data plane supplied
	byEdit   map[string]uint64
	byHost   map[string]uint64
	byName   map[string]uint64
	recent   []ConnRecord // ring buffer
	recentAt int
	recentN  int
	series   []Bucket // ring buffer
	seriesAt int
	seriesN  int
	prev     CounterSnapshot
	started  time.Time

	// perRoute is the previous per-route reading, and pending accumulates the
	// current minute's deltas until it is flushed to the store.
	perRoute map[string]CounterSnapshot
	pending  map[string]*RouteSample
	minute   time.Time
}

// SetStore attaches a history database. It must be called before Run.
func (c *Collector) SetStore(s *Store) { c.store = s }

// NewCollector returns a collector holding recentLimit connection records.
func NewCollector(recentLimit int) *Collector {
	if recentLimit <= 0 {
		recentLimit = 500
	}
	return &Collector{
		Counters:    NewRegistry(),
		events:      make(chan Event, eventQueue),
		recentLimit: recentLimit,
		online:      map[uint64]*OnlinePlayer{},
		byProto:     map[protoKey]uint64{},
		pingByPr:    map[protoKey]uint64{},
		labels:      map[protoKey]string{},
		byEdit:      map[string]uint64{},
		byHost:      map[string]uint64{},
		byName:      map[string]uint64{},
		recent:      make([]ConnRecord, recentLimit),
		series:      make([]Bucket, seriesWindow),
		started:     time.Now(),
		perRoute:    map[string]CounterSnapshot{},
		pending:     map[string]*RouteSample{},
	}
}

// NextSession allocates an identifier tying a login to its session end.
func (c *Collector) NextSession() uint64 { return c.session.Add(1) }

// Submit records an event, discarding it if the queue is full.
//
// This is called from the data plane and must never block. A dropped event
// costs a line in the panel; a blocked one would cost a player their
// connection.
func (c *Collector) Submit(ev Event) {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	select {
	case c.events <- ev:
	default:
		c.dropped.Add(1)
	}
}

// Dropped reports how many events were discarded because the queue was full.
// The panel surfaces this so a reader knows when detail is being sampled
// rather than silently believing an undercount.
func (c *Collector) Dropped() uint64 { return c.dropped.Load() }

// Run drains events and samples the time series until ctx is cancelled.
func (c *Collector) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	c.mu.Lock()
	c.prev = c.Counters.Totals()
	c.perRoute = c.Counters.Snapshot()
	c.minute = time.Now().Truncate(time.Minute)
	c.mu.Unlock()

	prune := time.NewTicker(time.Hour)
	defer prune.Stop()

	for {
		select {
		case <-ctx.Done():
			// Apply what is already queued before flushing. The proxy closes
			// its connections before the collector is stopped, so the last
			// session-end events are sitting in this channel; returning
			// without them would record those players as never having left.
			c.drainPending()
			// Flush whatever the current minute has accumulated, so a clean
			// shutdown does not discard up to a minute of history.
			c.flush(context.WithoutCancel(ctx), time.Now())
			return
		case ev := <-c.events:
			c.apply(ev)
		case now := <-tick.C:
			c.sample(now)
			c.rollMinute(ctx, now)
		case now := <-prune.C:
			if err := c.store.Prune(ctx, now); err != nil {
				// History is a convenience; failing to prune must not take the
				// collector, and therefore the panel, down with it.
				_ = err
			}
		}
	}
}

// rollMinute accumulates per-route deltas and flushes them when the minute
// turns over.
func (c *Collector) rollMinute(ctx context.Context, now time.Time) {
	if c.store == nil {
		return
	}

	current := c.Counters.Snapshot()

	c.mu.Lock()
	for route, cur := range current {
		prev := c.perRoute[route]
		acc, ok := c.pending[route]
		if !ok {
			acc = &RouteSample{Route: route}
			c.pending[route] = acc
		}
		acc.Accepted += cur.Accepted - prev.Accepted
		acc.Logins += cur.Logins - prev.Logins
		acc.Pings += cur.Pings - prev.Pings
		acc.Drops += cur.TotalDrops() - prev.TotalDrops()
		acc.BytesIn += cur.BytesIn - prev.BytesIn
		acc.BytesOut += cur.BytesOut - prev.BytesOut
		// The peak matters more than the instant: a reading taken only on the
		// minute boundary would miss every spike between them.
		if cur.Open > acc.PeakOpen {
			acc.PeakOpen = cur.Open
		}
	}
	c.perRoute = current
	rolled := now.Truncate(time.Minute).After(c.minute)
	c.mu.Unlock()

	if rolled {
		c.flush(ctx, now)
	}
}

// flush writes the accumulated minute to the store and starts a new one.
func (c *Collector) flush(ctx context.Context, now time.Time) {
	if c.store == nil {
		return
	}

	c.mu.Lock()
	at := c.minute
	samples := make([]RouteSample, 0, len(c.pending))
	for _, v := range c.pending {
		samples = append(samples, *v)
	}
	c.pending = map[string]*RouteSample{}
	c.minute = now.Truncate(time.Minute)
	c.mu.Unlock()

	if err := c.store.WriteMinute(ctx, at, samples); err != nil {
		// Losing a minute of history is not worth interrupting the panel or
		// the proxy over.
		_ = err
	}
}

// History reads rolled-up history, or returns nothing when no database is
// configured.
func (c *Collector) History(ctx context.Context, from, to time.Time, bucket time.Duration) ([]HistoryRow, error) {
	return c.store.History(ctx, from, to, bucket)
}

// HasStore reports whether history is being persisted, so the panel can say so
// rather than showing an empty chart that looks broken.
func (c *Collector) HasStore() bool { return c.store != nil }

// apply folds one event into the aggregates.
func (c *Collector) apply(ev Event) {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch ev.Kind {
	case KindLogin:
		if !isPlayer(ev.Edition) {
			// A side-channel session: relayed and counted per route, but not a
			// player and not part of any player-shaped statistic.
			c.pushRecent(ev, "session")
			return
		}
		if ev.Protocol != 0 || ev.Version != "" {
			key := protoKey{ev.Edition, ev.Protocol}
			c.byProto[key]++
			c.rememberLabel(key, ev.Version)
		}
		c.byEdit[ev.Edition]++
		if ev.Host != "" {
			c.byHost[ev.Host]++
		}
		if ev.Name != "" {
			c.byName[ev.Name]++
		}
		if ev.Session != 0 {
			c.online[ev.Session] = &OnlinePlayer{
				Session:  ev.Session,
				Name:     ev.Name,
				UUID:     ev.UUID,
				Route:    ev.Route,
				Edition:  ev.Edition,
				Version:  ev.Version,
				Protocol: ev.Protocol,
				IP:       ev.Client.String(),
				Host:     ev.Host,
				Since:    ev.At,
			}
		}
		c.pushRecent(ev, "login")

	case KindStatus:
		if ev.Protocol != 0 || ev.Version != "" {
			key := protoKey{ev.Edition, ev.Protocol}
			c.pingByPr[key]++
			c.rememberLabel(key, ev.Version)
		}
		if ev.Host != "" {
			c.byHost[ev.Host]++
		}

	case KindDrop:
		c.pushRecent(ev, ev.Reason.String())

	case KindSessionEnd:
		delete(c.online, ev.Session)
		c.pushRecent(ev, "closed")
	}
}

// pushRecent appends to the recent-connections ring.
func (c *Collector) pushRecent(ev Event, result string) {
	rec := ConnRecord{
		At:       ev.At,
		Route:    ev.Route,
		Proto:    ev.Proto,
		Edition:  ev.Edition,
		IP:       ev.Client.String(),
		Host:     ev.Host,
		Name:     ev.Name,
		Version:  ev.Version,
		Protocol: ev.Protocol,
		Result:   result,
		BytesIn:  ev.BytesIn,
		BytesOut: ev.BytesOut,
	}
	if ev.Duration > 0 {
		rec.Duration = ev.Duration.Round(time.Second).String()
	}

	c.recent[c.recentAt] = rec
	c.recentAt = (c.recentAt + 1) % len(c.recent)
	if c.recentN < len(c.recent) {
		c.recentN++
	}
}

// sample derives one second of rates by diffing the never-dropped counters.
//
// Rates come from the counters rather than from events on purpose: events can
// be discarded under load, and a graph that silently flattens during an attack
// is worse than no graph at all.
func (c *Collector) sample(now time.Time) {
	cur := c.Counters.Totals()

	c.mu.Lock()
	defer c.mu.Unlock()

	b := Bucket{
		At:       now,
		Accepted: cur.Accepted - c.prev.Accepted,
		Logins:   cur.Logins - c.prev.Logins,
		Pings:    cur.Pings - c.prev.Pings,
		Drops:    cur.TotalDrops() - c.prev.TotalDrops(),
		BytesIn:  cur.BytesIn - c.prev.BytesIn,
		BytesOut: cur.BytesOut - c.prev.BytesOut,
		Open:     cur.Open,
	}
	c.prev = cur

	c.series[c.seriesAt] = b
	c.seriesAt = (c.seriesAt + 1) % len(c.series)
	if c.seriesN < len(c.series) {
		c.seriesN++
	}
}

// Series returns the last n one-second buckets, oldest first.
func (c *Collector) Series(n int) []Bucket {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if n <= 0 || n > c.seriesN {
		n = c.seriesN
	}
	out := make([]Bucket, 0, n)
	for i := n; i > 0; i-- {
		idx := (c.seriesAt - i + len(c.series)) % len(c.series)
		out = append(out, c.series[idx])
	}
	return out
}

// Recent returns the last n connection records, newest first.
func (c *Collector) Recent(n int) []ConnRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if n <= 0 || n > c.recentN {
		n = c.recentN
	}
	out := make([]ConnRecord, 0, n)
	for i := 1; i <= n; i++ {
		idx := (c.recentAt - i + len(c.recent)) % len(c.recent)
		out = append(out, c.recent[idx])
	}
	return out
}

// Online returns the sessions currently being relayed.
func (c *Collector) Online() []OnlinePlayer {
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]OnlinePlayer, 0, len(c.online))
	for _, p := range c.online {
		out = append(out, *p)
	}
	return out
}

// protoKey identifies a client protocol.
//
// The edition is part of the key because Java and Bedrock number their
// protocols independently: both editions have used 766, and merging them would
// put Bedrock players under a Java version name in the panel.
type protoKey struct {
	edition  string
	protocol int32
}

// rememberLabel records the name the data plane supplied for a protocol.
func (c *Collector) rememberLabel(key protoKey, label string) {
	if label != "" {
		c.labels[key] = label
	}
}

// VersionCount pairs a protocol number with how often it was seen.
type VersionCount struct {
	Edition  string `json:"edition"`
	Protocol int32  `json:"protocol"`
	Version  string `json:"version"`
	Logins   uint64 `json:"logins"`
	Pings    uint64 `json:"pings"`
}

// NameCount pairs a label with a count, for the "top hosts" style lists.
type NameCount struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// Versions returns the client-protocol histogram.
//
// naming resolves a Java protocol number to a release name. It is passed in
// rather than imported so this package stays free of Minecraft specifics, and
// it is applied only to Java rows: Bedrock protocols are numbered on their own
// scale, and the data plane already labelled them when it recorded the event.
func (c *Collector) Versions(naming func(int32) string) []VersionCount {
	c.mu.RLock()
	defer c.mu.RUnlock()

	merged := map[protoKey]*VersionCount{}
	for key, n := range c.byProto {
		merged[key] = &VersionCount{Edition: key.edition, Protocol: key.protocol, Logins: n}
	}
	for key, n := range c.pingByPr {
		if v, ok := merged[key]; ok {
			v.Pings = n
			continue
		}
		merged[key] = &VersionCount{Edition: key.edition, Protocol: key.protocol, Pings: n}
	}

	out := make([]VersionCount, 0, len(merged))
	for key, v := range merged {
		v.Version = c.labelFor(key, naming)
		out = append(out, *v)
	}
	sortByLoginsDesc(out)
	return out
}

// labelFor picks the best name available for a protocol.
func (c *Collector) labelFor(key protoKey, naming func(int32) string) string {
	if key.edition == EditionJava {
		return naming(key.protocol)
	}
	if label, ok := c.labels[key]; ok {
		return label
	}
	return key.edition + " protocol " + strconv.Itoa(int(key.protocol))
}

// Editions returns the Java/Bedrock split of logins.
func (c *Collector) Editions() map[string]uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return copyCounts(c.byEdit)
}

// TopHosts returns the most-used connection hostnames.
func (c *Collector) TopHosts(n int) []NameCount { return c.top(c.byHost, n) }

// TopNames returns the players who joined most often.
func (c *Collector) TopNames(n int) []NameCount { return c.top(c.byName, n) }

// Uptime reports how long the collector has been running.
func (c *Collector) Uptime() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return time.Since(c.started)
}

func (c *Collector) top(m map[string]uint64, n int) []NameCount {
	c.mu.RLock()
	out := make([]NameCount, 0, len(m))
	for k, v := range m {
		out = append(out, NameCount{Name: k, Count: v})
	}
	c.mu.RUnlock()

	sortByCountDesc(out)
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func copyCounts(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// drainPending applies every event already queued, without blocking for more.
//
// Used on shutdown: the events are bounded by the channel's capacity, so this
// cannot run long, and dropping them would silently corrupt the last minute of
// history rather than merely truncate it.
func (c *Collector) drainPending() {
	for {
		select {
		case ev := <-c.events:
			c.apply(ev)
		default:
			return
		}
	}
}
