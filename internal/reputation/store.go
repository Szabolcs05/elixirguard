// Package reputation remembers which addresses have actually played here.
//
// Under attack the hard problem is not spotting bad traffic — it is not
// throwing out the good with it. A player who has finished thirty sessions
// over three months is almost certainly a person, and refusing them to shed
// load is the worst possible trade: they are the reason the server exists.
// This package is the memory that makes that distinction available.
//
// # Why an address and not a name
//
// Reputation is keyed on the client address, never on the username or UUID a
// client claims. Those arrive in the login packet before anything has verified
// them, and on a server that accepts unmigrated accounts anyone may type any
// name. Trusting a claimed identity would mean an attacker types a veteran's
// username and inherits every exemption — handing out the bypass to precisely
// the traffic the exemption exists to exclude. What cannot be forged is having
// completed real sessions from an address, so that is what is counted.
//
// The name is stored anyway, but only as a label for the panel. Nothing keys
// on it.
package reputation

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, so cross-compilation needs no C toolchain
)

const schema = `
CREATE TABLE IF NOT EXISTS peers (
    ip          TEXT PRIMARY KEY,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    sessions    INTEGER NOT NULL,
    playtime    INTEGER NOT NULL,
    last_name   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS peers_last_seen ON peers(last_seen);
`

// Record is what is known about one address.
type Record struct {
	Sessions  int           `json:"sessions"`
	Playtime  time.Duration `json:"playtime"`
	FirstSeen time.Time     `json:"first_seen"`
	LastSeen  time.Time     `json:"last_seen"`
	LastName  string        `json:"last_name,omitempty"`
}

// Policy decides what counts as trusted.
type Policy struct {
	// MinSessions is how many completed sessions an address needs.
	MinSessions int
	// MinPlaytime is how much total relayed time it needs. Both must be met:
	// sessions alone can be accumulated by connecting and leaving, and time
	// alone by one very long idle connection.
	MinPlaytime time.Duration
}

// Trusted reports whether a record satisfies the policy.
func (p Policy) Trusted(r Record) bool {
	if p.MinSessions <= 0 && p.MinPlaytime <= 0 {
		return false // an unset policy trusts nobody rather than everybody
	}
	if r.Sessions < p.MinSessions {
		return false
	}
	return r.Playtime >= p.MinPlaytime
}

// Store holds peer history in memory, backed by SQLite for durability.
//
// Reads happen on the connection path, so they are served from a map rather
// than the database — a query per connection would be a new bottleneck exactly
// when the proxy is busiest, which is the opposite of the point. SQLite is
// where the map is loaded from at startup and flushed to periodically.
type Store struct {
	db        *sql.DB
	retention time.Duration

	mu    sync.RWMutex
	peers map[netip.Addr]*Record
	dirty map[netip.Addr]struct{}
}

// Open loads the history at path, creating it if necessary.
func Open(path string, retention time.Duration) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", path)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	if retention <= 0 {
		retention = 90 * 24 * time.Hour
	}

	s := &Store{
		db:        db,
		retention: retention,
		peers:     map[netip.Addr]*Record{},
		dirty:     map[netip.Addr]struct{}{},
	}
	if err := s.load(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// load reads every row into memory.
//
// The whole table is held resident. At roughly fifty bytes per address even a
// large public server's several hundred thousand distinct addresses is a few
// tens of megabytes, which is worth it to keep the lookup on the connection
// path down to a map read.
func (s *Store) load() error {
	rows, err := s.db.Query(`SELECT ip, first_seen, last_seen, sessions, playtime, last_name FROM peers`)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			ip                  string
			first, last, played int64
			sessions            int
			name                string
		)
		if err := rows.Scan(&ip, &first, &last, &sessions, &played, &name); err != nil {
			return err
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			continue // a row we cannot parse is history, not a reason to fail startup
		}
		s.peers[addr] = &Record{
			Sessions:  sessions,
			Playtime:  time.Duration(played) * time.Second,
			FirstSeen: time.Unix(first, 0),
			LastSeen:  time.Unix(last, 0),
			LastName:  name,
		}
	}
	return rows.Err()
}

// Lookup returns what is known about an address. An unknown address returns a
// zero Record, which no policy trusts.
func (s *Store) Lookup(addr netip.Addr) Record {
	if s == nil {
		return Record{}
	}
	addr = addr.Unmap()

	s.mu.RLock()
	defer s.mu.RUnlock()
	if r, ok := s.peers[addr]; ok {
		return *r
	}
	return Record{}
}

// Observe records a completed session.
//
// Called when a relayed session ends rather than when it starts: a connection
// that opened and immediately dropped is exactly what a flood looks like, and
// counting it would let an attacker build reputation by connecting repeatedly.
// Only time actually spent relayed counts.
func (s *Store) Observe(addr netip.Addr, name string, played time.Duration) {
	if s == nil {
		return
	}
	addr = addr.Unmap()
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	r, ok := s.peers[addr]
	if !ok {
		r = &Record{FirstSeen: now}
		s.peers[addr] = r
	}
	r.Sessions++
	if played > 0 {
		r.Playtime += played
	}
	r.LastSeen = now
	if name != "" {
		r.LastName = name
	}
	s.dirty[addr] = struct{}{}
}

// Run flushes and prunes until ctx is cancelled.
func (s *Store) Run(ctx context.Context, flushEvery time.Duration) {
	if s == nil {
		return
	}
	if flushEvery <= 0 {
		flushEvery = 30 * time.Second
	}
	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()

	for {
		select {
		case <-ctx.Done():
			// Persist before going away, so a restart does not lose the
			// sessions since the last tick.
			_ = s.Flush(context.WithoutCancel(ctx))
			return
		case <-flush.C:
			_ = s.Flush(ctx)
		case <-prune.C:
			_ = s.Prune(ctx, time.Now())
		}
	}
}

// Flush writes changed records to disk.
func (s *Store) Flush(ctx context.Context) error {
	if s == nil {
		return nil
	}

	// The snapshot is taken under the lock and written outside it, so a slow
	// disk cannot stall the connection path.
	type row struct {
		addr netip.Addr
		rec  Record
	}
	s.mu.Lock()
	if len(s.dirty) == 0 {
		s.mu.Unlock()
		return nil
	}
	pending := make([]row, 0, len(s.dirty))
	for addr := range s.dirty {
		if r, ok := s.peers[addr]; ok {
			pending = append(pending, row{addr, *r})
		}
		delete(s.dirty, addr)
	}
	s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
        INSERT INTO peers (ip, first_seen, last_seen, sessions, playtime, last_name)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            last_seen = excluded.last_seen,
            sessions  = excluded.sessions,
            playtime  = excluded.playtime,
            last_name = excluded.last_name`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, p := range pending {
		if _, err := stmt.ExecContext(ctx, p.addr.String(),
			p.rec.FirstSeen.Unix(), p.rec.LastSeen.Unix(),
			p.rec.Sessions, int64(p.rec.Playtime/time.Second), p.rec.LastName); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Prune forgets addresses not seen within the retention window, from memory
// and from disk.
//
// This is a privacy control as much as a housekeeping one: these rows are a log
// of which addresses played and for how long, which is personal data in most
// places that have an opinion about it. Keeping it forever would be a choice,
// and not one an operator should make by default.
func (s *Store) Prune(ctx context.Context, now time.Time) error {
	if s == nil {
		return nil
	}
	cutoff := now.Add(-s.retention)

	s.mu.Lock()
	for addr, r := range s.peers {
		if r.LastSeen.Before(cutoff) {
			delete(s.peers, addr)
			delete(s.dirty, addr)
		}
	}
	s.mu.Unlock()

	_, err := s.db.ExecContext(ctx, `DELETE FROM peers WHERE last_seen < ?`, cutoff.Unix())
	return err
}

// Len reports how many addresses are held, for the panel and tests.
func (s *Store) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.peers)
}

// Close flushes and releases the database.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	_ = s.Flush(context.Background())
	return s.db.Close()
}
