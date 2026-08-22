package stats

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, so cross-compilation needs no C toolchain
)

// Store keeps rolled-up history so the panel can show more than the fifteen
// minutes the in-memory series holds, and so a restart does not erase
// yesterday's peak.
//
// Only one table exists, at minute resolution. Coarser views are aggregated on
// the way out rather than maintained as a second table: a month of minutes for
// a handful of routes is on the order of a hundred thousand rows, which SQLite
// groups without noticing, and a rollup table would be a second thing to keep
// consistent for no gain at this size.
type Store struct {
	db        *sql.DB
	retention time.Duration
}

// RouteSample is one route's activity over one minute.
type RouteSample struct {
	Route    string `json:"route"`
	Accepted uint64 `json:"accepted"`
	Logins   uint64 `json:"logins"`
	Pings    uint64 `json:"pings"`
	Drops    uint64 `json:"drops"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
	// PeakOpen is the highest concurrent count seen during the minute, which is
	// the number an operator actually wants; an instantaneous reading taken on
	// the minute boundary would miss every spike between them.
	PeakOpen int64 `json:"peak_open"`
}

// HistoryRow is one aggregated bucket returned to the panel.
type HistoryRow struct {
	At       time.Time `json:"at"`
	Route    string    `json:"route"`
	Accepted uint64    `json:"accepted"`
	Logins   uint64    `json:"logins"`
	Pings    uint64    `json:"pings"`
	Drops    uint64    `json:"drops"`
	BytesIn  uint64    `json:"bytes_in"`
	BytesOut uint64    `json:"bytes_out"`
	PeakOpen int64     `json:"peak_open"`
}

const schema = `
CREATE TABLE IF NOT EXISTS minutes (
	ts        INTEGER NOT NULL,   -- unix seconds, truncated to the minute
	route     TEXT    NOT NULL,
	accepted  INTEGER NOT NULL DEFAULT 0,
	logins    INTEGER NOT NULL DEFAULT 0,
	pings     INTEGER NOT NULL DEFAULT 0,
	drops     INTEGER NOT NULL DEFAULT 0,
	bytes_in  INTEGER NOT NULL DEFAULT 0,
	bytes_out INTEGER NOT NULL DEFAULT 0,
	peak_open INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (ts, route)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS minutes_ts ON minutes(ts);
`

// OpenStore opens or creates the history database at path.
func OpenStore(path string, retention time.Duration) (*Store, error) {
	// WAL lets the writer and the panel's readers proceed without blocking each
	// other; busy_timeout covers the brief lock during a prune.
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", path)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One writer avoids SQLITE_BUSY entirely on the write path; reads still run
	// concurrently under WAL.
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	if retention <= 0 {
		retention = 30 * 24 * time.Hour
	}
	return &Store{db: db, retention: retention}, nil
}

// Close releases the database.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	return s.db.Close()
}

// WriteMinute records one minute's activity for every route.
//
// Rows are upserted rather than inserted, so a restart part-way through a
// minute tops up that minute's row instead of failing on the primary key and
// losing the sample.
func (s *Store) WriteMinute(ctx context.Context, at time.Time, samples []RouteSample) error {
	if s == nil || len(samples) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO minutes (ts, route, accepted, logins, pings, drops, bytes_in, bytes_out, peak_open)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ts, route) DO UPDATE SET
			accepted  = accepted  + excluded.accepted,
			logins    = logins    + excluded.logins,
			pings     = pings     + excluded.pings,
			drops     = drops     + excluded.drops,
			bytes_in  = bytes_in  + excluded.bytes_in,
			bytes_out = bytes_out + excluded.bytes_out,
			peak_open = MAX(peak_open, excluded.peak_open)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	ts := at.Truncate(time.Minute).Unix()
	for _, v := range samples {
		if _, err := stmt.ExecContext(ctx, ts, v.Route,
			v.Accepted, v.Logins, v.Pings, v.Drops,
			v.BytesIn, v.BytesOut, v.PeakOpen); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// History returns activity between from and to, aggregated into buckets of the
// given width. A bucket smaller than a minute is raised to a minute, which is
// the resolution actually stored.
func (s *Store) History(ctx context.Context, from, to time.Time, bucket time.Duration) ([]HistoryRow, error) {
	if s == nil {
		return nil, nil
	}
	if bucket < time.Minute {
		bucket = time.Minute
	}
	secs := int64(bucket / time.Second)

	rows, err := s.db.QueryContext(ctx, `
		SELECT (ts / ?) * ? AS bucket, route,
		       SUM(accepted), SUM(logins), SUM(pings), SUM(drops),
		       SUM(bytes_in), SUM(bytes_out), MAX(peak_open)
		FROM minutes
		WHERE ts >= ? AND ts < ?
		GROUP BY bucket, route
		ORDER BY bucket, route`,
		secs, secs, from.Unix(), to.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HistoryRow
	for rows.Next() {
		var r HistoryRow
		var ts int64
		if err := rows.Scan(&ts, &r.Route, &r.Accepted, &r.Logins, &r.Pings,
			&r.Drops, &r.BytesIn, &r.BytesOut, &r.PeakOpen); err != nil {
			return nil, err
		}
		r.At = time.Unix(ts, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// Prune deletes rows older than the retention window.
func (s *Store) Prune(ctx context.Context, now time.Time) error {
	if s == nil {
		return nil
	}
	cutoff := now.Add(-s.retention).Unix()
	_, err := s.db.ExecContext(ctx, `DELETE FROM minutes WHERE ts < ?`, cutoff)
	return err
}

// Rows reports how many minute rows are stored, for tests and diagnostics.
func (s *Store) Rows(ctx context.Context) (int, error) {
	if s == nil {
		return 0, errors.New("stats: no store")
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minutes`).Scan(&n)
	return n, err
}
