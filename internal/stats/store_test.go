package stats

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func newStore(t *testing.T, retention time.Duration) *Store {
	t.Helper()

	s, err := OpenStore(filepath.Join(t.TempDir(), "stats.db"), retention)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreWriteAndRead(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Hour)

	base := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		err := s.WriteMinute(ctx, base.Add(time.Duration(i)*time.Minute), []RouteSample{
			{Route: "java", Accepted: 10, Logins: 2, Pings: 8, BytesIn: 1000, PeakOpen: int64(5 + i)},
			{Route: "bedrock", Accepted: 4, Pings: 4, PeakOpen: 1},
		})
		if err != nil {
			t.Fatalf("WriteMinute: %v", err)
		}
	}

	rows, err := s.History(ctx, base, base.Add(time.Hour), time.Minute)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(rows) != 6 {
		t.Fatalf("got %d rows, want 6 (3 minutes x 2 routes)", len(rows))
	}

	// Aggregating to an hour must sum the counters but take the maximum of the
	// concurrency peak: summing peaks would invent players who were never
	// online at the same time.
	hourly, err := s.History(ctx, base, base.Add(time.Hour), time.Hour)
	if err != nil {
		t.Fatalf("History hourly: %v", err)
	}
	var java HistoryRow
	for _, r := range hourly {
		if r.Route == "java" {
			java = r
		}
	}
	if java.Accepted != 30 || java.Logins != 6 || java.Pings != 24 {
		t.Errorf("hourly java = %+v, want the three minutes summed", java)
	}
	if java.PeakOpen != 7 {
		t.Errorf("PeakOpen = %d, want the maximum 7, not a sum", java.PeakOpen)
	}
}

func TestStoreUpsertsWithinAMinute(t *testing.T) {
	// A restart part-way through a minute must top the row up rather than fail
	// on the primary key and lose the sample.
	ctx := context.Background()
	s := newStore(t, time.Hour)
	at := time.Date(2026, 8, 20, 12, 0, 30, 0, time.UTC)

	for i := 0; i < 2; i++ {
		if err := s.WriteMinute(ctx, at, []RouteSample{
			{Route: "java", Accepted: 5, PeakOpen: int64(3 + i)},
		}); err != nil {
			t.Fatalf("WriteMinute %d: %v", i, err)
		}
	}

	n, err := s.Rows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("stored %d rows, want 1 for the same minute", n)
	}

	rows, err := s.History(ctx, at.Add(-time.Hour), at.Add(time.Hour), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Accepted != 10 {
		t.Errorf("rows = %+v, want a single row with accepted 10", rows)
	}
	if rows[0].PeakOpen != 4 {
		t.Errorf("PeakOpen = %d, want the higher of the two writes", rows[0].PeakOpen)
	}
}

func TestStoreTruncatesToTheMinute(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Hour)

	base := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	// Two writes inside the same minute, at different seconds.
	for _, offset := range []time.Duration{5 * time.Second, 55 * time.Second} {
		if err := s.WriteMinute(ctx, base.Add(offset), []RouteSample{{Route: "java", Logins: 1}}); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := s.History(ctx, base.Add(-time.Hour), base.Add(time.Hour), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1: the timestamps should collapse to one minute", len(rows))
	}
	if !rows[0].At.Equal(base) {
		t.Errorf("bucket = %v, want %v", rows[0].At, base)
	}
	if rows[0].Logins != 2 {
		t.Errorf("logins = %d, want 2", rows[0].Logins)
	}
}

func TestStorePrune(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Hour)

	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)
	if err := s.WriteMinute(ctx, now.Add(-3*time.Hour), []RouteSample{{Route: "java", Logins: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteMinute(ctx, now.Add(-10*time.Minute), []RouteSample{{Route: "java", Logins: 1}}); err != nil {
		t.Fatal(err)
	}

	if err := s.Prune(ctx, now); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	n, err := s.Rows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d rows survived pruning, want 1 inside the one-hour retention", n)
	}
}

func TestStoreSurvivesReopen(t *testing.T) {
	// Persisting across a restart is the entire reason the database exists.
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "stats.db")
	at := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)

	first, err := OpenStore(path, time.Hour)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	if err := first.WriteMinute(ctx, at, []RouteSample{{Route: "java", Logins: 42}}); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := OpenStore(path, time.Hour)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()

	rows, err := second.History(ctx, at.Add(-time.Hour), at.Add(time.Hour), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Logins != 42 {
		t.Errorf("rows after reopen = %+v, want the row written before closing", rows)
	}
}

func TestNilStoreIsInert(t *testing.T) {
	// With no database configured the collector holds a nil store, and every
	// call has to be a no-op rather than a panic on the statistics path.
	ctx := context.Background()
	var s *Store

	if err := s.WriteMinute(ctx, time.Now(), []RouteSample{{Route: "java"}}); err != nil {
		t.Errorf("WriteMinute on a nil store: %v", err)
	}
	if err := s.Prune(ctx, time.Now()); err != nil {
		t.Errorf("Prune on a nil store: %v", err)
	}
	if rows, err := s.History(ctx, time.Now().Add(-time.Hour), time.Now(), time.Minute); err != nil || rows != nil {
		t.Errorf("History on a nil store = %v, %v", rows, err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close on a nil store: %v", err)
	}
}

func TestCollectorFlushesToTheStore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := NewCollector(10)
	store := newStore(t, time.Hour)
	c.SetStore(store)

	if !c.HasStore() {
		t.Fatal("HasStore = false after SetStore")
	}

	route := c.Counters.Route("java")
	go c.Run(ctx)

	// Wait for the collector to take its baseline reading. Incrementing before
	// that happens would leave the counters on the wrong side of the diff.
	start := time.Now()
	for len(c.Series(10)) == 0 {
		if time.Since(start) > 3*time.Second {
			t.Fatal("the collector never produced a bucket")
		}
		time.Sleep(20 * time.Millisecond)
	}

	for i := 0; i < 7; i++ {
		route.Open()
		route.Login()
	}

	// Wait for the per-second roll to fold the counters in, then flush
	// explicitly rather than waiting a real minute.
	//
	// Either destination counts. Watching only the pending minute made this
	// flaky: if the wall clock crosses a minute boundary while the test runs,
	// rollMinute flushes those counters to the store and resets pending to
	// zero, so the loop waited out its deadline for a number that had already
	// moved on. That is roughly a one-in-fifteen chance on any given run.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("the collector never accumulated the counters")
		}
		c.mu.RLock()
		var logins uint64
		if pending := c.pending["java"]; pending != nil {
			logins = pending.Logins
		}
		c.mu.RUnlock()
		if logins == 7 || storedLogins(t, ctx, store) == 7 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	c.flush(ctx, time.Now().Add(time.Minute))

	rows, err := store.History(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1: %+v", len(rows), rows)
	}
	if rows[0].Logins != 7 || rows[0].Accepted != 7 {
		t.Errorf("row = %+v, want 7 logins and 7 accepted", rows[0])
	}
	if rows[0].PeakOpen != 7 {
		t.Errorf("PeakOpen = %d, want 7", rows[0].PeakOpen)
	}
}

// storedLogins totals the logins already written to the store, so a test can
// accept counters that a natural minute roll flushed before it looked.
func storedLogins(t *testing.T, ctx context.Context, store *Store) uint64 {
	t.Helper()
	rows, err := store.History(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), time.Minute)
	if err != nil {
		return 0
	}
	var n uint64
	for _, r := range rows {
		n += r.Logins
	}
	return n
}
