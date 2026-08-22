package reputation

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "rep.db"), time.Hour)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestUnknownAddressIsNotTrusted(t *testing.T) {
	s := open(t)
	p := Policy{MinSessions: 3, MinPlaytime: 30 * time.Minute}

	r := s.Lookup(netip.MustParseAddr("203.0.113.9"))
	if p.Trusted(r) {
		t.Error("an address never seen before was trusted")
	}
}

// TestTrustNeedsBothSessionsAndTime guards the two ways of faking it: a flood
// accumulating session counts by connecting and dropping, and a single idle
// connection left open for hours.
func TestTrustNeedsBothSessionsAndTime(t *testing.T) {
	s := open(t)
	p := Policy{MinSessions: 3, MinPlaytime: 30 * time.Minute}

	many := netip.MustParseAddr("203.0.113.1")
	for i := 0; i < 50; i++ {
		s.Observe(many, "Drive-by", time.Second)
	}
	if p.Trusted(s.Lookup(many)) {
		t.Error("50 sessions of one second each was treated as a trusted player")
	}

	long := netip.MustParseAddr("203.0.113.2")
	s.Observe(long, "Idler", 10*time.Hour)
	if p.Trusted(s.Lookup(long)) {
		t.Error("a single very long session was treated as a trusted player")
	}

	real := netip.MustParseAddr("203.0.113.3")
	for i := 0; i < 4; i++ {
		s.Observe(real, "Regular", 20*time.Minute)
	}
	if !p.Trusted(s.Lookup(real)) {
		t.Error("four twenty-minute sessions was not enough to be trusted")
	}
}

func TestUnsetPolicyTrustsNobody(t *testing.T) {
	s := open(t)
	addr := netip.MustParseAddr("203.0.113.4")
	for i := 0; i < 100; i++ {
		s.Observe(addr, "Veteran", time.Hour)
	}
	// An operator who has configured nothing must not accidentally exempt
	// every address from every limit.
	if (Policy{}).Trusted(s.Lookup(addr)) {
		t.Error("an unset policy trusted an address; it must trust nobody")
	}
}

func TestHistorySurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rep.db")
	addr := netip.MustParseAddr("198.51.100.5")

	s, err := Open(path, time.Hour)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := 0; i < 5; i++ {
		s.Observe(addr, "Regular", 15*time.Minute)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	s.Close()

	// The whole point of persisting: a proxy restart mid-attack must not
	// forget who the regulars are, which is when it matters most.
	again, err := Open(path, time.Hour)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer again.Close()

	r := again.Lookup(addr)
	if r.Sessions != 5 {
		t.Errorf("sessions = %d after restart, want 5", r.Sessions)
	}
	if r.Playtime != 75*time.Minute {
		t.Errorf("playtime = %v after restart, want 1h15m", r.Playtime)
	}
	if !(Policy{MinSessions: 3, MinPlaytime: 30 * time.Minute}).Trusted(r) {
		t.Error("a regular stopped being trusted after a restart")
	}
}

func TestPruneForgetsOldAddresses(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "rep.db"), time.Hour)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	addr := netip.MustParseAddr("198.51.100.9")
	s.Observe(addr, "Ancient", time.Hour)
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1", s.Len())
	}

	// Pruning as of well past the retention window must clear it, in memory
	// and on disk — this is a privacy control, not just housekeeping.
	if err := s.Prune(context.Background(), time.Now().Add(48*time.Hour)); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if s.Len() != 0 {
		t.Errorf("Len = %d after pruning, want 0", s.Len())
	}
	if s.Lookup(addr).Sessions != 0 {
		t.Error("a pruned address is still known")
	}
}

func TestObserveIsSafeConcurrently(t *testing.T) {
	s := open(t)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			addr := netip.AddrFrom4([4]byte{203, 0, 113, byte(n)})
			for j := 0; j < 200; j++ {
				s.Observe(addr, "Racer", time.Second)
				_ = s.Lookup(addr)
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if s.Len() != 8 {
		t.Errorf("Len = %d, want 8", s.Len())
	}
}
