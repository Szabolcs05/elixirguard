package proxy

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
)

// Mitigation levels, from unrestricted to most restrictive.
const (
	LevelNormal = 0
	LevelLow    = 1
	LevelMedium = 2
	LevelHigh   = 3
)

// Mitigation raises and lowers a route's admission strictness on its own.
//
// The fixed limits are chosen for an ordinary day, because limits chosen for
// the worst day refuse real players on every other one. This watches the login
// rate and, when it leaves what the route normally sees, tightens what is asked
// of addresses with no history here — stepping back down once things are quiet.
//
// Two properties matter more than the thresholds:
//
//   - It restricts newcomers, never the regulars. Squeezing everyone equally
//     would disconnect the established players in order to survive an attack
//     aimed at them, which is not surviving it.
//   - It budgets rather than blocks. A spike is often real people arriving, and
//     refusing every unknown address during one turns a good evening into an
//     outage for precisely the players a server wants to gain.
type Mitigation struct {
	cfg atomic.Pointer[config.Mitigation]

	level      atomic.Int32
	lastChange atomic.Int64 // unix nanoseconds

	// attempts counts logins seen since the last evaluation.
	attempts atomic.Int64
	// rate is the most recent per-second reading, kept for the panel.
	rate atomic.Int64

	// newcomer is the shared budget for addresses without history. Its rate is
	// reset on each level change rather than rebuilt, because the data plane
	// reads it without a lock.
	newcomer *RouteLimiter

	mu sync.Mutex
}

// NewMitigation builds a controller for a route.
func NewMitigation(cfg *config.Mitigation) *Mitigation {
	m := &Mitigation{newcomer: NewRouteLimiter(0)}
	m.cfg.Store(cfg)
	m.lastChange.Store(time.Now().UnixNano())
	return m
}

// SetConfig swaps the thresholds for a configuration reload.
func (m *Mitigation) SetConfig(cfg *config.Mitigation) {
	if m == nil {
		return
	}
	m.cfg.Store(cfg)
	m.applyLevel(int(m.level.Load()))
}

// Observe records one login attempt.
func (m *Mitigation) Observe() {
	if m == nil {
		return
	}
	m.attempts.Add(1)
}

// Level reports the current mitigation level.
func (m *Mitigation) Level() int {
	if m == nil {
		return LevelNormal
	}
	return int(m.level.Load())
}

// Rate reports the most recent logins-per-second reading.
func (m *Mitigation) Rate() int {
	if m == nil {
		return 0
	}
	return int(m.rate.Load())
}

// Admit reports whether a login may proceed.
//
// A trusted address is always admitted: that is the entire purpose of keeping
// a record of who has played here. Everyone else draws on the newcomer budget,
// which only exists above level 0.
func (m *Mitigation) Admit(trusted bool) bool {
	if m == nil {
		return true
	}
	if m.level.Load() == LevelNormal || trusted {
		return true
	}
	return m.newcomer.Allow()
}

// HandshakeTimeout shortens the window an unauthenticated connection may sit in
// once the route is clearly under load.
//
// Holding a connection open without sending anything is the cheapest attack
// there is — it costs the attacker nothing and the proxy a file descriptor —
// so the tolerance for it should not be the same when a thousand of them
// arrive per second as when three do.
func (m *Mitigation) HandshakeTimeout(base time.Duration) time.Duration {
	if m == nil || m.level.Load() < LevelMedium {
		return base
	}
	if half := base / 2; half >= time.Second {
		return half
	}
	return time.Second
}

// Run evaluates the level once a second until ctx is cancelled.
func (m *Mitigation) Run(ctx context.Context) {
	if m == nil {
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			m.evaluate(now)
		}
	}
}

// evaluate reads the last second's rate and moves the level at most one step.
//
// One step at a time, in both directions: jumping straight to the strictest
// level on a single reading would let one abnormal second — a restart, a
// reconnect storm after a network blip — impose the harshest treatment on every
// new player for the whole cooldown.
func (m *Mitigation) evaluate(now time.Time) {
	rate := m.attempts.Swap(0)
	m.rate.Store(rate)

	cfg := m.cfg.Load()
	if cfg == nil || !cfg.Enabled {
		if m.level.Load() != LevelNormal {
			m.setLevel(LevelNormal, now)
		}
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	current := int(m.level.Load())
	want := levelFor(cfg, rate)

	switch {
	case want > current:
		m.setLevel(current+1, now)
	case want < current:
		// Stepping down waits out the cooldown. Escalating suppresses the very
		// traffic that justified it, so the quiet immediately afterwards is
		// evidence that mitigation is working — not that it can stop.
		if now.Sub(time.Unix(0, m.lastChange.Load())) >= cfg.Cooldown.Or(time.Minute) {
			m.setLevel(current-1, now)
		}
	}
}

// levelFor maps a rate onto the level its thresholds ask for.
func levelFor(cfg *config.Mitigation, rate int64) int {
	switch {
	case cfg.Level3 > 0 && rate >= int64(cfg.Level3):
		return LevelHigh
	case cfg.Level2 > 0 && rate >= int64(cfg.Level2):
		return LevelMedium
	case cfg.Level1 > 0 && rate >= int64(cfg.Level1):
		return LevelLow
	default:
		return LevelNormal
	}
}

func (m *Mitigation) setLevel(level int, now time.Time) {
	if level < LevelNormal {
		level = LevelNormal
	}
	if level > LevelHigh {
		level = LevelHigh
	}
	m.level.Store(int32(level))
	m.lastChange.Store(now.UnixNano())
	m.applyLevel(level)
}

// applyLevel sets the newcomer budget for a level.
//
// The budget halves with each step, so the levels differ in how much room an
// unknown address has rather than in whether it has any. Level 0 removes the
// budget entirely, which is what makes an unloaded route cost nothing.
func (m *Mitigation) applyLevel(level int) {
	cfg := m.cfg.Load()
	if cfg == nil || level <= LevelNormal || cfg.NewcomerLogins <= 0 {
		m.newcomer.SetRate(0)
		return
	}
	budget := cfg.NewcomerLogins >> (level - 1)
	if budget < 1 {
		budget = 1 // never zero: level 3 is still a budget, not a wall
	}
	m.newcomer.SetRate(budget)
}
