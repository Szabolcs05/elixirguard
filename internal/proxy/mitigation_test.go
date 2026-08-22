package proxy

import (
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
)

func mitigationCfg() *config.Mitigation {
	return &config.Mitigation{
		Enabled:        true,
		Level1:         50,
		Level2:         150,
		Level3:         400,
		NewcomerLogins: 20,
		Cooldown:       config.Duration(time.Minute),
	}
}

// observe feeds n attempts and evaluates one tick.
func observe(m *Mitigation, n int, at time.Time) {
	for i := 0; i < n; i++ {
		m.Observe()
	}
	m.evaluate(at)
}

func TestQuietRouteStaysAtLevelZero(t *testing.T) {
	m := NewMitigation(mitigationCfg())
	now := time.Now()

	for i := 0; i < 10; i++ {
		observe(m, 5, now.Add(time.Duration(i)*time.Second))
	}
	if m.Level() != LevelNormal {
		t.Errorf("level = %d on an ordinary route, want 0", m.Level())
	}
	// At level 0 nothing is asked of anyone, trusted or not.
	for i := 0; i < 1000; i++ {
		if !m.Admit(false) {
			t.Fatal("an unknown address was refused on a quiet route")
		}
	}
}

// TestEscalationIsOneStepPerSecond guards against one abnormal second — a
// restart, a reconnect storm after a network blip — imposing the harshest
// treatment on every new player for a whole cooldown.
func TestEscalationIsOneStepPerSecond(t *testing.T) {
	m := NewMitigation(mitigationCfg())
	now := time.Now()

	observe(m, 5000, now) // far past every threshold at once
	if got := m.Level(); got != LevelLow {
		t.Fatalf("level = %d after one very loud second, want 1", got)
	}
	observe(m, 5000, now.Add(time.Second))
	if got := m.Level(); got != LevelMedium {
		t.Fatalf("level = %d after two, want 2", got)
	}
	observe(m, 5000, now.Add(2*time.Second))
	if got := m.Level(); got != LevelHigh {
		t.Fatalf("level = %d after three, want 3", got)
	}
	observe(m, 5000, now.Add(3*time.Second))
	if got := m.Level(); got != LevelHigh {
		t.Errorf("level = %d, want it capped at 3", got)
	}
}

// TestDeEscalationWaitsOutTheCooldown covers the oscillation trap: escalating
// suppresses the traffic that justified it, so the quiet immediately afterwards
// is evidence mitigation is working, not that it can stop.
func TestDeEscalationWaitsOutTheCooldown(t *testing.T) {
	m := NewMitigation(mitigationCfg())
	now := time.Now()

	observe(m, 5000, now)
	if m.Level() != LevelLow {
		t.Fatalf("level = %d, want 1", m.Level())
	}

	// Silent, but well inside the cooldown.
	observe(m, 0, now.Add(2*time.Second))
	if m.Level() != LevelLow {
		t.Errorf("level dropped to %d after 2s of quiet; the cooldown is 60s", m.Level())
	}

	// Past the cooldown it steps down, one level at a time.
	observe(m, 0, now.Add(2*time.Minute))
	if m.Level() != LevelNormal {
		t.Errorf("level = %d after the cooldown elapsed, want 0", m.Level())
	}
}

// TestTrustedAddressesAreNeverRefused is the property the whole design rests
// on: an escalation that squeezed everyone equally would disconnect the
// regulars to survive an attack aimed at them, which is not surviving it.
func TestTrustedAddressesAreNeverRefused(t *testing.T) {
	m := NewMitigation(mitigationCfg())
	now := time.Now()

	for i := 0; i < 3; i++ {
		observe(m, 5000, now.Add(time.Duration(i)*time.Second))
	}
	if m.Level() != LevelHigh {
		t.Fatalf("level = %d, want 3 for this test to mean anything", m.Level())
	}

	for i := 0; i < 10000; i++ {
		if !m.Admit(true) {
			t.Fatalf("a trusted address was refused at level 3, on attempt %d", i+1)
		}
	}
}

// TestNewcomersAreBudgetedNotBlocked covers the other half. A spike is often
// real people arriving, and refusing every unknown address during one turns a
// good evening into an outage for the players a server most wants to gain.
func TestNewcomersAreBudgetedNotBlocked(t *testing.T) {
	now := time.Now()

	// A fresh controller per level, escalated without spending any budget.
	// Sharing one across levels measured a bucket the previous level had
	// already drained: real levels change at most once a second, so the budget
	// refills in between, and draining it inside a single instant is an
	// artefact of the test rather than the behaviour.
	for level := 1; level <= 3; level++ {
		m := NewMitigation(mitigationCfg())
		for step := 0; step < level; step++ {
			observe(m, 5000, now.Add(time.Duration(step)*time.Second))
		}
		if m.Level() != level {
			t.Fatalf("level = %d, want %d", m.Level(), level)
		}

		admitted := 0
		for i := 0; i < 500; i++ {
			if m.Admit(false) {
				admitted++
			}
		}
		if admitted == 0 {
			t.Errorf("level %d refused every newcomer; it must budget, not block", level)
		}
		if admitted > 200 {
			t.Errorf("level %d admitted %d of 500 newcomers; that is not a restriction", level, admitted)
		}
		t.Logf("level %d admitted %d of 500 newcomers", level, admitted)
	}
}

func TestDisabledMitigationNeverEscalates(t *testing.T) {
	cfg := mitigationCfg()
	cfg.Enabled = false
	m := NewMitigation(cfg)
	now := time.Now()

	for i := 0; i < 5; i++ {
		observe(m, 100000, now.Add(time.Duration(i)*time.Second))
	}
	if m.Level() != LevelNormal {
		t.Errorf("level = %d with mitigation disabled, want 0", m.Level())
	}
	if !m.Admit(false) {
		t.Error("an unknown address was refused with mitigation disabled")
	}
}

func TestHandshakeTimeoutTightensAtLevelTwo(t *testing.T) {
	m := NewMitigation(mitigationCfg())
	now := time.Now()
	base := 10 * time.Second

	if got := m.HandshakeTimeout(base); got != base {
		t.Errorf("timeout = %v at level 0, want the configured %v", got, base)
	}

	observe(m, 5000, now)
	if got := m.HandshakeTimeout(base); got != base {
		t.Errorf("timeout = %v at level 1, want it unchanged", got)
	}

	observe(m, 5000, now.Add(time.Second))
	if got := m.HandshakeTimeout(base); got != base/2 {
		t.Errorf("timeout = %v at level 2, want %v", got, base/2)
	}

	// Never below a second: a real client on a bad connection still has to be
	// able to get its handshake in.
	if got := m.HandshakeTimeout(500 * time.Millisecond); got < time.Second {
		t.Errorf("timeout = %v, want at least 1s", got)
	}
}
