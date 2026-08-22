package proxy

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestJavaProberMeasuresLatency(t *testing.T) {
	// The panel shows this number as the backend's round-trip time. A constant
	// zero would look like a working measurement while telling the operator
	// nothing.
	backend := startFakeBackend(t, true)

	p := &JavaProber{
		Backend:       backend.addr(),
		ProxyProtocol: true,
		Dialer:        &net.Dialer{Timeout: 2 * time.Second},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := p.Probe(ctx)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.Java == nil {
		t.Fatal("no status was returned")
	}
	// Not "latency > 0": a round trip to a backend on the same machine can
	// finish inside the clock's granularity, and on Windows two consecutive
	// time.Now() calls routinely differ by nothing at all. What matters is
	// that the ping was answered, which Measured records separately.
	if !res.Measured {
		t.Fatal("latency was not measured: the ping round trip never completed")
	}
	if res.Latency < 0 {
		t.Errorf("latency = %v, want a non-negative duration", res.Latency)
	}
	t.Logf("latency %v", res.Latency)
}
