package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/mc"
	"github.com/Szabolcs05/elixirguard/internal/proxyproto"
)

// fakeBackend stands in for a Paper or Velocity server.
//
// It exists to answer the question the whole project turns on: did the backend
// actually learn the real client address? Asserting that here, against bytes
// this proxy really wrote to a real socket, is the closest thing to the
// end-to-end check without running a JVM.
type fakeBackend struct {
	t            *testing.T
	ln           net.Listener
	requireProxy bool
	statusJSON   string

	mu        sync.Mutex
	proxied   []proxyproto.Header
	handshake []mc.Handshake
	logins    []string
	relayed   [][]byte

	wg     sync.WaitGroup
	closed chan struct{}
}

// startFakeBackend listens on a loopback port and serves until Close.
func startFakeBackend(t *testing.T, requireProxy bool) *fakeBackend {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	b := &fakeBackend{
		t:            t,
		ln:           ln,
		requireProxy: requireProxy,
		statusJSON:   `{"version":{"name":"1.20.1","protocol":763},"players":{"online":3,"max":100},"description":{"text":"Real backend"},"forgeData":{"mods":[]}}`,
		closed:       make(chan struct{}),
	}

	b.wg.Add(1)
	go b.accept()
	t.Cleanup(b.Close)
	return b
}

func (b *fakeBackend) addr() string { return b.ln.Addr().String() }

func (b *fakeBackend) accept() {
	defer b.wg.Done()
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			defer conn.Close()
			b.serve(conn)
		}()
	}
}

// backendReader accumulates bytes from one connection.
//
// The buffer lives in the struct rather than in a local, so every stage of the
// conversation reads from the same one. An earlier version passed the slice by
// value and quietly starved: the read filled a buffer the caller no longer
// looked at.
type backendReader struct {
	conn net.Conn
	buf  []byte
}

func (r *backendReader) fill() error {
	tmp := make([]byte, 1024)
	n, err := r.conn.Read(tmp)
	r.buf = append(r.buf, tmp[:n]...)
	if n > 0 {
		return nil
	}
	if err == nil {
		err = io.ErrNoProgress
	}
	return err
}

// frame reads the next length-prefixed packet.
func (r *backendReader) frame() (*mc.Frame, error) {
	for {
		f, err := mc.ParseFrame(r.buf)
		if errors.Is(err, mc.ErrNeedMore) {
			if err := r.fill(); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		r.buf = r.buf[f.Len:]
		return f, nil
	}
}

func (b *fakeBackend) serve(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	r := &backendReader{conn: conn}

	if b.requireProxy {
		for {
			h, err := proxyproto.Parse(r.buf)
			if errors.Is(err, proxyproto.ErrNeedMore) {
				if r.fill() != nil {
					return
				}
				continue
			}
			if err != nil {
				return // a real backend drops a stream with no header
			}
			b.mu.Lock()
			b.proxied = append(b.proxied, *h)
			b.mu.Unlock()
			r.buf = r.buf[h.Len:]
			break
		}
	}

	var hs *mc.Handshake
	for {
		h, err := mc.ParseHandshake(r.buf)
		if errors.Is(err, mc.ErrNeedMore) {
			if r.fill() != nil {
				return
			}
			continue
		}
		if err != nil {
			return
		}
		hs = h
		r.buf = r.buf[len(h.Raw):]
		break
	}

	b.mu.Lock()
	b.handshake = append(b.handshake, *hs)
	b.mu.Unlock()

	if hs.IsLogin() {
		b.serveLogin(conn, r, hs)
		return
	}
	b.serveStatus(conn, r)
}

func (b *fakeBackend) serveStatus(conn net.Conn, r *backendReader) {
	if _, err := r.frame(); err != nil {
		return // status request
	}

	b.mu.Lock()
	body := b.statusJSON
	b.mu.Unlock()
	if _, err := conn.Write(mc.BuildStatusResponse([]byte(body))); err != nil {
		return
	}

	// The client may follow with a ping it uses to measure latency.
	f, err := r.frame()
	if err != nil || f.ID != 0x01 {
		return
	}
	payload, err := mc.ParsePingPayload(f.Payload)
	if err != nil {
		return
	}
	_, _ = conn.Write(mc.BuildPong(payload))
}

// serveLogin records the username, then echoes whatever follows so a test can
// prove bytes really flow in both directions after the handover.
func (b *fakeBackend) serveLogin(conn net.Conn, r *backendReader, hs *mc.Handshake) {
	for {
		ls, err := mc.ParseLoginStart(r.buf, hs.Protocol)
		if err == nil {
			b.mu.Lock()
			b.logins = append(b.logins, ls.Name)
			b.mu.Unlock()
			r.buf = r.buf[len(ls.Raw):]
			break
		}
		if !errors.Is(err, mc.ErrNeedMore) {
			return
		}
		if r.fill() != nil {
			return
		}
	}

	if len(r.buf) > 0 {
		if _, err := conn.Write(r.buf); err != nil {
			return
		}
		b.record(r.buf)
	}

	tmp := make([]byte, 4096)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			b.record(tmp[:n])
			if _, werr := conn.Write(tmp[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (b *fakeBackend) record(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.relayed = append(b.relayed, append([]byte(nil), p...))
}

// lastProxyHeader returns the most recent PROXY header the backend decoded.
func (b *fakeBackend) lastProxyHeader() (proxyproto.Header, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.proxied) == 0 {
		return proxyproto.Header{}, false
	}
	return b.proxied[len(b.proxied)-1], true
}

// lastHandshake returns the most recent handshake the backend decoded.
func (b *fakeBackend) lastHandshake() (mc.Handshake, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.handshake) == 0 {
		return mc.Handshake{}, false
	}
	return b.handshake[len(b.handshake)-1], true
}

func (b *fakeBackend) loginNames() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.logins...)
}

func (b *fakeBackend) setStatus(motd string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	body, _ := json.Marshal(map[string]any{
		"version":     map[string]any{"name": "1.20.1", "protocol": 763},
		"players":     map[string]any{"online": 3, "max": 100},
		"description": map[string]string{"text": motd},
	})
	b.statusJSON = string(body)
}

// Close stops the listener and waits for handlers.
func (b *fakeBackend) Close() {
	select {
	case <-b.closed:
		return
	default:
		close(b.closed)
	}
	_ = b.ln.Close()
	b.wg.Wait()
}
