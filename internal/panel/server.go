package panel

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/proxy"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

// sessionCookie is the name of the cookie carrying a panel session.
const sessionCookie = "elixirguard_session"

// csrfHeader must accompany any state-changing request.
//
// A browser will not attach a custom header to a cross-site form post, so
// requiring one — on top of the SameSite=Strict cookie — means a malicious
// page cannot make an authenticated request on the administrator's behalf.
const csrfHeader = "X-ElixirGuard-CSRF"

// Deps are what the panel needs from the rest of the process.
type Deps struct {
	Proxy      *proxy.Server
	Collector  *stats.Collector
	ConfigPath string

	// Reload re-reads the config file and applies it. The panel calls this
	// after writing a new document, so that saving from the browser and
	// sending SIGHUP take exactly the same path.
	Reload func() error

	// Prometheus exposes /metrics.
	Prometheus bool
}

// Server is the panel's HTTP server.
type Server struct {
	// authMu guards the credentials, which a reload can replace while a login
	// is being checked.
	authMu   sync.RWMutex
	cfg      config.Panel
	deps     Deps
	log      *slog.Logger
	sessions *sessions
	http     *http.Server
	listener net.Listener
}

// New builds the panel.
func New(cfg config.Panel, deps Deps, log *slog.Logger) *Server {
	s := &Server{
		cfg:      cfg,
		deps:     deps,
		log:      log.With("component", "panel"),
		sessions: newSessions(cfg.SessionTTL.Or(12 * time.Hour)),
	}

	mux := http.NewServeMux()
	s.register(mux)

	s.http = &http.Server{
		Handler: mux,
		// The panel is a dashboard, not a file server; a client that cannot
		// send a request header in ten seconds is not one.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// No WriteTimeout: the live endpoint is a long-lived stream, and a
		// write deadline would sever it every time it elapsed.
	}
	return s
}

// register wires the routes.
func (s *Server) register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("GET /api/session", s.handleSession)

	mux.Handle("GET /api/overview", s.authed(s.handleOverview))
	mux.Handle("GET /api/routes", s.authed(s.handleRoutes))
	mux.Handle("GET /api/versions", s.authed(s.handleVersions))
	mux.Handle("GET /api/players", s.authed(s.handlePlayers))
	mux.Handle("GET /api/recent", s.authed(s.handleRecent))
	mux.Handle("GET /api/series", s.authed(s.handleSeries))
	mux.Handle("GET /api/history", s.authed(s.handleHistory))
	mux.Handle("GET /api/hosts", s.authed(s.handleHosts))
	mux.Handle("GET /api/live", s.authed(s.handleLive))
	mux.Handle("GET /api/config", s.authed(s.handleGetConfig))
	mux.Handle("PUT /api/config", s.authed(s.handlePutConfig))
	mux.Handle("PATCH /api/config", s.authed(s.handlePatchConfig))

	if s.deps.Prometheus {
		// Unauthenticated on purpose: a scraper cannot hold a session cookie,
		// and the exposition carries counters only — no player names, no
		// addresses. It is reachable only from wherever the panel is bound,
		// which defaults to loopback.
		mux.HandleFunc("GET /metrics", s.handleMetrics)
	}

	mux.Handle("/", s.staticHandler())
}

// Listen binds the panel's address.
func (s *Server) Listen(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.listener = ln
	return nil
}

// Serve runs the panel until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.http.Shutdown(shutdown)
	}()

	if err := s.http.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Addr reports the bound address.
func (s *Server) Addr() net.Addr {
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Close stops the panel.
func (s *Server) Close() error {
	if s.listener == nil {
		return nil
	}
	return s.http.Close()
}

// authed wraps a handler so it requires a valid session.
func (s *Server) authed(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authenticated(r) {
			writeError(w, http.StatusUnauthorized, "not signed in")
			return
		}
		// Only mutations need the CSRF header; a GET cannot change anything,
		// and demanding it there would break plain navigation to the API.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.csrfOK(r) {
				writeError(w, http.StatusForbidden, "missing or invalid CSRF token")
				return
			}
		}
		next(w, r)
	})
}

// authenticated reports whether the request carries a live session.
func (s *Server) authenticated(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	return s.sessions.check(c.Value)
}

// csrfOK checks the double-submitted token.
func (s *Server) csrfOK(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(c.Value)) == 1
}

// credentials reads the administrator name and hash.
func (s *Server) credentials() (user, hash string) {
	s.authMu.RLock()
	defer s.authMu.RUnlock()
	return s.cfg.AdminUser, s.cfg.AdminHash
}

// configured reports whether an administrator password has been set. Until one
// is, the panel refuses every login rather than defaulting to something
// guessable.
func (s *Server) configured() bool {
	_, hash := s.credentials()
	return hash != ""
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.configured() {
		writeError(w, http.StatusServiceUnavailable,
			"no administrator password is set; run: elixirguard admin passwd")
		return
	}

	var req loginRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}

	// The username is compared in constant time and the password is always
	// verified, even for a wrong username, so the response time does not
	// reveal which half was correct.
	adminUser, adminHash := s.credentials()
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(adminUser)) == 1
	passOK := VerifyPassword(req.Password, adminHash) == nil

	if !userOK || !passOK {
		s.log.Warn("failed panel login", "remote", clientIP(r), "username", req.Username)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	token, err := s.sessions.issue()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not start a session")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		// Secure is deliberately not set: the panel is plain HTTP behind an
		// SSH tunnel or a TLS reverse proxy, and a Secure cookie would simply
		// never be stored in the tunnel case.
		MaxAge: int(s.cfg.SessionTTL.Or(12 * time.Hour).Seconds()),
	})
	s.log.Info("panel login", "remote", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"csrf": token})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.sessions.revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, MaxAge: -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{
		"authenticated": s.authenticated(r),
		"configured":    s.configured(),
	}
	if c, err := r.Cookie(sessionCookie); err == nil && s.sessions.check(c.Value) {
		body["csrf"] = c.Value
	}
	writeJSON(w, http.StatusOK, body)
}

// clientIP reports the peer address for a log line.
//
// Proxy headers are deliberately ignored: the panel is not meant to sit behind
// an untrusted proxy, and trusting X-Forwarded-For would let anyone forge the
// address in the audit log.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// staticHandler serves the embedded dashboard, falling back to index.html so
// client-side routes survive a page refresh.
func (s *Server) staticHandler() http.Handler {
	files := http.FileServer(http.FS(assets()))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "no such endpoint")
			return
		}
		if _, err := assets().Open(strings.TrimPrefix(r.URL.Path, "/")); err != nil {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		files.ServeHTTP(w, r)
	})
}
