package panel

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/proxy"
	"github.com/Szabolcs05/elixirguard/internal/stats"
)

const testPassword = "correct horse battery staple"

// testConfig is a valid document the panel can load and save.
const testConfig = `
panel:
  enabled: true
  listen: "127.0.0.1:0"
  admin_user: admin
  admin_hash: ""

routes:
  - name: java
    listen: "127.0.0.1:25599"
    proto: tcp
    backend: "127.0.0.1:25600"
`

// harness is a panel wired to a real proxy server, served over httptest.
type harness struct {
	t        *testing.T
	server   *httptest.Server
	panel    *Server
	path     string
	cookie   *http.Cookie
	csrf     string
	reloaded int
}

func newHarness(t *testing.T, withPassword bool) *harness {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(path, []byte(testConfig), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.Parse([]byte(testConfig))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}

	if withPassword {
		hash, err := HashPassword(testPassword)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		cfg.Panel.AdminHash = hash
	}

	collector := stats.NewCollector(50)
	log := slog.New(slog.DiscardHandler)

	// The proxy is built but never started: the panel only reads its status,
	// so binding real ports would make the test needlessly fragile.
	proxySrv, err := proxy.New(cfg, collector, log)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	h := &harness{t: t, path: path}
	h.panel = New(cfg.Panel, Deps{
		Proxy:      proxySrv,
		Collector:  collector,
		ConfigPath: path,
		Reload:     func() error { h.reloaded++; return nil },
		Prometheus: true,
	}, log)

	mux := http.NewServeMux()
	h.panel.register(mux)
	h.server = httptest.NewServer(mux)
	t.Cleanup(h.server.Close)
	return h
}

// do issues a request, attaching the session cookie and CSRF token if held.
func (h *harness) do(method, path, body string) *http.Response {
	h.t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, h.server.URL+path, reader)
	if err != nil {
		h.t.Fatalf("request: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if h.cookie != nil {
		req.AddCookie(h.cookie)
	}
	if h.csrf != "" && method != http.MethodGet {
		req.Header.Set(csrfHeader, h.csrf)
	}

	res, err := h.server.Client().Do(req)
	if err != nil {
		h.t.Fatalf("do: %v", err)
	}
	return res
}

// login signs in and remembers the session.
func (h *harness) login(password string) *http.Response {
	h.t.Helper()

	res := h.do(http.MethodPost, "/api/login",
		`{"username":"admin","password":`+quote(password)+`}`)
	for _, c := range res.Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			h.cookie = c
		}
	}
	if res.StatusCode == http.StatusOK {
		var body struct {
			CSRF string `json:"csrf"`
		}
		decode(h.t, res, &body)
		h.csrf = body.CSRF
	}
	return res
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func decode(t *testing.T, res *http.Response, v any) {
	t.Helper()
	defer res.Body.Close()
	if err := json.NewDecoder(res.Body).Decode(v); err != nil {
		t.Fatalf("decode: %v", err)
	}
}

func bodyOf(t *testing.T, res *http.Response) string {
	t.Helper()
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Errorf("hash = %q, want a PHC-formatted argon2id string", hash)
	}

	if err := VerifyPassword(testPassword, hash); err != nil {
		t.Errorf("VerifyPassword on the right password: %v", err)
	}
	if err := VerifyPassword("wrong", hash); err != ErrBadCredentials {
		t.Errorf("VerifyPassword on the wrong password = %v, want ErrBadCredentials", err)
	}

	// The salt is random, so two hashes of one password must differ.
	other, _ := HashPassword(testPassword)
	if other == hash {
		t.Error("two hashes of the same password are identical; the salt is not random")
	}
}

func TestVerifyPasswordRejectsMalformedHashes(t *testing.T) {
	// A corrupted or empty hash must fail closed, never accept.
	for _, bad := range []string{
		"", "notahash", "$argon2id$", "$bcrypt$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=99$m=1,t=1,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$broken$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=1,t=1,p=1$!!!$aGFzaA",
	} {
		if err := VerifyPassword("anything", bad); err != ErrBadCredentials {
			t.Errorf("VerifyPassword(%q) = %v, want ErrBadCredentials", bad, err)
		}
	}
}

func TestLoginRequiredForEveryDataEndpoint(t *testing.T) {
	h := newHarness(t, true)

	for _, path := range []string{
		"/api/overview", "/api/routes", "/api/versions", "/api/players",
		"/api/recent", "/api/series", "/api/hosts", "/api/config",
	} {
		res := h.do(http.MethodGet, path, "")
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s = %d without a session, want 401", path, res.StatusCode)
		}
	}
}

func TestLoginFlow(t *testing.T) {
	h := newHarness(t, true)

	res := h.login("wrong password")
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401", res.StatusCode)
	}
	if h.cookie != nil {
		t.Error("a session cookie was issued for a failed login")
	}

	res = h.login(testPassword)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("correct password = %d, want 200", res.StatusCode)
	}
	if h.cookie == nil {
		t.Fatal("no session cookie was issued")
	}
	if !h.cookie.HttpOnly {
		t.Error("the session cookie is readable from JavaScript")
	}
	if h.cookie.SameSite != http.SameSiteStrictMode {
		t.Error("the session cookie is not SameSite=Strict")
	}

	res = h.do(http.MethodGet, "/api/overview", "")
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("overview after login = %d, want 200", res.StatusCode)
	}

	res = h.do(http.MethodPost, "/api/logout", "{}")
	res.Body.Close()

	res = h.do(http.MethodGet, "/api/overview", "")
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("overview after logout = %d, want 401", res.StatusCode)
	}
}

func TestLoginRefusedUntilAPasswordIsSet(t *testing.T) {
	// Without a configured hash the panel must refuse everyone rather than
	// falling back to something guessable.
	h := newHarness(t, false)

	res := h.login("anything")
	body := bodyOf(t, res)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("login = %d, want 503", res.StatusCode)
	}
	if !strings.Contains(body, "admin passwd") {
		t.Errorf("body = %s, want it to name the command that fixes this", body)
	}

	var session struct {
		Configured bool `json:"configured"`
	}
	decode(t, h.do(http.MethodGet, "/api/session", ""), &session)
	if session.Configured {
		t.Error("the panel reported itself configured with no password set")
	}
}

func TestWritesRequireTheCSRFHeader(t *testing.T) {
	h := newHarness(t, true)
	h.login(testPassword)

	held := h.csrf
	h.csrf = "" // a cross-site page holds the cookie but cannot set the header
	res := h.do(http.MethodPut, "/api/config", `{"yaml":`+quote(testConfig)+`}`)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("PUT without the CSRF header = %d, want 403", res.StatusCode)
	}

	h.csrf = "not-the-right-token"
	res = h.do(http.MethodPut, "/api/config", `{"yaml":`+quote(testConfig)+`}`)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("PUT with a wrong CSRF token = %d, want 403", res.StatusCode)
	}

	h.csrf = held
	res = h.do(http.MethodPut, "/api/config", `{"yaml":`+quote(testConfig)+`}`)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("PUT with the right token = %d, want 200", res.StatusCode)
	}
}

func TestSaveConfigValidatesBeforeWriting(t *testing.T) {
	h := newHarness(t, true)
	h.login(testPassword)

	original, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}

	res := h.do(http.MethodPut, "/api/config", `{"yaml":"routes: [{name: broken}]"}`)
	body := bodyOf(t, res)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid config = %d, want 400", res.StatusCode)
	}
	if !strings.Contains(body, "listen") {
		t.Errorf("error = %s, want it to name the offending field", body)
	}

	// A document that would not start the proxy must never reach disk.
	current, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	if string(current) != string(original) {
		t.Error("an invalid document was written to the config file")
	}
	if h.reloaded != 0 {
		t.Error("a reload was triggered for an invalid document")
	}
}

func TestSaveConfigWritesAndReloads(t *testing.T) {
	h := newHarness(t, true)
	h.login(testPassword)

	edited := strings.Replace(testConfig, "name: java", "name: java # edited", 1)
	res := h.do(http.MethodPut, "/api/config", `{"yaml":`+quote(edited)+`}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("save = %d: %s", res.StatusCode, bodyOf(t, res))
	}
	res.Body.Close()

	saved, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatal(err)
	}
	if string(saved) != edited {
		t.Error("the saved file does not match what was submitted")
	}
	if h.reloaded != 1 {
		t.Errorf("reload called %d times, want 1", h.reloaded)
	}

	// The comment must survive, since the starter config is mostly comments.
	if !strings.Contains(string(saved), "# edited") {
		t.Error("saving stripped a comment")
	}
}

func TestSaveConfigPreservesFilePermissions(t *testing.T) {
	// The file holds the panel's password hash; a save must not widen it.
	h := newHarness(t, true)
	h.login(testPassword)

	before, err := os.Stat(h.path)
	if err != nil {
		t.Fatal(err)
	}

	res := h.do(http.MethodPut, "/api/config", `{"yaml":`+quote(testConfig)+`}`)
	res.Body.Close()

	after, err := os.Stat(h.path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != before.Mode().Perm() {
		t.Errorf("permissions changed from %v to %v", before.Mode().Perm(), after.Mode().Perm())
	}
}

func TestSetAuthAppliesANewPassword(t *testing.T) {
	h := newHarness(t, true)

	newHash, err := HashPassword("a different password")
	if err != nil {
		t.Fatal(err)
	}
	h.panel.SetAuth(config.Panel{AdminUser: "admin", AdminHash: newHash})

	res := h.login(testPassword)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("old password = %d, want 401 after a rotation", res.StatusCode)
	}

	res = h.login("a different password")
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("new password = %d, want 200", res.StatusCode)
	}
}

func TestMetricsIsServedWithoutASession(t *testing.T) {
	// A scraper cannot hold a session cookie. The exposition carries counters
	// only, and the panel binds loopback by default.
	h := newHarness(t, true)

	res := h.do(http.MethodGet, "/metrics", "")
	body := bodyOf(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("metrics = %d, want 200", res.StatusCode)
	}
	for _, want := range []string{
		"# TYPE elixirguard_connections_open gauge",
		"# TYPE elixirguard_drops_total counter",
		`elixirguard_backend_up{route="java"}`,
		"elixirguard_players_online",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output is missing %q", want)
		}
	}
}

func TestMetricsEscapesLabelValues(t *testing.T) {
	// Route names are operator-chosen, so a quote in one must not break the
	// exposition format for every other line.
	if got := escapeLabel(`a"b\c`); got != `a\"b\\c` {
		t.Errorf("escapeLabel = %q, want %q", got, `a\"b\\c`)
	}
}

func TestStaticAssetsAreServed(t *testing.T) {
	h := newHarness(t, true)

	for _, path := range []string{"/", "/app.css", "/app.js"} {
		res := h.do(http.MethodGet, path, "")
		body := bodyOf(t, res)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s = %d, want 200", path, res.StatusCode)
		}
		if len(body) == 0 {
			t.Errorf("%s served an empty body", path)
		}
	}

	// A client-side route must fall through to the app shell so a refresh
	// does not 404.
	res := h.do(http.MethodGet, "/versions", "")
	body := bodyOf(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "<title>ElixirGuard</title>") {
		t.Errorf("deep link = %d, want the app shell", res.StatusCode)
	}

	// An unknown API path must be an error, not the shell: returning HTML to a
	// fetch() would surface as a confusing parse failure.
	res = h.do(http.MethodGet, "/api/nonexistent", "")
	body = bodyOf(t, res)
	if res.StatusCode != http.StatusNotFound || strings.Contains(body, "<html") {
		t.Errorf("unknown api path = %d %s, want a 404 JSON error", res.StatusCode, body)
	}
}

func TestSessionsExpire(t *testing.T) {
	s := newSessions(30 * time.Millisecond)

	token, err := s.issue()
	if err != nil {
		t.Fatal(err)
	}
	if !s.check(token) {
		t.Fatal("a fresh token was rejected")
	}

	time.Sleep(60 * time.Millisecond)
	if s.check(token) {
		t.Error("an expired token was accepted")
	}

	// Expired entries must not accumulate.
	if _, err := s.issue(); err != nil {
		t.Fatal(err)
	}
	if n := s.count(); n != 1 {
		t.Errorf("%d sessions held, want 1 after the sweep", n)
	}
}

func TestSessionRevoke(t *testing.T) {
	s := newSessions(time.Hour)

	token, _ := s.issue()
	s.revoke(token)
	if s.check(token) {
		t.Error("a revoked token was accepted")
	}
	if s.check("") {
		t.Error("an empty token was accepted")
	}
}
