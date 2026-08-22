// Package panel serves ElixirGuard's built-in dashboard.
//
// The panel is deliberately small: one administrator, a session cookie, and a
// handful of JSON endpoints feeding an embedded single-page app. It has no TLS
// of its own, which is why it binds loopback by default and the installer
// prints an SSH tunnel command rather than telling anyone to expose it.
package panel

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"golang.org/x/crypto/argon2"
)

// Argon2id parameters.
//
// These follow the OWASP recommendation for interactive logins: 64 MiB of
// memory, three passes, four lanes. The memory cost is what makes a stolen
// hash expensive to attack on a GPU, and it is affordable here because the
// panel authenticates a single administrator, not a stream of users.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16
)

// ErrBadCredentials is returned for any failed login, whatever the cause.
// Distinguishing an unknown user from a wrong password would tell an attacker
// which half to keep guessing.
var ErrBadCredentials = errors.New("panel: invalid username or password")

// HashPassword derives a PHC-formatted argon2id hash.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks a password against a PHC-formatted argon2id hash.
func VerifyPassword(password, encoded string) error {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return ErrBadCredentials
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return ErrBadCredentials
	}

	var memory uint32
	var time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return ErrBadCredentials
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return ErrBadCredentials
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return ErrBadCredentials
	}

	got := argon2.IDKey([]byte(password), salt, time, memory, threads, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrBadCredentials
	}
	return nil
}

// sessionTokenLen is the number of random bytes in a session token. 256 bits
// puts guessing far out of reach without needing any rate limit of its own.
const sessionTokenLen = 32

// sessions holds the tokens currently signed in.
//
// It lives in memory only: a restart signs the administrator out, which for a
// single-admin dashboard is a feature rather than a limitation.
type sessions struct {
	ttl time.Duration

	mu    sync.Mutex
	valid map[string]time.Time
}

func newSessions(ttl time.Duration) *sessions {
	return &sessions{ttl: ttl, valid: map[string]time.Time{}}
}

// issue mints a new session token.
func (s *sessions) issue() (string, error) {
	raw := make([]byte, sessionTokenLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(time.Now())
	s.valid[token] = time.Now().Add(s.ttl)
	return token, nil
}

// check reports whether a token is currently valid.
func (s *sessions) check(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	expiry, ok := s.valid[token]
	if !ok {
		return false
	}
	if time.Now().After(expiry) {
		delete(s.valid, token)
		return false
	}
	return true
}

// revoke signs a token out.
func (s *sessions) revoke(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.valid, token)
}

// expireLocked drops tokens that have timed out. Sweeping on issue keeps the
// map bounded without a goroutine, since tokens are only ever minted by a
// successful login.
func (s *sessions) expireLocked(now time.Time) {
	for token, expiry := range s.valid {
		if now.After(expiry) {
			delete(s.valid, token)
		}
	}
}

// count reports how many sessions are live, for tests.
func (s *sessions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.valid)
}

// SetAuth swaps the panel's credentials after a config reload.
//
// Existing sessions are deliberately left alone: changing the password is
// usually a routine rotation, and signing the administrator out of the tab
// they are working in would be a surprise. Use "admin passwd" followed by a
// restart if the intent is to revoke access.
func (s *Server) SetAuth(cfg config.Panel) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	s.cfg.AdminUser = cfg.AdminUser
	s.cfg.AdminHash = cfg.AdminHash
}
