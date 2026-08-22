package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Szabolcs05/elixirguard/internal/config"
	"github.com/Szabolcs05/elixirguard/internal/panel"
)

// TestReplaceAdminHashSurvivesDollarSigns is the test that was missing when
// "admin passwd" shipped broken.
//
// An argon2id hash is almost entirely $-delimited. regexp.ReplaceAll scans its
// replacement for $-expansions, so every segment of the hash was read as a
// reference to a capture group that did not exist and expanded to nothing —
// writing a mangled value that then refused every password. Nothing caught it
// because the panel's own tests set the hash in Go and never went through the
// file-writing path.
func TestReplaceAdminHashSurvivesDollarSigns(t *testing.T) {
	const password = "correct horse battery staple"

	hash, err := panel.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("hash %q does not look like argon2id", hash)
	}

	path := filepath.Join(t.TempDir(), "config.yml")
	original := config.ExampleFor("10.0.0.5")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := replaceAdminHash(path, hash); err != nil {
		t.Fatalf("replaceAdminHash: %v", err)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// The hash must survive byte for byte.
	if !strings.Contains(string(body), hash) {
		t.Errorf("the hash was altered on the way to disk.\n wrote: %s\n found: %s",
			hash, findAdminHashLine(string(body)))
	}

	// And the written file must still load and still verify the password —
	// which is the property that actually failed in production.
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("the rewritten config no longer parses: %v", err)
	}
	if cfg.Panel.AdminHash != hash {
		t.Errorf("loaded hash = %q, want %q", cfg.Panel.AdminHash, hash)
	}
	if err := panel.VerifyPassword(password, cfg.Panel.AdminHash); err != nil {
		t.Errorf("the password no longer verifies against the written hash: %v", err)
	}
}

func TestReplaceAdminHashPreservesComments(t *testing.T) {
	// The file is edited textually precisely so the starter config's comments
	// survive; a YAML round trip would strip them.
	hash, err := panel.HashPassword("another password")
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(config.ExampleFor("10.0.0.5")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceAdminHash(path, hash); err != nil {
		t.Fatal(err)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, comment := range []string{
		"# ElixirGuard configuration",
		"proxies.proxy-protocol: true",
		"Simple Voice Chat",
	} {
		if !strings.Contains(string(body), comment) {
			t.Errorf("rewriting the hash stripped %q from the file", comment)
		}
	}
	// The indentation of the replaced line must match the panel block.
	if !strings.Contains(string(body), "\n  admin_hash: \"") {
		t.Errorf("admin_hash lost its indentation:\n%s", findAdminHashLine(string(body)))
	}
}

func TestReplaceAdminHashReportsAMissingSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("panel:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := replaceAdminHash(path, "$argon2id$fake")
	if err == nil {
		t.Fatal("expected an error when there is no admin_hash line to replace")
	}
	if !strings.Contains(err.Error(), "admin_hash") {
		t.Errorf("error %q does not say what is missing", err)
	}
}

func findAdminHashLine(body string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, "admin_hash") {
			return line
		}
	}
	return "(no admin_hash line)"
}
