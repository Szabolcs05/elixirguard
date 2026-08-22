package panel

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Szabolcs05/elixirguard/internal/config"
)

// commentedConfig carries the kind of notes a real file accumulates. The point
// of editing through PATCH rather than rewriting the document is that these
// survive, so the test data has to contain some.
const commentedConfig = `# my server
panel:
  enabled: true
  listen: "127.0.0.1:0"       # tunnel only
  admin_user: admin
  admin_hash: ""

routes:
  # the survival server
  - name: java
    listen: "127.0.0.1:25599"
    proto: tcp
    backend: "127.0.0.1:25600"
    status:
      mode: cache
      offline:
        motd: "§cOffline"
    limits:
      max_conns_per_ip: 16    # a ping and a join each take a slot
`

func newCommentedHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, true)
	if err := os.WriteFile(h.path, []byte(commentedConfig), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return h
}

// TestConfigGetIncludesParsedForm covers what the settings form renders from.
func TestConfigGetIncludesParsedForm(t *testing.T) {
	h := newCommentedHarness(t)
	h.login(testPassword)

	res := h.do(http.MethodGet, "/api/config", "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/config = %d", res.StatusCode)
	}
	var got struct {
		Path   string         `json:"path"`
		YAML   string         `json:"yaml"`
		Config *config.Config `json:"config"`
	}
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	res.Body.Close()

	if got.Config == nil {
		t.Fatal("no parsed configuration was returned; the form has nothing to render")
	}
	if len(got.Config.Routes) != 1 || got.Config.Routes[0].Name != "java" {
		t.Fatalf("routes = %+v", got.Config.Routes)
	}
	if got.Config.Routes[0].Status.Offline.MOTD != "§cOffline" {
		t.Errorf("offline motd did not survive the round trip")
	}
	// Durations must arrive in the spelling a person would type.
	if b, _ := json.Marshal(got.Config.ShutdownGrace); string(b) != `"5s"` {
		t.Errorf("shutdown_grace marshalled as %s, want \"5s\"", b)
	}
}

// TestConfigGetNeverLeaksTheAdminHash is the one thing in this file that is a
// security property rather than a convenience.
func TestConfigGetNeverLeaksTheAdminHash(t *testing.T) {
	h := newHarness(t, true)
	h.login(testPassword)

	// Put a recognisable hash in the file the panel serves.
	doc := strings.Replace(testConfig, `admin_hash: ""`,
		`admin_hash: "$argon2id$v=19$m=65536,t=3,p=4$SECRETSALT$SECRETHASH"`, 1)
	if err := os.WriteFile(h.path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	res := h.do(http.MethodGet, "/api/config", "")
	var got map[string]any
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	res.Body.Close()

	// The raw YAML legitimately contains it — that field is the file itself,
	// and it is what the raw editor edits. The parsed object must not.
	parsed, err := json.Marshal(got["config"])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(parsed), "SECRETHASH") {
		t.Error("the administrator's password hash was served in the parsed configuration")
	}
}

func TestConfigPatchEditsOneFieldAndKeepsComments(t *testing.T) {
	h := newCommentedHarness(t)
	h.login(testPassword)

	body := `{"edits":[{"path":["routes","0","status","offline","kick"],"value":"§cBack in ten minutes."}]}`
	res := h.do(http.MethodPatch, "/api/config", body)
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusAccepted {
		t.Fatalf("PATCH = %d", res.StatusCode)
	}
	res.Body.Close()

	saved, err := os.ReadFile(h.path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	got := string(saved)

	for _, want := range []string{"# my server", "# the survival server", "# tunnel only",
		"# a ping and a join each take a slot"} {
		if !strings.Contains(got, want) {
			t.Errorf("comment %q was lost by a panel edit", want)
		}
	}

	cfg, err := config.Parse(saved)
	if err != nil {
		t.Fatalf("the saved file no longer parses: %v\n%s", err, got)
	}
	if k := cfg.Routes[0].Status.Offline.Kick; k != "§cBack in ten minutes." {
		t.Errorf("kick = %q, want the value that was sent", k)
	}
	if h.reloaded == 0 {
		t.Error("the change was written but never applied")
	}
}

// TestConfigPatchRejectsWhatWouldNotStart guards the ordering: an edit that
// produces an invalid document must not reach disk.
func TestConfigPatchRejectsWhatWouldNotStart(t *testing.T) {
	h := newCommentedHarness(t)
	h.login(testPassword)
	before, _ := os.ReadFile(h.path)

	body := `{"edits":[{"path":["routes","0","proto"],"value":"carrier-pigeon"}]}`
	res := h.do(http.MethodPatch, "/api/config", body)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH with an invalid value = %d, want 400", res.StatusCode)
	}
	res.Body.Close()

	after, _ := os.ReadFile(h.path)
	if string(before) != string(after) {
		t.Error("a rejected edit still modified the file on disk")
	}
}

func TestConfigPatchRequiresAuthentication(t *testing.T) {
	h := newCommentedHarness(t)
	// Deliberately not logged in.
	body := `{"edits":[{"path":["routes","0","status","offline","kick"],"value":"anything"}]}`
	res := h.do(http.MethodPatch, "/api/config", body)
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated PATCH = %d, want 401", res.StatusCode)
	}
	res.Body.Close()
}
