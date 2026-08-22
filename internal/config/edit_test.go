package config

import (
	"strings"
	"testing"
)

// editDoc mirrors the shape of a real configuration: comments above fields,
// trailing comments beside them, blank lines between sections, a list, and a
// route whose offline block is missing its kick message.
const editDoc = `# ElixirGuard configuration
panel:
  enabled: true
  listen: "127.0.0.1:8080"   # loopback on purpose

log:
  level: info               # debug, info, warn, error

routes:
  # ---- Java Edition ----
  - name: java
    enabled: true
    listen: "0.0.0.0:25565"
    proto: tcp
    backend: "10.0.0.5:25565"
    hostnames:
      - play.example.com
      - "*.example.com"
    status:
      mode: cache
      offline:
        motd: "§cServer is currently offline"
    limits:
      max_conns_per_ip: 16   # a ping and a join each take a slot

  - name: bedrock
    enabled: false
    listen: "0.0.0.0:19132"
    proto: udp
    backend: "10.0.0.5:19132"
`

func TestApplyEditsKeepsCommentsAndUntouchedLines(t *testing.T) {
	out, err := ApplyEdits([]byte(editDoc), []Edit{
		{Path: []string{"routes", "0", "status", "offline", "motd"}, Value: "§eBack soon"},
	})
	if err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	got := string(out)

	// The point of the whole design: an operator's own notes survive an edit
	// made from the panel. A decode/re-encode round trip deletes all of these.
	for _, want := range []string{
		"# ElixirGuard configuration",
		"# ---- Java Edition ----",
		"# loopback on purpose",
		"# debug, info, warn, error",
		"# a ping and a join each take a slot",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("comment %q was lost", want)
		}
	}

	// Asserted through the parser rather than as literal text: quoting is the
	// marshaller's business, and only the value that comes back out matters.
	cfg, err := Parse(out)
	if err != nil {
		t.Fatalf("the edited document no longer parses: %v\n%s", err, got)
	}
	if v := cfg.Routes[0].Status.Offline.MOTD; v != "§eBack soon" {
		t.Errorf("motd = %q, want the value that was set", v)
	}
	if strings.Contains(got, "Server is currently offline") {
		t.Error("the old value is still present")
	}

	// Only one line may differ.
	if n := changedLines(editDoc, got); n != 1 {
		t.Errorf("%d lines changed, want 1 — the edit was not surgical", n)
	}
}

func TestApplyEditsKeepsTrailingComment(t *testing.T) {
	out, err := ApplyEdits([]byte(editDoc), []Edit{
		{Path: []string{"routes", "0", "limits", "max_conns_per_ip"}, Value: 32},
	})
	if err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	got := string(out)

	if !strings.Contains(got, "max_conns_per_ip: 32   # a ping and a join each take a slot") {
		line := findLine(got, "max_conns_per_ip")
		t.Errorf("the value changed but its trailing comment did not survive: %q", line)
	}
}

// TestApplyEditsAddsAMissingField covers the case the panel hits constantly:
// a route whose offline block never had a kick message, because the starter
// config only sets one on some routes.
func TestApplyEditsAddsAMissingField(t *testing.T) {
	out, err := ApplyEdits([]byte(editDoc), []Edit{
		{Path: []string{"routes", "0", "status", "offline", "kick"}, Value: "§cWe are down, back shortly."},
	})
	if err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	got := string(out)

	cfg, err := Parse(out)
	if err != nil {
		t.Fatalf("the edited document no longer parses: %v\n%s", err, got)
	}
	if k := cfg.Routes[0].Status.Offline.Kick; k != "§cWe are down, back shortly." {
		t.Errorf("kick = %q, want the value that was set", k)
	}
	// It must land inside the offline block, not in the one after it.
	if cfg.Routes[0].Status.Offline.MOTD != "§cServer is currently offline" {
		t.Error("adding the kick message disturbed the motd beside it")
	}
	if cfg.Routes[1].Name != "bedrock" {
		t.Error("the following route was damaged")
	}
}

func TestApplyEditsRewritesAList(t *testing.T) {
	out, err := ApplyEdits([]byte(editDoc), []Edit{
		{Path: []string{"routes", "0", "hostnames"}, Value: []any{"mc.example.net", "*.example.net"}},
	})
	if err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}

	cfg, err := Parse(out)
	if err != nil {
		t.Fatalf("the edited document no longer parses: %v\n%s", err, string(out))
	}
	want := []string{"mc.example.net", "*.example.net"}
	got := cfg.Routes[0].Hostnames
	if len(got) != len(want) {
		t.Fatalf("hostnames = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("hostnames = %v, want %v", got, want)
		}
	}
	if strings.Contains(string(out), "play.example.com") {
		t.Error("the old list entries are still present")
	}
}

// TestApplyEditsQuotesWhatNeedsIt guards the class of bug where a value that
// happens to look like something else changes type on the way in.
func TestApplyEditsQuotesWhatNeedsIt(t *testing.T) {
	cases := []struct {
		name  string
		value any
		want  string
	}{
		{"a numeric string stays a string", "25565", `"25565"`},
		{"a value with a colon is quoted", "host: 1", `'host: 1'`},
		{"a value with a hash is quoted", "#ffffff", `'#ffffff'`},
		{"yes stays a string", "yes", `"yes"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := ApplyEdits([]byte(editDoc), []Edit{
				{Path: []string{"routes", "0", "status", "offline", "motd"}, Value: tc.value},
			})
			if err != nil {
				t.Fatalf("ApplyEdits: %v", err)
			}
			cfg, err := Parse(out)
			if err != nil {
				t.Fatalf("the edited document no longer parses: %v\n%s", err, string(out))
			}
			if got := cfg.Routes[0].Status.Offline.MOTD; got != tc.value {
				t.Errorf("round-tripped to %q, want %q\nline: %s",
					got, tc.value, findLine(string(out), "motd:"))
			}
		})
	}
}

func TestApplyEditsRejectsMultiLineValues(t *testing.T) {
	_, err := ApplyEdits([]byte(editDoc), []Edit{
		{Path: []string{"routes", "0", "status", "offline", "motd"}, Value: "line one\nline two"},
	})
	if err == nil {
		t.Fatal("a multi-line value was accepted; it would break the surrounding document")
	}
}

// TestApplyEditsOnTheShippedExample is the case that actually matters: the
// document the panel will be editing is the one "config init" writes.
func TestApplyEditsOnTheShippedExample(t *testing.T) {
	doc := ExampleFor("10.0.0.5")
	commentsBefore := strings.Count(doc, "#")

	out, err := ApplyEdits([]byte(doc), []Edit{
		{Path: []string{"routes", "0", "status", "offline", "kick"}, Value: "§cMaintenance — back in ten minutes."},
		{Path: []string{"routes", "0", "limits", "max_conns_per_ip"}, Value: 24},
		{Path: []string{"routes", "1", "enabled"}, Value: true},
		{Path: []string{"shutdown_grace"}, Value: "8s"},
	})
	if err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}

	cfg, err := Parse(out)
	if err != nil {
		t.Fatalf("the edited example no longer parses: %v\n%s", err, string(out))
	}
	if got := cfg.Routes[0].Status.Offline.Kick; got != "§cMaintenance — back in ten minutes." {
		t.Errorf("kick = %q", got)
	}
	if got := cfg.Routes[0].Limits.MaxConnsPerIP; got != 24 {
		t.Errorf("max_conns_per_ip = %d, want 24", got)
	}
	if !cfg.Routes[1].On() {
		t.Error("the bedrock route was not enabled")
	}
	if got := cfg.ShutdownGrace.D().String(); got != "8s" {
		t.Errorf("shutdown_grace = %s, want 8s", got)
	}
	if after := strings.Count(string(out), "#"); after != commentsBefore {
		t.Errorf("comment count went from %d to %d; the starter config's guidance is its main value",
			commentsBefore, after)
	}
}

func changedLines(before, after string) int {
	b := strings.Split(before, "\n")
	a := strings.Split(after, "\n")
	n := 0
	for i := 0; i < len(b) || i < len(a); i++ {
		var x, y string
		if i < len(b) {
			x = b[i]
		}
		if i < len(a) {
			y = a[i]
		}
		if x != y {
			n++
		}
	}
	return n
}

func findLine(doc, needle string) string {
	for _, l := range strings.Split(doc, "\n") {
		if strings.Contains(l, needle) {
			return l
		}
	}
	return ""
}
