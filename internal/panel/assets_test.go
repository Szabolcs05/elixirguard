package panel

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// TestHiddenAttributeIsNotOutrankedByCSS guards a bug that every other test in
// this package was blind to.
//
// The hidden attribute is only a user-agent stylesheet rule, so any display
// declaration in app.css outranks it. `.login` sets `display: grid`, which left
// the sign-in card rendered on top of the dashboard after a successful login —
// with 100vh of its own pushing the whole page down. Nothing caught it because
// the Go tests assert on served bytes and never lay the page out.
//
// The fix is a single `[hidden] { display: none !important }` rule. This test
// exists so removing it fails loudly rather than silently breaking every panel
// that toggles with the attribute.
func TestHiddenAttributeIsNotOutrankedByCSS(t *testing.T) {
	css := readAsset(t, "app.css")

	rule := regexp.MustCompile(`\[hidden\]\s*{[^}]*display:\s*none\s*!important`)
	if !rule.MatchString(css) {
		t.Error("app.css is missing the [hidden] { display: none !important } rule; " +
			"without it any display declaration overrides the hidden attribute and " +
			"panels toggled with it stay on screen")
	}
}

// TestEveryToggledPanelExists checks that each id the script hides or shows is
// actually present in the markup, so a rename cannot leave a dead toggle.
func TestEveryToggledPanelExists(t *testing.T) {
	html := readAsset(t, "index.html")

	for _, id := range []string{"login", "app", "login-error", "sampling-note",
		"view-overview", "view-routes", "view-history", "view-versions",
		"view-players", "view-connections", "view-config"} {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("index.html has no element with id %q, but the script toggles it", id)
		}
	}
}

func readAsset(t *testing.T, name string) string {
	t.Helper()

	b, err := fs.ReadFile(assets(), name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}
