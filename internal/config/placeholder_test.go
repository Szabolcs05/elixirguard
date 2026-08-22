package config

import (
	"strings"
	"testing"
)

func TestPlaceholderBackendIsRejected(t *testing.T) {
	// A forgotten placeholder is syntactically valid host:port, so without an
	// explicit check it passes validation and then fails to resolve at
	// runtime — long after anyone is still watching the logs.
	doc := "routes:\n  - name: bedrock\n    listen: \"0.0.0.0:19132\"\n    proto: udp\n" +
		"    raknet: true\n    backend: \"BACKEND_IP:19132\"\n"

	_, err := Parse([]byte(doc))
	if err == nil {
		t.Fatal("a leftover BACKEND_IP placeholder was accepted")
	}
	if !strings.Contains(err.Error(), "placeholder") {
		t.Errorf("error %q does not explain that it is a placeholder", err)
	}
	// The fix is not obvious to someone who only runs Java, so say it.
	if !strings.Contains(err.Error(), "delete this route") {
		t.Errorf("error %q does not offer the delete-the-route option", err)
	}
}

func TestStarterConfigNeedsEditingBeforeItValidates(t *testing.T) {
	// The template as shipped must not validate: it is not a runnable config
	// until someone supplies an address.
	if _, err := Parse([]byte(Example)); err == nil {
		t.Error("the unedited starter config validated; the placeholders should stop it")
	}
	// With an address supplied it must validate.
	if _, err := Parse([]byte(ExampleFor("10.0.0.5"))); err != nil {
		t.Errorf("the starter config with a backend filled in failed to validate: %v", err)
	}
}
