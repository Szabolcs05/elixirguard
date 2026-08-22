package proxy

import (
	"encoding/json"
	"fmt"
)

// decodeMember pulls one member out of a JSON object into v, so a test can
// assert on a nested field without modelling the whole document.
func decodeMember(body, name string, v any) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &members); err != nil {
		return err
	}
	raw, ok := members[name]
	if !ok {
		return fmt.Errorf("no member %q in %s", name, body)
	}
	return json.Unmarshal(raw, v)
}
