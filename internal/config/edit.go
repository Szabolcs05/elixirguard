package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Edit is one field assignment against the configuration document.
//
// Path names the field: mapping keys as they appear in the file, with a
// decimal element indexing a sequence. Setting the offline kick message on the
// second route is therefore ["routes", "1", "status", "offline", "kick"].
type Edit struct {
	Path  []string `json:"path"`
	Value any      `json:"value"`
}

// String renders a path for an error message.
func (e Edit) String() string { return strings.Join(e.Path, ".") }

// ApplyEdits assigns each edit into the YAML document and returns the result.
//
// The document is patched in place, byte for byte, rather than decoded and
// re-encoded. That is the whole point: this file is written and maintained by
// hand, its comments carry most of what an operator knows about their own
// setup, and a round trip through the struct would silently delete every one
// of them along with the blank lines and the field ordering. So each edit is
// located by line and column and only its value text is replaced.
//
// Edits are applied one at a time, re-parsing between them, because splicing
// text invalidates the positions the parser reported.
func ApplyEdits(doc []byte, edits []Edit) ([]byte, error) {
	for _, e := range edits {
		var err error
		doc, err = applyEdit(doc, e)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e, err)
		}
	}
	return doc, nil
}

func applyEdit(doc []byte, e Edit) ([]byte, error) {
	if len(e.Path) == 0 {
		return nil, errors.New("empty path")
	}

	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil {
		return nil, err
	}
	if len(root.Content) == 0 {
		return nil, errors.New("the document is empty")
	}

	text, err := render(e.Value)
	if err != nil {
		return nil, err
	}

	node, parent, missing := resolve(root.Content[0], e.Path)
	if node != nil {
		return replaceScalar(doc, node, text)
	}
	if parent == nil {
		return nil, errors.New("no such field, and no parent to add it to")
	}
	return insert(doc, parent, missing, text)
}

// resolve walks path as far as the document allows.
//
// It returns the value node when the whole path exists. Otherwise it returns
// the deepest mapping it reached and the path elements still outstanding, so
// the caller can add them.
func resolve(n *yaml.Node, path []string) (node, parent *yaml.Node, missing []string) {
	cur := n
	for i, key := range path {
		next := child(cur, key)
		if next == nil {
			if cur.Kind != yaml.MappingNode {
				return nil, nil, nil
			}
			return nil, cur, path[i:]
		}
		cur = next
	}
	return cur, nil, nil
}

// child returns the value under key, or the indexed element of a sequence.
func child(n *yaml.Node, key string) *yaml.Node {
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i+1]
			}
		}
	case yaml.SequenceNode:
		i, err := strconv.Atoi(key)
		if err != nil || i < 0 || i >= len(n.Content) {
			return nil
		}
		return n.Content[i]
	}
	return nil
}

// replaceScalar swaps a value's text, leaving its line's key, indentation and
// any trailing comment exactly as they were.
func replaceScalar(doc []byte, node *yaml.Node, text string) ([]byte, error) {
	if node.Kind != yaml.ScalarNode && node.Kind != yaml.SequenceNode {
		return nil, errors.New("only scalar and list fields can be edited")
	}

	lines := strings.Split(string(doc), "\n")
	idx := node.Line - 1
	if idx < 0 || idx >= len(lines) {
		return nil, errors.New("the value is not where the parser said it was")
	}

	// A block sequence lives on the lines after its key, so there is no value
	// text on the key's own line to replace. Rewriting those to a flow list
	// keeps the edit to a single line and stays valid YAML.
	if node.Kind == yaml.SequenceNode && node.Style != yaml.FlowStyle && len(node.Content) > 0 {
		return replaceBlockSequence(lines, node, text)
	}

	line := lines[idx]
	start := node.Column - 1
	if start < 0 || start > len(line) {
		return nil, errors.New("the value is not where the parser said it was")
	}

	end, err := scalarEnd(line, start)
	if err != nil {
		return nil, err
	}
	lines[idx] = line[:start] + text + line[end:]
	return []byte(strings.Join(lines, "\n")), nil
}

// replaceBlockSequence collapses a "- item" block onto its key's line.
func replaceBlockSequence(lines []string, node *yaml.Node, text string) ([]byte, error) {
	first := node.Line - 1
	last := first
	for _, item := range node.Content {
		if item.Line-1 > last {
			last = item.Line - 1
		}
	}
	if last >= len(lines) {
		return nil, errors.New("the list runs past the end of the file")
	}

	// The key sits on the line above the first item; keep everything up to and
	// including its colon, then put the flow list there.
	keyLine := first - 1
	if keyLine < 0 {
		return nil, errors.New("a list with no key above it cannot be edited")
	}
	colon := strings.Index(lines[keyLine], ":")
	if colon < 0 {
		return nil, errors.New("a list with no key above it cannot be edited")
	}

	out := append([]string{}, lines[:keyLine]...)
	out = append(out, lines[keyLine][:colon+1]+" "+text)
	out = append(out, lines[last+1:]...)
	return []byte(strings.Join(out, "\n")), nil
}

// scalarEnd finds where the value starting at start ends, stopping before a
// trailing comment so that an operator's note survives the edit.
func scalarEnd(line string, start int) (int, error) {
	rest := line[start:]
	if rest == "" {
		return start, nil
	}

	if q := rest[0]; q == '"' || q == '\'' {
		for i := 1; i < len(rest); i++ {
			if rest[i] == '\\' && q == '"' {
				i++
				continue
			}
			if rest[i] == q {
				return start + i + 1, nil
			}
		}
		return 0, errors.New("the quoted value is not closed on its own line")
	}

	end := len(rest)
	// " #" begins a comment; a bare "#" inside a plain scalar does not.
	if i := strings.Index(rest, " #"); i >= 0 {
		end = i
	}
	for end > 0 && (rest[end-1] == ' ' || rest[end-1] == '\t' || rest[end-1] == '\r') {
		end--
	}
	return start + end, nil
}

// insert adds a field the document does not have yet, nesting whatever
// intermediate mappings the path needs.
func insert(doc []byte, parent *yaml.Node, missing []string, text string) ([]byte, error) {
	if parent.Kind != yaml.MappingNode {
		return nil, errors.New("cannot add a field to something that is not a mapping")
	}
	for _, key := range missing {
		if _, err := strconv.Atoi(key); err == nil {
			return nil, errors.New("cannot add an entry to a list")
		}
	}

	lines := strings.Split(string(doc), "\n")

	indent := parent.Column + 1 // a child sits one level in from its parent's key
	if len(parent.Content) > 0 {
		indent = parent.Content[0].Column - 1
	}

	// Insert after the last line the parent's block occupies, so the new field
	// lands inside it rather than in whatever section follows.
	at := lastLine(parent)
	if at >= len(lines) {
		at = len(lines) - 1
	}

	block := make([]string, 0, len(missing))
	for i, key := range missing {
		pad := strings.Repeat(" ", indent+i*2)
		if i == len(missing)-1 {
			block = append(block, pad+key+": "+text)
		} else {
			block = append(block, pad+key+":")
		}
	}

	out := append([]string{}, lines[:at+1]...)
	out = append(out, block...)
	out = append(out, lines[at+1:]...)
	return []byte(strings.Join(out, "\n")), nil
}

// lastLine reports the final zero-based line a node's subtree occupies.
func lastLine(n *yaml.Node) int {
	last := n.Line - 1
	for _, c := range n.Content {
		if l := lastLine(c); l > last {
			last = l
		}
	}
	return last
}

// render turns a value into single-line YAML text.
//
// Lists are written in flow style so that every edit stays confined to one
// line, which is what lets the rest of the file be left untouched.
func render(v any) (string, error) {
	if list, ok := asList(v); ok {
		parts := make([]string, 0, len(list))
		for _, item := range list {
			s, err := renderScalar(item)
			if err != nil {
				return "", err
			}
			parts = append(parts, s)
		}
		return "[" + strings.Join(parts, ", ") + "]", nil
	}
	return renderScalar(v)
}

func asList(v any) ([]any, bool) {
	switch t := v.(type) {
	case []any:
		return t, true
	case []string:
		out := make([]any, len(t))
		for i, s := range t {
			out[i] = s
		}
		return out, true
	}
	return nil, false
}

func renderScalar(v any) (string, error) {
	if v == nil {
		return "", errors.New("a field cannot be set to nothing")
	}
	// Marshalling one value gives correct quoting for free: a string that
	// looks like a number, or carries a colon or a leading marker, comes back
	// quoted, and anything safe comes back bare.
	b, err := yaml.Marshal(v)
	if err != nil {
		return "", err
	}
	s := strings.TrimRight(string(b), "\n")
	if strings.Contains(s, "\n") {
		return "", errors.New("multi-line values cannot be edited from the panel")
	}
	return s, nil
}
