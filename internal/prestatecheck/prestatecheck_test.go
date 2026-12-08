package prestatecheck

import (
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// Every container shape a handler's Data uses is walked, map keys included;
// valid UTF-8, multi-byte and U+FFFD included, passes; a byte slice (which
// JSON keeps as base64) passes; the path names the key, never the bytes.
//
// @spec engine-transaction
// @ac AC-54
func TestDataFindsTextThatIsNotUTF8InEveryShape(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-54")
	const bad = "caf\xe0"
	type record struct {
		Path  string
		inner string
	}
	cases := []struct {
		name string
		data map[string]interface{}
		path string // empty: valid
	}{
		{"nil", nil, ""},
		{"valid multi-byte", map[string]interface{}{"content": "café ✓ 日本 \U0001F600 �", "n": 3, "ok": true}, ""},
		{"byte slice", map[string]interface{}{"raw": []byte(bad)}, ""},
		{"unexported struct field", map[string]interface{}{"r": record{Path: "ok", inner: bad}}, ""},
		{"string", map[string]interface{}{"content": bad}, "content"},
		{"string slice", map[string]interface{}{"added_rules": []string{"ok", bad}}, "added_rules[1]"},
		{"map of string", map[string]interface{}{"m": map[string]string{"k": bad}}, "m.k"},
		{"nested map", map[string]interface{}{"files_content": map[string]interface{}{"/etc/pam.d/su": bad}}, `files_content["/etc/pam.d/su"]`},
		{"list of maps", map[string]interface{}{"files": []interface{}{map[string]interface{}{"path": "ok"}, map[string]interface{}{"path": bad}}}, "files[1].path"},
		{"pointer to struct", map[string]interface{}{"r": &record{Path: bad}}, "r.Path"},
		{"top-level key", map[string]interface{}{bad: "ok"}, "[<key not valid UTF-8>]"},
		{"nested key", map[string]interface{}{"files_content": map[string]interface{}{"/etc/" + bad: "ok"}}, "files_content[<key not valid UTF-8>]"},
		{"first in key order", map[string]interface{}{"z": bad, "a": bad}, "a"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path, deep, found := Data(c.data)
			if found != (c.path != "") || path != c.path || deep {
				t.Fatalf("Data = (%q, deep=%v, %v), want (%q, %v)", path, deep, found, c.path, c.path != "")
			}
			err := PreStates([]api.PreState{{StepIndex: 2, Mechanism: "m", Data: map[string]interface{}{"ok": "x"}}, {StepIndex: 3, Mechanism: "file_content", Data: c.data}})
			if c.path == "" {
				if err != nil {
					t.Fatalf("valid data refused: %v", err)
				}
				return
			}
			var refusal *NotUTF8Error
			if !errors.As(err, &refusal) || !errors.Is(err, ErrNotUTF8) || refusal.StepIndex != 3 || refusal.Mechanism != "file_content" || refusal.Path != c.path {
				t.Fatalf("refusal = %#v (%v)", refusal, err)
			}
			if strings.Contains(err.Error(), "\xe0") {
				t.Fatalf("refusal carries the bytes: %q", err)
			}
		})
	}
}

// A value nested past the bound is refused rather than walked without end.
//
// @spec engine-transaction
// @ac AC-54
func TestDataStopsAtTheDepthBound(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-54")
	root := map[string]interface{}{}
	cur := root
	for i := 0; i < maxDepth+5; i++ {
		next := map[string]interface{}{}
		cur["n"] = next
		cur = next
	}
	if _, deep, found := Data(root); !found || !deep {
		t.Fatalf("deep value not refused: deep=%v found=%v", deep, found)
	}
	cyclic := map[string]interface{}{}
	cyclic["self"] = cyclic
	if _, deep, found := Data(cyclic); !found || !deep {
		t.Fatalf("cyclic value not refused: deep=%v found=%v", deep, found)
	}
}
