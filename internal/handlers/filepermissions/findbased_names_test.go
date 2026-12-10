package filepermissions_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
	"github.com/Hanalyx/kensa/internal/store"
)

// refusedReason reports whether Apply refused before any change (a nil
// StepResult and an error wrapping api.ErrRefused) and returns the refusal
// reason with the sentinel's suffix removed.
func refusedReason(res *api.StepResult, err error) (bool, string) {
	if res != nil || !errors.Is(err, api.ErrRefused) {
		return false, ""
	}
	return true, strings.TrimSuffix(err.Error(), ": "+api.ErrRefused.Error())
}

func members(t *testing.T, pre *api.PreState) []string {
	t.Helper()
	raw, _ := pre.Data["files"].([]interface{})
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		m, _ := e.(map[string]interface{})
		p, _ := m["path"].(string)
		out = append(out, p)
	}
	return out
}

// writeFile creates p with mode m, exactly (the umask does not apply).
func writeFile(t *testing.T, p string, m os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte("x"), m); err != nil {
		t.Skipf("cannot create %q: %v", p, err)
	}
	if err := os.Chmod(p, m); err != nil {
		t.Fatal(err)
	}
}

// File names holding unusual bytes, here a newline, the '|' character and a
// trailing newline, are each recorded as exactly one member under the root,
// under the file's own full name, and a full capture, apply and rollback puts
// every file back. Real shell, real find, real stat.
// @spec handler-file-permissions
// @ac AC-17
func TestFindCapture_NamesWithSeparatorsAreOneMember(t *testing.T) {
	t.Run("handler-file-permissions/AC-17", func(t *testing.T) {})
	root := t.TempDir()
	names := []string{"a", "b", "a\n|b\n", "c|d", "e\nf"}
	for _, n := range names {
		writeFile(t, filepath.Join(root, n), 0o644)
	}
	params := api.Params{"find_paths": []interface{}{root}, "find_type": "f", "mode": "go-r"}
	h := filepermissions.New()
	pre, err := h.Capture(context.Background(), local.New(), params)
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	seen := map[string]int{}
	for _, p := range members(t, pre) {
		seen[p]++
	}
	for _, n := range names {
		if p := filepath.Join(root, n); seen[p] != 1 {
			t.Errorf("file %q recorded %d times, want once", p, seen[p])
		}
	}
	if len(seen) != len(names) {
		t.Errorf("recorded %d distinct members, want %d: %q", len(seen), len(names), members(t, pre))
	}
	if res, err := h.Apply(context.Background(), local.New(), params, pre); err != nil || !res.Success {
		t.Fatalf("Apply: %v %+v", err, res)
	}
	if rb, err := h.Rollback(context.Background(), local.New(), pre); err != nil || !rb.Success {
		t.Fatalf("Rollback: %v %+v", err, rb)
	}
	for _, n := range names {
		if fi, err := os.Stat(filepath.Join(root, n)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%q after the round trip: %v, want 0644", n, err)
		}
	}
}

// A member whose name is not valid UTF-8, or whose name holds U+FFFD, is
// refused at capture, before any change, since it cannot be recorded exactly.
// Each case has one such file beside a plain one. Real find, real stat; if the
// capture is not refused, the pre-state goes through the real store and the
// round trip must put every file back exactly.
// @spec handler-file-permissions
// @ac AC-19
func TestFindCapture_NonUTF8NameIsRefused(t *testing.T) {
	t.Run("handler-file-permissions/AC-19", func(t *testing.T) {})
	for _, tc := range []struct{ name, file string }{
		{"not valid UTF-8", "caf\xe9"},
		{"holds U+FFFD", "caf\uFFFD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			named := filepath.Join(root, tc.file)
			plain := filepath.Join(root, "plain")
			writeFile(t, named, 0o666)
			writeFile(t, plain, 0o666)
			check := func(when string) {
				t.Helper()
				for _, p := range []string{named, plain} {
					if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o666 {
						t.Errorf("%s: %q is %v (%v), want 0666", when, p, fi.Mode().Perm(), err)
					}
				}
			}
			params := api.Params{"find_paths": []interface{}{root}, "find_type": "f", "find_args": "-perm /o+w", "mode": "o-w"}
			h := filepermissions.New()
			pre, err := h.Capture(context.Background(), local.New(), params)
			if err != nil {
				if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "is not valid UTF-8 or holds U+FFFD, so it cannot be recorded exactly") {
					t.Fatalf("capture refused for another reason: %v", err)
				}
				check("after the refused capture")
				return
			}
			t.Errorf("capture recorded a name that cannot be recorded exactly: %q", members(t, pre))
			if res, err := h.Apply(context.Background(), local.New(), params, pre); err != nil || !res.Success {
				t.Fatalf("Apply: %v %+v", err, res)
			}
			st, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "kensa.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			id := uuid.New()
			pre.StepIndex = 0
			if err := st.PersistPreStates(context.Background(), id, []api.PreState{*pre}); err != nil {
				t.Fatal(err)
			}
			loaded, err := st.LoadPreStates(context.Background(), id)
			if err != nil || len(loaded) != 1 {
				t.Fatalf("LoadPreStates: %v %d", err, len(loaded))
			}
			rb, err := h.Rollback(context.Background(), local.New(), &loaded[0])
			t.Logf("rollback of the reloaded pre-state: %v %+v", err, rb)
			check("after the reloaded rollback")
		})
	}
}

// A member whose name holds U+FFFD is refused, at capture and at rollback,
// since it cannot be recorded exactly.
// @spec handler-file-permissions
// @ac AC-19
func TestFindMembers_ReplacementCharacterIsRefused(t *testing.T) {
	t.Run("handler-file-permissions/AC-19", func(t *testing.T) {})
	tp := engine.NewFakeTransport()
	tp.Results[findCaptureCmd] = &api.CommandResult{Stdout: "644\x00root\x000\x00root\x000\x00/var/log/caf\uFFFD\x00"}
	_, err := filepermissions.New().Capture(context.Background(), tp, api.Params{
		"find_paths": []interface{}{"/var/log"}, "find_type": "f", "find_args": "-perm /o+r", "mode": "o-r"})
	if err == nil || !strings.Contains(err.Error(), "is not valid UTF-8 or holds U+FFFD, so it cannot be recorded exactly") {
		t.Errorf("capture must refuse a name holding U+FFFD: %v", err)
	}
	root := t.TempDir()
	p := filepath.Join(root, "caf\uFFFD")
	writeFile(t, p, 0o600)
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"find_based": true, "find_paths": []interface{}{root},
		"files": []interface{}{map[string]interface{}{"path": p, "mode": "0644"}}}}
	rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
	if err != nil || rb.Success || !strings.Contains(rb.Detail, "refused before any change") || !strings.Contains(rb.Detail, "is not valid UTF-8 or holds U+FFFD, so it cannot be recorded exactly") {
		t.Errorf("rollback must refuse: %v %+v", err, rb)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("%q changed to %v", p, fi.Mode())
	}
}

// In agent mode the pre-state crosses the wire as a protobuf Struct, and
// protobuf refuses a string that is not valid UTF-8, so such a pre-state
// could not leave the agent even without the capture check.
// @spec handler-file-permissions
// @ac AC-19
func TestFindMembers_AgentWireRefusesNonUTF8(t *testing.T) {
	t.Run("handler-file-permissions/AC-19", func(t *testing.T) {})
	st, err := wirev1.MapToStruct(map[string]any{"find_based": true, "files": []any{map[string]any{"path": "/r/caf\xe9"}}})
	if err == nil {
		_, err = proto.Marshal(st)
	}
	if err == nil {
		t.Errorf("a pre-state with a name that is not valid UTF-8 crossed the agent wire")
	}
}

// Find's output that is not whole NUL-terminated six-field records is refused
// at capture, before any change: a wrong field count, or a trailing record
// without its final NUL.
// @spec handler-file-permissions
// @ac AC-18
func TestFindCapture_MalformedOutputIsRefused(t *testing.T) {
	t.Run("handler-file-permissions/AC-18", func(t *testing.T) {})
	for name, out := range map[string]string{
		"field count":  "0644\x00root\x000\x00root\x00/var/log/foo\x00",
		"partial":      "0644\x00root\x000\x00root\x000\x00/var/log/foo\x000644\x00root",
		"no final NUL": "0644\x00root\x000\x00root\x000\x00/var/log/foo",
		"old format":   "/var/log/foo|0644|root|0|root|0",
	} {
		t.Run(name, func(t *testing.T) {
			tp := engine.NewFakeTransport()
			tp.Results[findCaptureCmd] = &api.CommandResult{Stdout: out}
			_, err := filepermissions.New().Capture(context.Background(), tp, api.Params{
				"find_paths": []interface{}{"/var/log"}, "find_type": "f", "find_args": "-perm /o+r", "mode": "o-r"})
			if err == nil || !strings.Contains(err.Error(), "parse failed") {
				t.Errorf("capture must refuse at the parse: %v", err)
			}
		})
	}
}

// Rollback and Apply check every recorded member before any change: a member
// that is not absolute and canonical, not under a recorded root, or has a
// mode that is not octal, refuses the step; so does a pre-state with no
// recorded roots, or whose member list or entries are malformed, which is
// never read as an empty selection.
// @spec handler-file-permissions
// @ac AC-18
func TestFindRollback_UntrustedMembersRefuseBeforeAnyChange(t *testing.T) {
	t.Run("handler-file-permissions/AC-18", func(t *testing.T) {})
	base := t.TempDir()
	root := filepath.Join(base, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(root, "good")
	outside := filepath.Join(base, "outside")
	for _, p := range []string{good, outside} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rec := func(p, mode string) map[string]interface{} { return map[string]interface{}{"path": p, "mode": mode} }
	rootsOf := []interface{}{root}
	for name, data := range map[string]map[string]interface{}{
		"outside the roots": {"find_paths": rootsOf, "files": []interface{}{rec(good, "644"), rec(outside, "644")}},
		"relative":          {"find_paths": rootsOf, "files": []interface{}{rec(good, "644"), rec("outside", "644")}},
		"dot-dot":           {"find_paths": rootsOf, "files": []interface{}{rec(good, "644"), rec(root+"/../outside", "644")}},
		"mode":              {"find_paths": rootsOf, "files": []interface{}{rec(good, "644"), rec(root+"/x", "6;id")}},
		"earlier release":   {"files": []interface{}{rec(good, "644")}},
		"no roots, empty":   {"files": []interface{}{}},
		"no member list":    {"find_paths": rootsOf},
		"member list type":  {"find_paths": rootsOf, "files": "x"},
		"member not a map":  {"find_paths": rootsOf, "files": []interface{}{rec(good, "644"), "x"}},
		"path not a string": {"find_paths": rootsOf, "files": []interface{}{rec(good, "644"), map[string]interface{}{"path": 5, "mode": "644"}}},
		"no path":           {"find_paths": rootsOf, "files": []interface{}{rec(good, "644"), map[string]interface{}{"mode": "644"}}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, p := range []string{good, outside} {
				if err := os.Chmod(p, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			data["find_based"] = true
			pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: data}
			rb, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
			if err != nil || rb.Success || !strings.Contains(rb.Detail, "refused before any change") {
				t.Errorf("rollback: want a refusal before any change: %v %+v", err, rb)
			}
			res, err := filepermissions.New().Apply(context.Background(), local.New(),
				api.Params{"find_paths": []interface{}{root}, "find_type": "f", "mode": "0777"}, pre)
			if refused, reason := refusedReason(res, err); !refused || !strings.Contains(reason, "refused before any change") {
				t.Errorf("apply: want a refusal before any change: %v %+v", err, res)
			}
			for _, p := range []string{good, outside} {
				if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
					t.Errorf("%s changed to %v", p, fi.Mode())
				}
			}
		})
	}
}

// Apply refuses, before any change, a pre-state whose recorded roots are not
// the rule's own cleaned roots.
// @spec handler-file-permissions
// @ac AC-18
func TestFindApply_RootsMustBeTheRules(t *testing.T) {
	t.Run("handler-file-permissions/AC-18", func(t *testing.T) {})
	base := t.TempDir()
	root := filepath.Join(base, "root")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(root, "good")
	writeFile(t, good, 0o600)
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true, Data: map[string]interface{}{
		"find_based": true, "find_paths": []interface{}{base},
		"files": []interface{}{map[string]interface{}{"path": good, "mode": "0600"}}}}
	res, err := filepermissions.New().Apply(context.Background(), local.New(),
		api.Params{"find_paths": []interface{}{root + "/"}, "find_type": "f", "mode": "0777"}, pre)
	if refused, reason := refusedReason(res, err); !refused || !strings.Contains(reason, "refused before any change") {
		t.Errorf("apply: want a refusal before any change: %v %+v", err, res)
	}
	if fi, _ := os.Stat(good); fi.Mode().Perm() != 0o600 {
		t.Errorf("%s changed to %v", good, fi.Mode())
	}
	pre.Data["find_paths"] = []interface{}{root}
	if res, err := filepermissions.New().Apply(context.Background(), local.New(),
		api.Params{"find_paths": []interface{}{root + "/"}, "find_type": "f", "mode": "0640"}, pre); err != nil || !res.Success {
		t.Errorf("apply with the rule's cleaned roots: %v %+v", err, res)
	}
}

// A find root with a ".." component is refused at capture, before any change,
// rather than cleaned: cleaning removes it lexically, which is not where the
// kernel resolves it through a link.
// @spec handler-file-permissions
// @ac AC-18
func TestFindCapture_DotDotRootIsRefused(t *testing.T) {
	t.Run("handler-file-permissions/AC-18", func(t *testing.T) {})
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(base, "f"), 0o666)
	_, err := filepermissions.New().Capture(context.Background(), local.New(), api.Params{
		"find_paths": []interface{}{base + "/sub/.."}, "find_type": "f", "mode": "o-w"})
	if err == nil || !strings.Contains(err.Error(), "'..' component") {
		t.Errorf("capture must refuse a '..' root: %v", err)
	}
}
