package footprint

import "testing"

// Unrestorable returns the captured paths flagged immutable by the injected
// check, sorted; empty when none are.
//
// @spec footprint-funnel
// @ac AC-05
func TestUnrestorable(t *testing.T) {
	t.Run("footprint-funnel/AC-05", func(t *testing.T) {})
	captured := New()
	captured.Add(Entry{Path: "/etc/normal", Op: OpModify})
	captured.Add(Entry{Path: "/etc/locked", Op: OpModify})
	captured.Add(Entry{Path: "/etc/also-locked", Op: OpModify})

	immutable := map[string]bool{"/etc/locked": true, "/etc/also-locked": true}
	check := func(p string) (bool, error) { return immutable[p], nil }

	bad := Unrestorable(captured, check)
	if len(bad) != 2 || bad[0] != "/etc/also-locked: immutable (chattr +i)" || bad[1] != "/etc/locked: immutable (chattr +i)" {
		t.Errorf("Unrestorable = %v, want the two locked paths, sorted, each naming the flag", bad)
	}

	// None immutable → empty.
	if got := Unrestorable(captured, func(string) (bool, error) { return false, nil }); len(got) != 0 {
		t.Errorf("expected none unrestorable, got %v", got)
	}
}
