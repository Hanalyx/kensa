package shellcapture

import (
	"errors"
	"testing"
)

// @spec handler-file-permissions
// @ac AC-16
func TestChownSpec_IdsWinAndUnknownNamesRefuse(t *testing.T) {
	t.Run("handler-file-permissions/AC-16", func(t *testing.T) {})
	for _, tc := range []struct {
		owner, group, uid, gid, want string
		refused                      bool
	}{
		{"UNKNOWN", "UNKNOWN", "4321", "4321", "+4321:+4321", false},
		{"root", "wheel", "0", "10", "+0:+10", false},
		{"root", "root", "", "", "root:root", false},
		{"root", "", "", "", "root", false},
		{"", "wheel", "", "", ":wheel", false},
		{"", "", "", "", "", false},
		{"UNKNOWN", "root", "", "", "", true},
		{"root", "UNKNOWN", "", "", "", true},
		{"root", "root", "0;id", "0", "", true},
	} {
		got, err := ChownSpec(tc.owner, tc.group, tc.uid, tc.gid)
		if tc.refused {
			if !errors.Is(err, ErrNoOwnerToRestore) {
				t.Errorf("ChownSpec(%q,%q,%q,%q) = %q, %v; want refusal", tc.owner, tc.group, tc.uid, tc.gid, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ChownSpec(%q,%q,%q,%q) = %q, %v; want %q", tc.owner, tc.group, tc.uid, tc.gid, got, err, tc.want)
		}
	}
}
