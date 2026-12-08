package engine

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// An unfinished restoration names every part of what keeps its record
// unresolved, and never prints an empty pending list.
//
// @spec recovery-replay
// @ac AC-30
func TestUnresolvedReasonNamesWhatIsLeft(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-30")
	id := uuid.New()
	for _, c := range []struct {
		name   string
		marker store.Resolution
		want   []string
	}{
		{"pending steps", store.Resolution{Pending: []int{0, 2}}, []string{"pending step indices [0 2] remain unrestored"}},
		{"an unrestorable residual", store.Resolution{Unrestorable: true, Residual: api.StatusRollbackFailed}, []string{"residual status rollback_failed is unrestorable"}},
		{"recorded legs", store.Resolution{DeadmanLegs: []store.DeadmanLeg{store.RestorationGate(id), {Scheduler: "at", JobID: "9"}}}, []string{"2 recorded deadman or restoration-gate legs remain"}},
		{"an unknown completion", store.Resolution{QuiescenceUnknown: true}, []string{"its completion is unknown"}},
		{"all of them", store.Resolution{Pending: []int{1}, Unrestorable: true, Residual: api.StatusErrored, DeadmanLegs: []store.DeadmanLeg{store.RestorationGate(id)}, QuiescenceUnknown: true},
			[]string{"pending step indices [1]", "residual status errored", "1 recorded deadman", "its completion is unknown"}},
		{"nothing named", store.Resolution{}, []string{"its safety record is unresolved"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := c.marker
			got := unresolvedReason(&m)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Fatalf("%q does not contain %q", got, w)
				}
			}
			if strings.Contains(got, "[]") {
				t.Fatalf("%q prints an empty pending list", got)
			}
		})
	}
}
