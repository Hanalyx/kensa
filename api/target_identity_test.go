package api_test

import (
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// @spec target-identity
// @ac AC-18
func TestTargetIdentityErrorMatchesByClass(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-18")
	for class, want := range map[api.TargetIdentityClass]error{
		api.TargetMismatch:     api.ErrTargetMismatch,
		api.TargetUnverified:   api.ErrTargetUnverified,
		api.TargetProbeUnknown: api.ErrTargetUnverified,
	} {
		var err error = &api.TargetIdentityError{Class: class}
		if !errors.Is(err, want) {
			t.Errorf("%s does not match %v", class, want)
		}
		other := api.ErrTargetMismatch
		if want == api.ErrTargetMismatch {
			other = api.ErrTargetUnverified
		}
		if errors.Is(err, other) {
			t.Errorf("%s also matches %v", class, other)
		}
	}
}
