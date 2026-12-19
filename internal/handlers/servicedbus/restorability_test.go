package servicedbus

import (
	"errors"
	"testing"

	"github.com/Hanalyx/kensa/internal/handler"
)

// Every unit-file and active state systemd reports, and one it may add,
// is either restorable by the service handlers' rollback or refused. The
// table is exhaustive over the states systemd documents.
//
// @spec engine-transaction
// @ac AC-74
func TestServiceRestorabilityTable(t *testing.T) {
	enabled := map[string]bool{
		"enabled": true, "disabled": true, "static": true, "masked": true, "": true,
		"enabled-runtime": false, "linked": false, "linked-runtime": false, "alias": false,
		"masked-runtime": false, "indirect": false, "generated": false, "transient": false,
		"bad": false, "a-future-state": false,
	}
	active := map[string]bool{
		"active": true, "inactive": true, "failed": true, "": true,
		"activating": false, "deactivating": false, "reloading": false, "refreshing": false,
		"maintenance": false, "a-future-state": false,
	}
	for _, mech := range []string{"service_disabled", "service_enabled", "service_masked"} {
		for e, eOK := range enabled {
			for a, aOK := range active {
				want := eOK && aOK
				t.Run("engine-transaction/AC-74/"+mech+" unit-file "+e+" active "+a, func(t *testing.T) {
					err := Restorable(PreState(mech, "unit", e, a))
					if want && err != nil {
						t.Fatalf("refused a restorable state: %v", err)
					}
					if !want && !errors.Is(err, handler.ErrNotRestorable) {
						t.Fatalf("accepted a state no rollback restores: %v", err)
					}
				})
			}
		}
	}
}
