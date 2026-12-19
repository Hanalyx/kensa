package servicedbus

import (
	"fmt"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/prestate"
)

// restorableEnabled are the unit-file states a service handler's rollback
// brings a unit back to: it enables a unit that was enabled, unmasks one
// that was not masked, and leaves the rest. Every other state is refused:
// "enabled-runtime" comes back as "enabled"; "indirect", "alias",
// "generated", "transient" and "bad" are not states an enable, disable or
// mask produces or a rollback re-creates; "linked" and "linked-runtime" lose
// their link to a disable or mask; "masked-runtime" comes back masked
// persistently or not at all. "" is a unit with no unit file.
var restorableEnabled = map[string]bool{"enabled": true, "disabled": true, "static": true, "masked": true, "": true}

// restorableActive are the active states a rollback leaves a unit in: it
// starts a unit that was active and leaves the rest stopped. A unit in
// transition ("activating", "deactivating", "reloading", "refreshing") or
// in "maintenance" is in a state no start or stop leaves it in. "" is the
// state ParseUnitState reports when systemd printed none; the read-back
// reports it the same way, so it is compared, not refused.
var restorableActive = map[string]bool{"active": true, "inactive": true, "failed": true, "": true}

// Restorable refuses a service pre-state whose unit-file or active state no
// rollback of the service handlers restores (see [handler.RestorabilityCheck]).
func Restorable(pre *api.PreState) error {
	name := prestate.Field(pre.Data, "name", "the unit")
	enabled, _ := pre.Data["prior_enabled"].(string)
	active, _ := pre.Data["prior_active"].(string)
	if !restorableEnabled[enabled] {
		return fmt.Errorf("%s: %s is %q at boot, which a rollback cannot restore; %w", pre.Mechanism, name, enabled, handler.ErrNotRestorable)
	}
	if !restorableActive[active] {
		return fmt.Errorf("%s: %s is %q, a state a rollback cannot leave it in; run again once it settles; %w", pre.Mechanism, name, active, handler.ErrNotRestorable)
	}
	return nil
}
