package servicedbus

// runningAxis is the restoration equivalence of prior_active, and the only
// key the service mechanisms compare in an equivalent form. A rollback
// starts a unit that was running and leaves stopped one that was not; it
// does not recreate how a stopped unit stopped ("failed" is runtime state)
// or a transition in progress. So an active state is compared as running
// or not running:
//
//   - running: active, activating, reloading
//   - not running: inactive, failed, deactivating
//
// Every other value, including "" and any state systemd adds later, is
// compared as it is.
var runningAxis = map[string]string{
	"active": "running", "activating": "running", "reloading": "running",
	"inactive": "not running", "failed": "not running", "deactivating": "not running",
}

// Equivalent is the service mechanisms' restoration equivalence (see
// [handler.RestorationEquivalence]): prior_active on both sides is
// compared on the running axis; every other key is returned unchanged. The
// rollback's Detail is not used.
func Equivalent(pre, post map[string]interface{}, _ string) (preForm, postForm map[string]interface{}) {
	return onRunningAxis(pre), onRunningAxis(post)
}

func onRunningAxis(data map[string]interface{}) map[string]interface{} {
	active, ok := data["prior_active"].(string)
	if !ok {
		return data
	}
	class, ok := runningAxis[active]
	if !ok {
		return data
	}
	form := make(map[string]interface{}, len(data))
	for k, v := range data {
		form[k] = v
	}
	form["prior_active"] = class
	return form
}
