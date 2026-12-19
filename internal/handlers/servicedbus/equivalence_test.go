package servicedbus

import (
	"encoding/json"
	"testing"
)

func sameForm(t *testing.T, pre, post map[string]interface{}) bool {
	t.Helper()
	a, b := Equivalent(pre, post, "")
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(ja) == string(jb)
}

// prior_active is compared on the running axis, every pair of values
// systemd reports (and the empty and an unknown value) is decided, and the
// other keys stay exact.
//
// @spec engine-transaction
// @ac AC-75
func TestServiceRunningAxisTable(t *testing.T) {
	class := map[string]string{
		"active": "running", "activating": "running", "reloading": "running",
		"inactive": "stopped", "failed": "stopped", "deactivating": "stopped",
		"refreshing": "refreshing", "maintenance": "maintenance", "": "", "a-future-state": "a-future-state",
	}
	for pre, preClass := range class {
		for post, postClass := range class {
			want := preClass == postClass
			t.Run("engine-transaction/AC-75/prior_active "+pre+" read back "+post, func(t *testing.T) {
				p := map[string]interface{}{"name": "u", "prior_enabled": "enabled", "prior_active": pre}
				q := map[string]interface{}{"name": "u", "prior_enabled": "enabled", "prior_active": post}
				if got := sameForm(t, p, q); got != want {
					t.Fatalf("equivalent=%v, want %v", got, want)
				}
				if p["prior_active"] != pre || q["prior_active"] != post {
					t.Fatalf("Equivalent modified its arguments: %v %v", p, q)
				}
			})
		}
	}
	t.Run("engine-transaction/AC-75/every other key stays exact", func(t *testing.T) {
		p := map[string]interface{}{"name": "u", "prior_enabled": "enabled", "prior_active": "failed"}
		for _, q := range []map[string]interface{}{
			{"name": "u", "prior_enabled": "disabled", "prior_active": "inactive"},
			{"name": "v", "prior_enabled": "enabled", "prior_active": "inactive"},
			{"name": "u", "prior_enabled": "enabled", "prior_active": "inactive", "extra": true},
		} {
			if sameForm(t, p, q) {
				t.Fatalf("%v read as equivalent to %v", q, p)
			}
		}
	})
}
