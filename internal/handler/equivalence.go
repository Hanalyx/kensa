package handler

import (
	"sync"

	"github.com/Hanalyx/kensa/api"
)

// RestorationEquivalence returns the forms in which a step's captured
// pre-state Data and the Data read back after its rollback are compared. A
// mechanism declares one only for the keys its rollback restores to an
// equivalent, not identical, value, and must return every other key
// unchanged, so the rest of the comparison stays exact. rollbackDetail is
// the Detail the step's rollback reported, or "" when there was none (a
// refusal's read-back); an equivalence may accept only what that rollback
// itself reported. It must not modify its arguments.
type RestorationEquivalence func(pre, post map[string]interface{}, rollbackDetail string) (preForm, postForm map[string]interface{})

var (
	equivalenceMu sync.RWMutex
	equivalence   = map[string]RestorationEquivalence{}
)

// RegisterEquivalence records eq for mechanism. A mechanism without one is
// compared on its Data exactly.
func RegisterEquivalence(mechanism string, eq RestorationEquivalence) {
	equivalenceMu.Lock()
	defer equivalenceMu.Unlock()
	equivalence[mechanism] = eq
}

// ComparableForms returns pre's and post's Data in the forms the read-back
// compares them in: those of the equivalence pre's mechanism declares, given
// the step's rollback Detail, or the Data themselves.
func ComparableForms(pre, post *api.PreState, rollbackDetail string) (preForm, postForm map[string]interface{}) {
	equivalenceMu.RLock()
	eq := equivalence[pre.Mechanism]
	equivalenceMu.RUnlock()
	if eq == nil {
		return pre.Data, post.Data
	}
	return eq(pre.Data, post.Data, rollbackDetail)
}
