package handler

import "github.com/Hanalyx/kensa/api"

// FailedApplyRestorer is an internal qualification, separate from Capturable.
// It requires proof that complete capture can reverse a partial, failed Apply.
type FailedApplyRestorer interface {
	RestoresFailedApply() bool
}

// CanRestoreFailedApply reports the handler's proved failed-Apply capability.
func CanRestoreFailedApply(h api.Handler) bool {
	q, ok := h.(FailedApplyRestorer)
	return ok && q.RestoresFailedApply()
}
