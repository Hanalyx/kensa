package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/rollbackoutcome"
)

// A committed transaction may no longer have a journal. Reconstruct only
// the inputs needed to capture the file again from the durable pre-state.
// No apply runs here. For audit, persist_only excludes the outputs kept
// by this partial, and the comment adds no rules to the capture plan.
func partialCaptureParams(mechanism string, data map[string]any) api.Params {
	switch mechanism {
	case "sysctl_set":
		return api.Params{"key": data["key"], "persist_file": data["persist_file"], "value": ""}
	case "kernel_module_disable":
		return api.Params{"name": data["module"]}
	case "audit_rule_set":
		return api.Params{"persist_file": data["path"], "persist_only": true, "rule": "# read-back"}
	case "mount_option_set":
		return api.Params{"mount_point": data["mount_point"], "options": data["option"]}
	}
	return nil
}

type diskState struct {
	identity string
	path     string
	content  string
	exists   bool
}

// Match the handler's capture unit. Mount rollback owns the prior fstab
// line. The other three own a file, where absent and empty are distinct.
func partialDiskState(mechanism string, data map[string]any) (diskState, bool) {
	if _, unknown := data[postStateUnobservedKey]; unknown {
		return diskState{}, false
	}
	path, content, exists := "path", "prior_content", "file_existed"
	var identity string
	switch mechanism {
	case "sysctl_set":
		path, content, exists = "persist_file", "persist_file_content", "persist_file_existed"
		identity, _ = data["key"].(string)
	case "mount_option_set":
		mp, _ := data["mount_point"].(string)
		line, _ := data["prior_line"].(string)
		opt, _ := data["option"].(string)
		return diskState{opt, mp, line, true}, filepath.IsAbs(mp) && strings.TrimSpace(line) != "" && opt != ""
	case "kernel_module_disable":
		identity, _ = data["module"].(string)
	case "audit_rule_set":
		identity = mechanism
	default:
		return diskState{}, false
	}
	p, _ := data[path].(string)
	c, valid := data[content].(string)
	present, known := data[exists].(bool)
	return diskState{identity, p, c, present}, identity != "" && filepath.IsAbs(p) && valid && known && (present || c == "")
}

// Read the same handler over the same transport, including the agent
// client. Keep the response identity here instead of stamping it with
// the request mechanism as the evidence envelope does.
func (e *Engine) partialMatches(ctx context.Context, tr api.Transport, mechanism string, pre *api.PreState) (matched, observed bool) {
	if pre == nil || pre.Mechanism != mechanism || !pre.Capturable {
		return false, false
	}
	want, valid := partialDiskState(mechanism, pre.Data)
	if !valid {
		return false, false
	}
	ch, ok := e.mustLookupHandler(mechanism).(api.CaptureHandler)
	if !ok {
		return false, false
	}
	params := partialCaptureParams(mechanism, pre.Data)
	post, _, unknown, err := invoke(ctx, e.completionSource(tr), nil, func(call context.Context) (*api.PreState, error) {
		return ch.Capture(call, tr, params)
	})
	if err != nil || unknown || post == nil || !post.Capturable || post.Mechanism != mechanism {
		return false, false
	}
	got, valid := partialDiskState(mechanism, post.Data)
	return valid && got == want, valid
}

// Verify marked manual partials before publishing even the per-step
// "files restored" class. A failure must outrank every partial, including
// on a rerun that would accept kept outputs and release older rollbacks.
func (e *Engine) verifyPartialFiles(ctx context.Context, tr api.Transport, pre []api.PreState, results []api.RollbackResult, classes []rollbackoutcome.Class, keptOnly map[int]bool) {
	var marked []int
	for i, r := range results {
		kept := r.PartialRestore && keptOnly[r.StepIndex] && keptOutputsMechanisms[r.Mechanism]
		if classes[i] == rollbackoutcome.RuntimePending || kept {
			marked = append(marked, i)
		}
	}
	if len(marked) == 0 {
		return
	}
	rc, done := ownedPhase(ctx, recaptureBudget)
	defer done()
	for _, i := range marked {
		r := &results[i]
		matched, observed := e.partialMatches(rc, tr, r.Mechanism, findState(pre, r.StepIndex))
		if matched {
			continue
		}
		r.Success = false
		r.PartialRestore = false
		r.Detail = fmt.Sprintf("step %d: %s, so file restoration is not confirmed. Inspect the file and running state before retrying rollback", r.StepIndex, notRestoredCause(observed))
		classes[i] = rollbackoutcome.Failed
	}
}
