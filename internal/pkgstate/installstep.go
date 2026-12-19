package pkgstate

import (
	"context"
	"fmt"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// Pre-state keys the install-side handlers record when the package is not
// installed at capture.
const (
	// KeyInstalledSet is the whole package database (Set.Record).
	KeyInstalledSet = "installed_set"
	// KeyInstallPlan is what installing the package will add (Plan.Record).
	KeyInstallPlan = "install_plan"
	// KeyInstallPlanError is why the plan could not be made; it replaces
	// KeyInstallPlan.
	KeyInstallPlanError = "install_plan_error"
)

// CaptureInstall records in data the package database and the plan for
// installing name. A database that cannot be read is an error
// (api.ErrCaptureIncomplete); a plan that cannot be made is recorded as
// KeyInstallPlanError, so the read-back after a rollback does not depend on
// the repositories, and Apply refuses before any change.
func CaptureInstall(ctx context.Context, tr api.Transport, rpm bool, name string, data map[string]interface{}) error {
	set, err := readSet(ctx, tr, rpm)
	if err != nil {
		return err
	}
	planCmd, err := DpkgInstallPlan(name)
	if rpm {
		planCmd, err = RPMInstallPlan(name)
	}
	if err != nil {
		return err
	}
	res, err := tr.Run(ctx, planCmd)
	if err != nil {
		return fmt.Errorf("install plan transport error: %w", err)
	}
	plan, reason := ParseDpkgInstallPlan(name, res)
	if rpm {
		plan, reason = ParseRPMInstallPlan(name, res)
	}
	data[KeyInstalledSet] = set.Record()
	if reason != "" {
		data[KeyInstallPlanError] = reason
	} else {
		data[KeyInstallPlan] = plan.Record()
	}
	return nil
}

func readSet(ctx context.Context, tr api.Transport, rpm bool) (Set, error) {
	cmd := DpkgSetQuery
	if rpm {
		cmd = RPMSetQuery
	}
	res, err := tr.Run(ctx, cmd)
	if err != nil {
		return Set{}, fmt.Errorf("package list transport error: %w", err)
	}
	if rpm {
		return ParseRPMSet(res)
	}
	return ParseDpkgSet(res)
}

// InstallPlanOf reads the plan and the package database from a pre-state
// captured with the package not installed. reason is why there is no
// usable plan: the capture could not make one, or recorded none.
func InstallPlanOf(rpm bool, data map[string]interface{}) (plan Plan, before Set, reason string) {
	if r, ok := data[KeyInstallPlanError].(string); ok && r != "" {
		return nil, Set{}, r
	}
	before, okSet := SetFromRecord(rpm, data[KeyInstalledSet])
	plan, okPlan := PlanFromRecord(rpm, data[KeyInstallPlan])
	if !okSet || !okPlan {
		return nil, Set{}, "the capture recorded no install plan, so what the install adds is unknown"
	}
	return plan, before, ""
}

// CheckUnchanged reads the package database just before an install and
// returns "" when it is still the captured one; otherwise the difference.
// Only then does a package new after the install come from the install.
func CheckUnchanged(ctx context.Context, tr api.Transport, rpm bool, captured Set) (string, error) {
	now, err := readSet(ctx, tr, rpm)
	if err != nil {
		return "", err
	}
	return Unchanged(captured, now), nil
}

// CheckInstalled reads the package database after an install and returns
// "" when the install added exactly plan; otherwise the difference.
func CheckInstalled(ctx context.Context, tr api.Transport, rpm bool, plan Plan, before Set) (string, error) {
	after, err := readSet(ctx, tr, rpm)
	if err != nil {
		return "", err
	}
	if rpm {
		keys, reason, err := attributedKeys(ctx, tr, plan, before, after)
		if err != nil {
			return "", err
		}
		if reason != "" {
			return "a key was imported, but " + reason, nil
		}
		return CheckRPMInstall(plan, before, after, keys), nil
	}
	return CheckDpkgInstall(plan, before, after), nil
}

// UndoInstall removes exactly what the install of plan added: the plan
// members installed now that the capture did not list as installed (and on
// rpm the signing keys imported with them). It never removes a package the
// capture listed. removed lists what it removed; failure, when not empty,
// is why it removed nothing or did not finish.
func UndoInstall(ctx context.Context, tr api.Transport, rpm bool, plan Plan, before Set) (removed []string, failure string, err error) {
	now, err := readSet(ctx, tr, rpm)
	if err != nil {
		return nil, "", err
	}
	if rpm {
		keys, reason, err := attributedKeys(ctx, tr, plan, before, now)
		if err != nil {
			return nil, "", err
		}
		if reason != "" {
			return nil, "a key was imported, but " + reason + ", so no key is attributed to the install", nil
		}
		targets := RPMRollbackTargets(plan, before, now, keys)
		if len(targets) == 0 {
			return nil, "", nil
		}
		cmd, err := RPMRemove(targets)
		if err != nil {
			return nil, err.Error(), nil
		}
		res, err := tr.Run(ctx, cmd)
		if err != nil {
			return nil, "", fmt.Errorf("rollback transport error: %w", err)
		}
		if !res.OK() {
			return nil, fmt.Sprintf("rpm -e failed (exit %d): %s", res.ExitCode, brief([]string{res.Stdout, res.Stderr})), nil
		}
		return targets, "", nil
	}
	remove, purge := DpkgRollbackTargets(plan, before, now)
	if len(remove) == 0 && len(purge) == 0 {
		return nil, "", nil
	}
	if len(remove) > 0 {
		sim, err := DpkgRemovalSim(remove)
		if err != nil {
			return nil, err.Error(), nil
		}
		res, err := tr.Run(ctx, sim)
		if err != nil {
			return nil, "", fmt.Errorf("rollback transport error: %w", err)
		}
		if reason := ParseDpkgRemovalSim(remove, res); reason != "" {
			return nil, reason, nil
		}
	}
	cmd, err := DpkgRemove(remove, purge)
	if err != nil {
		return nil, err.Error(), nil
	}
	res, err := tr.Run(ctx, cmd)
	if err != nil {
		return nil, "", fmt.Errorf("rollback transport error: %w", err)
	}
	removed = append(append(removed, remove...), purge...)
	if !res.OK() {
		return nil, fmt.Sprintf("the removal failed (exit %d): %s", res.ExitCode, brief([]string{res.Stdout, res.Stderr})), nil
	}
	return dedupe(removed), "", nil
}

// attributedKeys is the signing keys new since the capture that the
// install imported: candidates by INSTALLTID (CandidateKeys) whose VERSION
// is the signer of a package the install added. It reads the signers only
// when there is a candidate; reason is set when a signature cannot be read.
func attributedKeys(ctx context.Context, tr api.Transport, plan Plan, before, now Set) (map[string]bool, string, error) {
	candidates := CandidateKeys(plan, before, now)
	added := AddedPlanMembers(plan, before, now)
	if len(candidates) == 0 || len(added) == 0 {
		return map[string]bool{}, "", nil
	}
	cmd, err := RPMSignerQuery(added)
	if err != nil {
		return nil, err.Error(), nil
	}
	res, err := tr.Run(ctx, cmd)
	if err != nil {
		return nil, "", fmt.Errorf("signature query transport error: %w", err)
	}
	signer, reason := ParseRPMSigners(added, res)
	if reason != "" {
		return nil, reason, nil
	}
	return AttributeKeys(candidates, signer), "", nil
}

func dedupe(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ComparableInstall is the restoration equivalence for package_present and
// apt_present: the install plan is how the capture predicted an install,
// not host state, so it is left out of the comparison; everything else,
// including the whole package database, must match.
func ComparableInstall(pre, post map[string]interface{}, _ string) (map[string]interface{}, map[string]interface{}) {
	return withoutPlan(pre), withoutPlan(post)
}

func withoutPlan(data map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(data))
	for k, v := range data {
		if k != KeyInstallPlan && k != KeyInstallPlanError {
			out[k] = v
		}
	}
	return out
}

// RemovedDetail is the rollback Detail's list of what it removed.
func RemovedDetail(removed []string) string {
	if len(removed) == 0 {
		return "nothing the install added is installed"
	}
	return fmt.Sprintf("removed %d package(s) the install added: %s", len(removed), strings.Join(removed, ", "))
}
