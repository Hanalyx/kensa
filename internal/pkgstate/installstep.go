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

// CaptureInstall records in data the package database, the account files
// (CaptureAccounts) and the plan for installing name. A database that cannot be read is an error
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
	if err := CaptureAccounts(ctx, tr, data); err != nil {
		return err
	}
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
//
// It also reports left: the paths the removed packages owned that still
// exist afterwards, owned by no package. They are listed from the package
// database just before the removal; when nothing is left to remove (a
// rollback run again, or one after the deadman removed the packages), from
// the archives of the plan members the capture did not list. A listing or
// check that fails is a failure, after any removal.
func UndoInstall(ctx context.Context, tr api.Transport, rpm bool, plan Plan, before Set) (removed []string, left []LeftPath, failure string, err error) {
	now, err := readSet(ctx, tr, rpm)
	if err != nil {
		return nil, nil, "", err
	}
	var remove, purge, targets []string
	if rpm {
		keys, reason, err := attributedKeys(ctx, tr, plan, before, now)
		if err != nil {
			return nil, nil, "", err
		}
		if reason != "" {
			return nil, nil, "a key was imported, but " + reason + ", so no key is attributed to the install", nil
		}
		targets = RPMRollbackTargets(plan, before, now, keys)
	} else {
		remove, purge = DpkgRollbackTargets(plan, before, now)
		targets = dedupe(append(append([]string(nil), remove...), purge...))
	}
	var owned []string
	var lerr error
	if len(targets) > 0 {
		var listCmd string
		if listCmd, lerr = OwnedPathsQuery(rpm, targets); lerr == nil {
			owned, lerr = listPaths(ctx, tr, listCmd, nil)
		}
	} else {
		listCmd, want, err := ArchivePathsQuery(rpm, notCaptured(plan, before))
		if lerr = err; lerr == nil {
			owned, lerr = listPaths(ctx, tr, listCmd, want)
		}
	}
	if len(targets) > 0 {
		removed, failure, err = removeTargets(ctx, tr, rpm, targets, remove, purge)
		if err != nil || failure != "" {
			return nil, nil, failure, err
		}
	}
	if lerr != nil {
		return removed, nil, "the files the install added could not be listed, so what it left on disk is unknown: " + lerr.Error(), nil
	}
	left, cerr := CheckLeftPaths(ctx, tr, rpm, owned)
	if cerr != nil {
		return removed, nil, cerr.Error(), nil
	}
	return removed, left, "", nil
}

// notCaptured is the plan members the capture did not list, as the archive
// listing takes them: rpm identities, or dpkg "NAME:ARCH VERSION" entries.
func notCaptured(plan Plan, before Set) []string {
	var out []string
	for _, p := range plan {
		k := p
		if !before.RPM {
			k, _, _ = strings.Cut(p, " ")
		}
		if _, had := before.Entries[k]; !had {
			out = append(out, p)
		}
	}
	return out
}

func removeTargets(ctx context.Context, tr api.Transport, rpm bool, targets, remove, purge []string) (removed []string, failure string, err error) {
	if rpm {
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
	if !res.OK() {
		return nil, fmt.Sprintf("the removal failed (exit %d): %s", res.ExitCode, brief([]string{res.Stdout, res.Stderr})), nil
	}
	return targets, "", nil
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
	return withoutPlan(pre), withoutNewAccounts(pre, withoutPlan(post))
}

func withoutPlan(data map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(data))
	for k, v := range data {
		if k != KeyInstallPlan && k != KeyInstallPlanError && k != KeyReinstallPlan && k != KeyReinstallPlanError {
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

// UndoInstallScript is the deadman's form of UndoInstall: a command built
// from the pre-state alone, since a deadman script runs on the host after
// Kensa lost it and cannot ask. It removes each plan member the capture
// did not list as installed and that is installed when it runs, with rpm -e
// or dpkg --remove, which remove only the named packages and fail when that
// would break another package; on dpkg it then purges each such member the
// capture did not know at all. It cannot attribute signing keys: a key the
// install imported stays, so the read-back after the deadman fired does not
// find the host restored. An empty command means there is nothing to undo.
func UndoInstallScript(rpm bool, plan Plan, before Set) (string, error) {
	if rpm {
		var targets []string
		for _, p := range plan {
			if _, had := before.Entries[p]; !had {
				targets = append(targets, p)
			}
		}
		if len(targets) == 0 {
			return "", nil
		}
		cmd, err := RPMRemove(targets)
		if err != nil {
			return "", err
		}
		args := strings.TrimPrefix(cmd, "LC_ALL=C; export LC_ALL; rpm -e ")
		return "( LC_ALL=C; export LC_ALL; set --; for p in " + args +
			"; do if rpm -q --quiet \"$p\"; then set -- \"$@\" \"$p\"; fi; done; " +
			"if [ $# -gt 0 ]; then rpm -e \"$@\"; fi )", nil
	}
	now := Set{Entries: make(map[string]string, len(before.Entries)+len(plan))}
	for k, v := range before.Entries {
		now.Entries[k] = v
	}
	for _, p := range plan {
		k, v, _ := strings.Cut(p, " ")
		now.Entries[k] = "ii " + v
	}
	remove, purge := DpkgRollbackTargets(plan, before, now)
	if len(remove) == 0 && len(purge) == 0 {
		return "", nil
	}
	cmd := "( LC_ALL=C; export LC_ALL; DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND; set --"
	if len(remove) > 0 {
		q, err := debArgs(remove)
		if err != nil {
			return "", err
		}
		cmd += "; for p in " + q + "; do case \"$(dpkg-query -W -f='${db:Status-Abbrev}' \"$p\" 2>/dev/null)\" in ii*) set -- \"$@\" \"$p\";; esac; done" +
			"; if [ $# -gt 0 ]; then dpkg --remove \"$@\"; fi"
	}
	if len(purge) > 0 {
		q, err := debArgs(purge)
		if err != nil {
			return "", err
		}
		cmd += "; for p in " + q + "; do if dpkg-query -W \"$p\" >/dev/null 2>&1; then dpkg --purge \"$p\"; fi; done"
	}
	return cmd + " )", nil
}

// DeadmanUndoInstall runs on transport the deadman's undo of an install
// step whose pre-state is data (UndoInstallScript). A step that installs
// nothing (the package installed at capture, or a restricted name) and one
// whose capture made no plan, which Apply refuses before any change, need
// no command.
func DeadmanUndoInstall(ctx context.Context, tr api.Transport, rpm bool, data map[string]interface{}) error {
	if _, restricted := data["preinstalled_name"]; restricted {
		return nil
	}
	if installed, _ := data["pkg_installed"].(bool); installed {
		return nil
	}
	plan, before, reason := InstallPlanOf(rpm, data)
	if reason != "" {
		return nil
	}
	cmd, err := UndoInstallScript(rpm, plan, before)
	if err != nil || cmd == "" {
		return err
	}
	_, err = tr.Run(ctx, cmd)
	return err
}
