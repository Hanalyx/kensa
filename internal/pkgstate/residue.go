package pkgstate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/handler"
)

// Residue is what a package rollback left that the capture did not have:
// account changes and paths left on disk.
type Residue struct {
	Accounts        string
	AccountCommands []string
	Left            []LeftPath
}

// Empty reports whether nothing was left.
func (r Residue) Empty() bool { return r.Accounts == "" && len(r.Left) == 0 }

// Detail names everything left, then the command that runs the rollback
// again ([handler.RollbackAgain]), which finds the host restored once the
// residue is gone. Every command it gives removes something only the
// operator can tell came from the install, so each comes after the advice
// to check it, never as a bare instruction. It names no field of an
// account, only names.
func (r Residue) Detail() string {
	out := "the host is not as captured."
	if r.Accounts != "" {
		out += " Accounts added or changed since the remediation: " + r.Accounts +
			". The package's scripts may or may not have made them: check each before you run anything."
		if len(r.AccountCommands) > 0 {
			out += " For each one the install added, these remove it, as root: " + strings.Join(r.AccountCommands, "; ") + "."
		}
	}
	owned, saved, dirs, contents := LeftResidue(r.Left)
	if owned != "" {
		out += " Paths the removed packages owned are still on disk, owned by no package: " + owned +
			". They may have existed before the install: check each."
		if len(dirs) > 0 {
			lead := " For each directory the install created, once it is empty"
			if contents {
				lead += " (remove what the install put in it first)"
			}
			out += lead + ", this removes it, as root: " + strings.Join(dirs, "; ") + "."
		}
	}
	if saved != "" {
		out += " The removal saved configuration files that differed from the package: " + saved +
			". They hold changes made after the install: keep what you need, then remove them."
	}
	return out + " Then run " + handler.RollbackAgain
}

// ResidueAfter reads what a rollback of the step captured in data left: the
// account files against the capture, and the paths in left.
func ResidueAfter(ctx context.Context, tr api.Transport, data map[string]interface{}, left []LeftPath) (Residue, error) {
	named, commands, err := AccountsResidue(ctx, tr, data)
	if err != nil {
		return Residue{}, err
	}
	return Residue{Accounts: named, AccountCommands: commands, Left: left}, nil
}

// RollbackInstall is the rollback of a package_present or apt_present step
// whose package was absent at capture: UndoInstall, then the residue check.
// It succeeds only when everything the install added is removed and
// nothing is left: no change to the account files since capture, and no
// path the removed packages owned still on disk. Otherwise the result
// fails, naming what was removed and what is left, with the commands that
// clear it.
func RollbackInstall(ctx context.Context, tr api.Transport, rpm bool, mechanism, name string, plan Plan, before Set, data map[string]interface{}) (*api.RollbackResult, error) {
	removed, left, failure, err := UndoInstall(ctx, tr, rpm, plan, before)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", mechanism, err)
	}
	now := time.Now().UTC()
	if failure != "" {
		detail := fmt.Sprintf("%s: rollback of %s failed: %s", mechanism, name, failure)
		if len(removed) > 0 {
			detail += "; " + RemovedDetail(removed)
		}
		return &api.RollbackResult{Success: false, Detail: detail, ExecutedAt: now}, nil
	}
	done := fmt.Sprintf("%s: %s was absent at capture; %s", mechanism, name, RemovedDetail(removed))
	residue, err := ResidueAfter(ctx, tr, data, left)
	if err != nil {
		return &api.RollbackResult{Success: false, Detail: done + "; but the account files could not be read back: " + err.Error(), ExecutedAt: now}, nil
	}
	if !residue.Empty() {
		return &api.RollbackResult{Success: false, Detail: done + "; but " + residue.Detail(), ExecutedAt: now}, nil
	}
	return &api.RollbackResult{Success: true, Detail: done, ExecutedAt: now}, nil
}

// ReinstalledResult is the result of a package_absent or apt_absent
// rollback whose reinstall succeeded (done says what it reinstalled): a
// success only when the account files read back as captured.
func ReinstalledResult(ctx context.Context, tr api.Transport, done string, data map[string]interface{}) *api.RollbackResult {
	now := time.Now().UTC()
	residue, err := ResidueAfter(ctx, tr, data, nil)
	if err != nil {
		return &api.RollbackResult{Success: false, Detail: done + "; but the account files could not be read back: " + err.Error(), ExecutedAt: now}
	}
	if !residue.Empty() {
		return &api.RollbackResult{Success: false, Detail: done + "; but " + residue.Detail(), ExecutedAt: now}
	}
	return &api.RollbackResult{Success: true, Detail: done, ExecutedAt: now}
}
