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

// Detail names everything left and the commands that clear it, then the
// command that runs the rollback again ([handler.RollbackAgain]), which
// finds the host restored once the residue is gone. It names no field of an
// account, only names.
func (r Residue) Detail() string {
	var named []string
	if r.Accounts != "" {
		named = append(named, "account files changed since capture: "+r.Accounts)
	}
	leftNamed, leftCommands := LeftResidue(r.Left)
	if leftNamed != "" {
		named = append(named, leftNamed)
	}
	commands := append(append([]string(nil), r.AccountCommands...), leftCommands...)
	out := "the host is not as captured: " + strings.Join(named, "; ") + ". To clear it,"
	for _, l := range r.Left {
		if len(l.Contents) > 0 {
			out += " first remove what the install added from each directory left, then"
			break
		}
	}
	if len(commands) > 0 {
		out += " run as root: " + strings.Join(commands, "; ") + ";"
	}
	hasFile := false
	for _, l := range r.Left {
		hasFile = hasFile || !l.Dir
	}
	switch {
	case strings.Contains(r.Accounts, "(restore by hand)") && hasFile:
		out += " restore by hand what is marked so, and remove each file left if the install created it;"
	case strings.Contains(r.Accounts, "(restore by hand)"):
		out += " restore by hand what is marked so;"
	case hasFile:
		out += " remove each file left if the install created it;"
	}
	out += " then"
	return out + " run " + handler.RollbackAgain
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
