package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// keptOutputsMechanisms are the mechanisms whose handler may mark, at a
// partial restore, that the only state on disk it left unrestored is files
// derived from the step's own file, named as they are (see package
// restoration, OutputsKept): audit_rule_set, whose shell rollback marks the
// augenrules outputs (/etc/audit/audit.rules and audit.rules.prev) kept when
// they differ in any way from the pre-state after its script finished:
// content (another writer's rules, or its own reload), absence, mode,
// owner or SELinux label, or, for a pre-state that recorded no outputs,
// whenever they can be read back.
var keptOutputsMechanisms = map[string]bool{"audit_rule_set": true}

type keptOutputsAcceptKey struct{}

// keptOutputsAcceptance is the operator's acceptance, carried on ctx, and
// what the rollback it was given to ended as.
type keptOutputsAcceptance struct {
	id uuid.UUID
	// keptOnly is set when the rollback of id ended with only the audit
	// outputs kept, every other partial being runtime residue, and so
	// tried to record the acceptance; persistErr is that record's error.
	keptOnly   bool
	persistErr error
}

// WithKeptOutputsAccepted returns ctx carrying the operator's acceptance,
// for the manual rollback of txnID alone, of a partial that kept the audit
// outputs (KENSA_NO_AGENT=1 kensa rollback --txn ID --accept-kept-outputs=ID).
// Without it, no rollback records an acceptance, so a library caller cannot
// accept one.
func WithKeptOutputsAccepted(ctx context.Context, txnID uuid.UUID) context.Context {
	return context.WithValue(ctx, keptOutputsAcceptKey{}, &keptOutputsAcceptance{id: txnID})
}

// KeptOutputsAcceptanceOutcome reports, after a rollback given ctx from
// WithKeptOutputsAccepted, whether that rollback ended with only the audit
// outputs kept, and so tried to record the acceptance, and the error of
// that record. With no acceptance on ctx, or before a rollback, it reports
// false and nil.
func KeptOutputsAcceptanceOutcome(ctx context.Context) (keptOnly bool, persistErr error) {
	a, ok := ctx.Value(keptOutputsAcceptKey{}).(*keptOutputsAcceptance)
	if !ok {
		return false, nil
	}
	return a.keptOnly, a.persistErr
}

func keptOutputsAcceptedFor(ctx context.Context) (*keptOutputsAcceptance, bool) {
	a, ok := ctx.Value(keptOutputsAcceptKey{}).(*keptOutputsAcceptance)
	return a, ok
}

// keptOutputsStore records and reads a partial that kept the audit outputs
// and its acceptance.
type keptOutputsStore interface {
	KeptOutputsRecorded(context.Context, uuid.UUID) (bool, error)
	AcceptedPartial(context.Context, uuid.UUID) (string, bool, error)
	PersistKeptOutputs(context.Context, uuid.UUID, []api.RollbackResult, time.Time) error
	PersistAcceptedPartial(context.Context, uuid.UUID, []api.RollbackResult, time.Time) error
}

// KeptOutputsAcceptedError refuses, before any change, a manual rollback of
// a transaction whose kept-outputs partial the operator accepted as final.
type KeptOutputsAcceptedError struct {
	TransactionID uuid.UUID
}

func (e *KeptOutputsAcceptedError) Error() string {
	return fmt.Sprintf("manual rollback refused before any change: the partial rollback of transaction %s, which kept the audit outputs, was accepted as final with --accept-kept-outputs; rollbacks of older transactions may have run since, so Kensa does not roll it back again, and nothing was changed", e.TransactionID)
}

// ErrNoKeptOutputs refuses an acceptance, before any change, for a
// transaction with no kept_outputs row recorded: no manual rollback of it,
// at any time, ended with only the audit outputs kept. A row from any
// earlier rollback is enough; the acceptance reruns the rollback and judges
// that rerun, not the one the row came from.
var ErrNoKeptOutputs = errors.New("no rollback of this transaction is recorded as ending with only the audit outputs kept")

// keptOutputsChecks refuses, before any change, a rollback of a transaction
// whose kept-outputs partial was accepted, and an acceptance that names
// another transaction or one with no such partial recorded.
func (e *Engine) keptOutputsChecks(ctx context.Context, id uuid.UUID) error {
	ks, ok := e.store.(keptOutputsStore)
	if ok {
		_, accepted, err := ks.AcceptedPartial(ctx, id)
		if err != nil {
			return fmt.Errorf("manual rollback refused before any change: read the outcome of an earlier rollback of %s: %w%s", id, err, rollbackFault(err))
		}
		if accepted {
			return &KeptOutputsAcceptedError{TransactionID: id}
		}
	}
	accept, accepting := keptOutputsAcceptedFor(ctx)
	if !accepting {
		return nil
	}
	if accept.id != id {
		return fmt.Errorf("manual rollback refused before any change: --accept-kept-outputs names %s, not the transaction rolled back (%s); nothing was changed", accept.id, id)
	}
	if !ok {
		return fmt.Errorf("manual rollback refused before any change: this store cannot record an acceptance for %s; nothing was changed", id)
	}
	recorded, err := ks.KeptOutputsRecorded(ctx, id)
	if err != nil {
		return fmt.Errorf("manual rollback refused before any change: read the outcome of an earlier rollback of %s: %w%s", id, err, rollbackFault(err))
	}
	if !recorded {
		return fmt.Errorf("manual rollback refused before any change: --accept-kept-outputs=%s: %w; run KENSA_NO_AGENT=1 kensa rollback --txn %s without it first, and read the files its partial names; nothing was changed", id, ErrNoKeptOutputs, id)
	}
	return nil
}

// keptOutputsOutcome records a manual rollback whose only state on disk
// left unrestored is the audit outputs that kept names, every other partial
// being runtime residue, and returns the partial result. Without the
// operator's acceptance of this transaction it records the partial so the
// operator can accept it, and the transaction keeps holding older
// rollbacks back; with it, it records this rollback's outcome as final,
// naming the files as this rollback left them, which may differ from what
// an earlier partial named. A record that fails leaves the transaction
// holding older rollbacks back, and the result says so.
func (e *Engine) keptOutputsOutcome(ctx context.Context, record *api.TransactionRecord, all, kept []api.RollbackResult) *api.RollbackResult {
	at := time.Now().UTC()
	details := make([]string, 0, len(kept))
	for _, r := range kept {
		details = append(details, r.Detail)
	}
	ks, ok := e.store.(keptOutputsStore)
	accept, accepting := keptOutputsAcceptedFor(ctx)
	accepting = accepting && accept.id == record.ID
	var detail string
	switch {
	case !ok:
		detail = "the rule's files are restored, but the audit outputs were not given back, and this store cannot record that: " + strings.Join(details, "; ")
	case accepting:
		pc, done := ownedPhase(ctx, persistBudget)
		err := ks.PersistAcceptedPartial(pc, record.ID, all, at)
		done()
		accept.keptOnly, accept.persistErr = true, err
		if err != nil {
			detail = fmt.Sprintf("the rule's files are restored, but the audit outputs were not given back, and recording the acceptance failed (%v), so rollbacks of older transactions on this host still wait for this one: %s", err, strings.Join(details, "; "))
			break
		}
		detail = "rolled back except audit outputs kept, accepted with --accept-kept-outputs: the rule's files are restored, and the audit outputs are left as named below; this outcome is final, so rollbacks of older transactions on this host go on, and this transaction is not rolled back again: " + strings.Join(details, "; ")
	default:
		pc, done := ownedPhase(ctx, persistBudget)
		err := ks.PersistKeptOutputs(pc, record.ID, all, at)
		done()
		cmd := fmt.Sprintf("KENSA_NO_AGENT=1 kensa rollback --txn %s --host HOST --accept-kept-outputs=%s", record.ID, record.ID)
		if record.HostID != "" {
			cmd = fmt.Sprintf("KENSA_NO_AGENT=1 kensa rollback --txn %s --host %s --accept-kept-outputs=%s", record.ID, record.HostID, record.ID)
		}
		detail = "the rule's files are restored, but the audit outputs were not given back: " + strings.Join(details, "; ") +
			fmt.Sprintf("; rollbacks of older transactions on this host wait for this one; to let them go on with the audit outputs left as a rollback finds them, run %s (with your usual connection flags, over direct SSH): it rolls this transaction back again and, if that rerun again ends with only the audit outputs kept, records its outcome as final, naming the files as that rerun leaves them, which may differ from the ones named here", cmd)
		if err != nil {
			detail += fmt.Sprintf("; WARNING: recording this partial failed (%v), so that command is refused until a rollback records it", err)
		}
	}
	return &api.RollbackResult{
		StepIndex:      -1,
		Success:        false,
		PartialRestore: true,
		Detail:         detail,
		Source:         "manual",
		ExecutedAt:     at,
	}
}
