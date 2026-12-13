// Package kensa is the assembly layer that wires the public api/
// surface to the standard internal implementations. Consumers who
// want a fully-functional Kensa instance call [Default]; consumers
// who want to compose their own implementations use [api.New]
// directly.
//
// The package lives outside internal/ because it imports both api/
// (for public types) and internal/ packages (for implementations);
// internal Go packages cannot be imported across module boundaries,
// so the wiring layer must be public-but-thin.
//
// Typical usage:
//
//	k, err := kensa.Default(ctx, "/var/lib/kensa/results.db")
//	if err != nil { /* ... */ }
//	defer k.Close()
//
//	res, err := k.Transact(ctx, host, txn)
package kensa

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/evidence"
	"github.com/Hanalyx/kensa/internal/progress"
	"github.com/Hanalyx/kensa/internal/scan"
	"github.com/Hanalyx/kensa/internal/store"
	"github.com/Hanalyx/kensa/internal/transport/ssh"
)

// Service wraps an [api.Kensa] together with the closable resources
// (the SQLite store) that the wiring owns. Callers should call
// [Service.Close] to release them on shutdown.
type Service struct {
	*api.Kensa
	store    *store.SQLite
	eventBus *engine.InMemoryEventBus
	eng      api.Engine
}

// RemediateWithProgress runs a remediation exactly like
// [api.Kensa.Remediate] — connect a transport for host, then drive the
// scanner — but wires a per-rule [progress.Sink] into the scanner so a
// renderer can stream one result row per rule as each completes (covering
// every outcome: already-compliant, fixed, failed, errored, skipped). Each
// row follows the rule's verdict in [api.RemediationResult.Outcomes]: a
// rule is reported fixed only when its commit was verified. A rule whose
// pass no longer holds after the last rule is reported again as a second
// row, so a renderer that tallies rows counts the rule by its latest row.
// It lives in
// this assembly layer, building a sink-wired runner directly, so the frozen
// api/ ScannerBackend contract stays untouched. A nil sink is a no-op
// (byte-identical to Remediate).
//
// An error may accompany a partial result. The error is authoritative;
// the result records progress, not success, and gives no permission to replay
// the operation. Every non-nil result carries host.Hostname as its HostID.
// Runner errors are returned unchanged. A runner that returns neither a
// result nor an error produces a nil result and a non-nil error.
//
// When the caller's context ends before every requested rule reaches its own
// outcome, the call returns ctx.Err() itself, unwrapped: context.Canceled or
// context.DeadlineExceeded. A context that has already ended, or that ends
// while connecting or during host detection, gives a nil result. After that,
// the result keeps each transaction the engine returned, with its Status and
// evidence. There is no entry for a rule that never started. An initial check
// interrupted by the context gives no verdict or entry, whatever it read. A
// canceled post-run recheck keeps its earlier entry and revises its pass
// outcome. Cancellation adds no error if the last rule committed or staged,
// or its check found it compliant before the context ended. In these cases,
// the call error is nil unless the engine returned a separate error with the
// final transaction. The runner returns that error unchanged. A nil error
// does not prove the context stayed live.
//
// Retry policy follows the error. For example, an [api.ErrRecoverActive]
// refusal may be retried after recovery finishes. The partial result itself
// grants no permission.
func (s *Service) RemediateWithProgress(ctx context.Context, host api.HostConfig, rules []*api.Rule, sink progress.Sink) (*api.RemediationResult, error) {
	transport, err := ssh.Factory{}.Connect(ctx, host)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	defer func() { _ = transport.Close() }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	runner := scan.New(s.eng, scan.WithProgress(sink), scan.WithHostID(host.Hostname))
	target := api.RemediationTarget{HostID: host.Hostname, FleetID: host.FleetID, HostUUID: host.HostUUID, Capabilities: host.Capabilities}
	result, err := runner.RemediateForTarget(ctx, transport, target, rules)
	if result == nil {
		if err == nil {
			err = fmt.Errorf("remediate: runner returned neither a result nor an error")
		}
		return nil, err
	}
	result.HostID = host.Hostname
	return result, err
}

// Subscribe returns a channel of events matching filter. The channel
// closes when ctx is done.
func (s *Service) Subscribe(ctx context.Context, filter api.EventFilter) (<-chan api.Event, error) {
	return s.eventBus.Subscribe(ctx, filter)
}

// RecordRemediateSession groups the transactions a remediation just committed
// under a new session, so the session-aware rollback workflow
// (`kensa list sessions`, `kensa rollback --start SESSION`) can find them. The
// engine persists each transaction with a NULL session_id during its commit
// phase; without this grouping a remediation's committed transactions are
// invisible to `list sessions` and reachable only by the legacy
// `rollback --txn UUID` path.
//
// It attaches through the SAME store handle the engine wrote the transactions
// with, so the just-committed rows are guaranteed visible (a second store
// connection would not see them until the engine's WAL is checkpointed).
// Sessions are a CLI-invocation grouping, so this is a CLI-driven step, not
// part of Remediate itself — an API embedder (e.g. OpenWatch) does its own
// run grouping.
//
// Best-effort by the caller's contract: the host is already changed, so the
// CLI treats any error here as a warning. Returns the new session ID, or
// uuid.Nil when there is no store (scan-only construction) or no transaction
// to group. If some transactions fail to attach, the session still groups the
// rest and an error names the count.
func (s *Service) RecordRemediateSession(ctx context.Context, host string, result *api.RemediationResult) (uuid.UUID, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if s.store == nil || result == nil || len(result.Transactions) == 0 {
		return uuid.Nil, nil
	}
	startedAt := result.Transactions[0].StartedAt
	for i := range result.Transactions {
		if t := result.Transactions[i].StartedAt; !t.IsZero() && t.Before(startedAt) {
			startedAt = t
		}
	}
	if startedAt.IsZero() {
		startedAt = time.Now().UTC()
	}

	sess := &store.Session{
		ID:          uuid.New(),
		StartedAt:   startedAt,
		Hostname:    host,
		Subcommand:  "remediate",
		ArgsSummary: fmt.Sprintf("%d rule(s)", len(result.Transactions)),
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return uuid.Nil, fmt.Errorf("create session: %w", err)
	}
	var failed int
	for i := range result.Transactions {
		txnID := result.Transactions[i].TransactionID
		if txnID == uuid.Nil {
			continue
		}
		// An already-compliant record is synthetic: no apply ran, so the
		// engine never persisted a transaction under this ID and there is
		// nothing to attach or ever roll back. Without this guard every
		// already-compliant rule produced a spurious
		// "attach <uuid> to session: no transaction with id" on stderr and
		// counted toward the "could not be attached" total, which reports a
		// storage failure for a transaction that was never meant to exist.
		if result.Transactions[i].AlreadyCompliant {
			continue
		}
		// A rule the runner refused before the engine ran (the platform
		// gate, no implementation, ambiguous evidence, or a pre-check that
		// got no answer) has a record nothing persisted, by design. There is
		// nothing to attach, and no storage failure to report; the rule's
		// own row already says why it errored.
		if errors.Is(result.Transactions[i].Error, scan.ErrNotRun) {
			continue
		}
		if err := s.store.AttachTransaction(ctx, txnID, sess.ID); err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "warn: attach %s to session: %v\n", txnID, err)
		}
	}
	if err := s.store.FinishSession(ctx, sess.ID, time.Now().UTC()); err != nil {
		return sess.ID, fmt.Errorf("finish session: %w", err)
	}
	if failed > 0 {
		return sess.ID, fmt.Errorf("%d transaction(s) could not be attached to the rollback session", failed)
	}
	return sess.ID, nil
}

// GetSession returns the recorded session by ID. Exposed so session-aware CLI
// paths (notably `kensa rollback --start`) can read session metadata through
// the same store handle the service already owns, instead of opening a second
// SQLite handle on the same WAL database.
func (s *Service) GetSession(ctx context.Context, sessID uuid.UUID) (*store.Session, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	return s.store.GetSession(ctx, sessID)
}

// CommittedTxnIDs returns the committed transaction refs for a session,
// earliest first. It is not a rollback order: undoing them in this order
// can restore an intermediate state, and [Service.Rollback] refuses a
// transaction while a newer one on its host may still hold a change. Use
// [Service.SessionRollbackPlan], newest first. Shares the service's store
// handle (see [Service.GetSession]).
func (s *Service) CommittedTxnIDs(ctx context.Context, sessID uuid.UUID) ([]store.TxnRef, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	return s.store.CommittedTxnIDs(ctx, sessID)
}

// SessionRollbackPlan returns the transactions `rollback --start` reverts for
// a session, newest first, and what that order was taken from, or
// [store.ErrRollbackOrderUnknown] when no safe order can be established.
// Shares the service's store handle (see [Service.GetSession]).
func (s *Service) SessionRollbackPlan(ctx context.Context, sessID uuid.UUID) (store.SessionRollbackPlan, error) {
	if s.store == nil {
		return store.SessionRollbackPlan{}, fmt.Errorf("kensa: service has no store")
	}
	return s.store.SessionRollbackPlan(ctx, sessID)
}

// NewerRevertible returns the transactions on txnID's recorded host that a
// rollback of txnID waits for: each may still hold a change and started
// after txnID, or cannot be ordered against it. See
// [store.SQLite.NewerRevertibleOn]. It matches only txnID's recorded host
// name and HostUUID; a library rollback also matches the Hostname and
// HostUUID in its HostConfig.
func (s *Service) NewerRevertible(ctx context.Context, txnID uuid.UUID) ([]store.NewerRevertible, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	return s.store.NewerRevertibleForTxn(ctx, txnID)
}

// RuntimeResidueStanding reports whether txnID's latest manual rollback
// restored its state on disk and left only runtime residue, so rollbacks of
// older transactions on its host do not wait for it.
func (s *Service) RuntimeResidueStanding(ctx context.Context, txnID uuid.UUID) (bool, error) {
	if s.store == nil {
		return false, fmt.Errorf("kensa: service has no store")
	}
	return s.store.RuntimeResidueStanding(ctx, txnID)
}

// KeptOutputsAccepted reports whether the operator accepted as final a
// partial manual rollback of txnID that kept the audit outputs, and the
// detail of each step it left partial, which names the files kept and their
// sha256. A library caller cannot make that acceptance.
func (s *Service) KeptOutputsAccepted(ctx context.Context, txnID uuid.UUID) (string, bool, error) {
	if s.store == nil {
		return "", false, fmt.Errorf("kensa: service has no store")
	}
	return s.store.AcceptedPartial(ctx, txnID)
}

// AgentLegReleaseNotes returns, oldest first, the reasons recorded when an
// acknowledgment released txnID's deadman legs held by the kensa agent
// process because the machine the identity check accepted reported a boot
// id other than the one recorded at their arm. Each says the legs may have
// run; none records a restoration. See [store.SQLite.AcknowledgmentNotes].
func (s *Service) AgentLegReleaseNotes(ctx context.Context, txnID uuid.UUID) ([]string, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	return s.store.AcknowledgmentNotes(ctx, txnID)
}

// UnrestorableHoldersForSession returns the transactions on session sessID's
// host that hold a change no rollback restores that a rollback of refs (the
// session's plan, newest first) may write over, newest first. Only a
// transaction started after the oldest of refs, or not ordered against it,
// is considered, so it covers what the engine checks for each of them. A
// transaction in refs counts only against the refs older than it. Any other
// such transaction counts against every one of refs: one outside the
// session, and also a member of the session that is not in refs (one whose
// status is not committed or staged, or whose files an earlier rollback
// restored), which may over-refuse for a ref newer than it. A member not in
// refs that is older than every ref is not returned; see
// [Service.MembersNotRestored]. It matches only the host name and HostUUID
// recorded on the oldest of refs; a library rollback also matches the
// Hostname and HostUUID in its HostConfig.
func (s *Service) UnrestorableHoldersForSession(ctx context.Context, sessID uuid.UUID, refs []store.TxnRef) ([]store.NewerUnrestorable, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	if len(refs) == 0 {
		return nil, nil
	}
	found, err := s.store.NewerUnrestorableForTxn(ctx, refs[len(refs)-1].TxnID)
	if err != nil {
		return nil, err
	}
	// refs is newest first. A transaction in refs counts only against the
	// refs older than it; any other transaction newer than the oldest ref,
	// or not ordered against it, a member of the session not in refs
	// included, against all.
	member := map[uuid.UUID]int{}
	targetsOf := make([][]engine.RestoreTarget, len(refs))
	for i, ref := range refs {
		member[ref.TxnID] = i
		rec, err := s.store.Get(ctx, ref.TxnID)
		if err != nil {
			return nil, fmt.Errorf("kensa: read transaction %s: %w", ref.TxnID, err)
		}
		marker, err := s.store.LoadResolution(ctx, ref.TxnID)
		if err != nil {
			return nil, fmt.Errorf("kensa: read the safety record of %s: %w", ref.TxnID, err)
		}
		targetsOf[i] = engine.RestoreTargetsForRecord(rec, marker)
	}
	var holders []store.NewerUnrestorable
	for _, n := range found {
		older := refs
		if i, ok := member[n.TransactionID]; ok {
			older = refs[i+1:]
		}
		var targets []engine.RestoreTarget
		for _, ref := range older {
			targets = append(targets, targetsOf[member[ref.TxnID]]...)
		}
		holders = append(holders, engine.UnrestorableHolders([]store.NewerUnrestorable{n}, targets)...)
	}
	return holders, nil
}

// NotRestored returns the steps of txnID a manual rollback left in place
// because no rollback restores them, each as "step N (mechanism)", or nil.
func (s *Service) NotRestored(ctx context.Context, txnID uuid.UUID) ([]string, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	return s.store.NotRestored(ctx, txnID)
}

// MemberNotRestored is a member of a session that rollback --start does not
// roll back, and that may have changed the host and is not known to be
// restored (see [Service.MembersNotRestored]).
type MemberNotRestored struct {
	Ref    store.TxnRef
	Status string
	// Lines states, one per step or condition, only what the record shows.
	Lines []string
	// UnfinishedOnly is set when the only line is the one naming the run
	// as unfinished on the host and the status is not rollback_failed:
	// nothing else in the record says the member may have changed the host.
	UnfinishedOnly bool
}

// MembersNotRestored returns, newest first, the members of session sessID
// that are not in plan and may have changed the host while nothing records
// them restored:
//   - a recorded step of a mechanism no rollback restores (command_exec, grub,
//     crypto subpolicy), whatever its recorded success;
//   - a capturable step that no rollback restored (see
//     [store.SQLite.RestoredSteps]: a manual rollback's row, or the run's own
//     rollback in its evidence): a failed one may have written, an applied
//     one was not undone by its run's rollback;
//   - for a member that records no step and is not errored, a pre-state
//     marker of a step no rollback restores;
//   - a run that is unfinished on its host (see [store.SQLite.UnfinishedOn]),
//     with the command that finishes it, whatever its status;
//   - a rollback_failed status that none of the above explains.
//
// A refused member gets no step line: its one step declined before
// changing anything.
//
// An errored member that records no step gets no step or marker line: its
// run stopped before any step ran, or, in a legacy record, it is a demoted
// recovery whose marker is then not named. Only an unfinished run names it
// (its deadman timer may not be confirmed gone), and it is not named when
// its run is finished on the host.
//
// A member whose runtime-residue outcome is recorded has its files restored,
// so its capturable steps count as restored; so do those of a member whose
// kept-outputs partial the operator accepted as final, which --start lists
// as accepted. A manual step runs nothing on the host.
func (s *Service) MembersNotRestored(ctx context.Context, sessID uuid.UUID, plan []store.TxnRef) ([]MemberNotRestored, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	members, err := s.store.SessionMemberRecords(ctx, sessID)
	if err != nil {
		return nil, err
	}
	inPlan := map[uuid.UUID]bool{}
	for _, ref := range plan {
		inPlan[ref.TxnID] = true
	}
	unfinished := map[string]map[uuid.UUID]store.Unfinished{}
	var out []MemberNotRestored
	for _, m := range members {
		if inPlan[m.Ref.TxnID] {
			continue
		}
		var lines []string
		unfinishedOnly := false
		if m.Status != string(api.StatusErrored) || len(m.Steps) > 0 {
			if lines, err = s.recordLines(ctx, m); err != nil {
				return nil, err
			}
		}
		if _, ok := unfinished[m.HostID]; !ok {
			// Only the member's own transaction is looked up below, and it
			// always matches the host it recorded.
			found, err := s.store.UnfinishedOn(ctx, store.HostNames(m.HostID), uuid.Nil)
			if err != nil {
				return nil, err
			}
			unfinished[m.HostID] = map[uuid.UUID]store.Unfinished{}
			for _, u := range found {
				unfinished[m.HostID][u.TransactionID] = u
			}
		}
		if u, ok := unfinished[m.HostID][m.Ref.TxnID]; ok {
			route := fmt.Sprintf("its run is unfinished; run %s --txn %s to see what finishes it", store.KensaCommand(s.store.Path(), "rollback"), m.Ref.TxnID)
			if fr, ok := s.eng.(interface {
				FinishRoute(context.Context, store.Unfinished) string
			}); ok {
				route = "its run is unfinished: " + fr.FinishRoute(ctx, u)
			}
			// A rollback_failed member's own rollback failed: its status
			// says it may have changed the host, whatever its lines show.
			unfinishedOnly = len(lines) == 0 && m.Status != string(api.StatusRollbackFailed)
			lines = append(lines, route)
		}
		if len(lines) == 0 && m.Status == string(api.StatusRollbackFailed) {
			lines = append(lines, "its run's rollback did not complete (status rollback_failed); what it changed is not known to be restored")
		}
		if len(lines) > 0 {
			out = append(out, MemberNotRestored{Ref: m.Ref, Status: m.Status, Lines: lines, UnfinishedOnly: unfinishedOnly})
		}
	}
	return out, nil
}

// recordLines states, for member m, each step and pre-state marker its
// record shows may have changed the host and is not known to be restored.
// A refused member's step declined before changing anything, so it gets
// no line (for a step Kensa cannot capture, that rests on the handler, as
// the transaction's HostUnchanged does).
func (s *Service) recordLines(ctx context.Context, m store.MemberRecord) ([]string, error) {
	if m.Status == string(api.StatusRefused) {
		return nil, nil
	}
	restored, err := s.store.RestoredSteps(ctx, m.Ref.TxnID)
	if err != nil {
		return nil, err
	}
	residue, err := s.store.RuntimeResidueStanding(ctx, m.Ref.TxnID)
	if err != nil {
		return nil, err
	}
	// An accepted kept-outputs outcome is final as residue is; --start
	// lists such a member as accepted.
	_, accepted, err := s.store.AcceptedPartial(ctx, m.Ref.TxnID)
	if err != nil {
		return nil, err
	}
	residue = residue || accepted
	var lines []string
	for _, st := range m.Steps {
		name := fmt.Sprintf("step %d (%s)", st.Index, st.Mechanism)
		switch {
		case !st.Capturable && store.IsHostUnrestorable(st.Mechanism) && st.Success:
			lines = append(lines, name+" was not restored: no rollback restores it")
		case !st.Capturable && store.IsHostUnrestorable(st.Mechanism):
			lines = append(lines, name+" failed and may have changed the host; no rollback restores it")
		case !st.Capturable || restored[st.Index] || residue:
		case !st.Success:
			lines = append(lines, name+" failed and may have written; not known to be restored")
		default:
			lines = append(lines, name+" was applied and is not known to be restored")
		}
	}
	for _, st := range m.Markers {
		lines = append(lines, fmt.Sprintf("step %d (%s) may have run before its run stopped; no rollback restores it", st.Index, st.Mechanism))
	}
	return lines, nil
}

// UnrestorableAccepted returns the notes recorded for txnID by a manual
// rollback that proceeded past newer changes no rollback restores.
func (s *Service) UnrestorableAccepted(ctx context.Context, txnID uuid.UUID) ([]string, error) {
	if s.store == nil {
		return nil, fmt.Errorf("kensa: service has no store")
	}
	return s.store.UnrestorableAccepted(ctx, txnID)
}

// Close releases owned resources. Safe to call multiple times.
func (s *Service) Close() error {
	if s.store != nil {
		return s.store.Close()
	}
	return nil
}

// Default returns a fully-wired [Service]. The wiring opens a SQLite
// transaction log at storePath, constructs the standard transaction
// engine from internal/engine, and registers the SSH transport
// factory from internal/transport/ssh.
//
// All four [api.Config] backing fields — Engine, TransportFactory,
// Log, Verifier — are populated.
//
// Signing-key resolution (C-060):
//   - If KENSA_SIGNING_KEY env var is set, load the key at that
//     path via [evidence.LoadSigner]. The path points at a
//     PEM-encoded PKCS#8 Ed25519 .priv file, typically produced
//     by kensa-keygen.
//   - Otherwise, generate a fresh ephemeral keypair via
//     [evidence.Generate]. Useful for one-shot CLI runs and
//     tests; signatures from one run cannot be verified by
//     another because the private key isn't persisted.
//
// Production deployments wanting cross-invocation verifiability
// MUST set KENSA_SIGNING_KEY to a persistent kensa-keygen-
// produced .priv file.
//
// An empty storePath defaults to ".kensa/results.db" in the current
// working directory.
func Default(ctx context.Context, storePath string) (*Service, error) {
	return DefaultWithEngineOptions(ctx, storePath)
}

// DefaultWithEngineOptions is the option-aware variant of
// Default. Callers passing additional engine.Option values
// (e.g., engine.WithAgentClient for L-014b agent-mode
// dispatch) get an engine that composes those on top of the
// standard Store / Signer / Deadman / Events options.
//
// Default is preserved as a thin call into this function
// with no extra options so existing callers (OpenWatch,
// v1 consumers) work unchanged.
//
// L-014b deliverable per spec agent-cli-env-var C-01.
func DefaultWithEngineOptions(ctx context.Context, storePath string, engineOpts ...engine.Option) (*Service, error) {
	return defaultService(ctx, storePath, ssh.Factory{}, engineOpts...)
}

// DefaultWithTransportFactory is Default with the transport swapped:
// the standard engine / store / signer / scanner wiring, but every
// remote connection goes through the caller's tf instead of the
// bundled on-disk-key [ssh.Factory]. For embedders whose credential
// model the bundled factory cannot serve — e.g. an orchestrator
// (OpenWatch) that decrypts SSH credentials in memory only and
// implements [api.Transport] over its own SSH stack.
//
// Everything else matches [DefaultWithEngineOptions], including the
// KENSA_SIGNING_KEY handling and the engineOpts composition. A nil tf
// is rejected at construction.
//
// Embedders that only need the read-only scan path (no remediation,
// no transaction log) can avoid constructing the engine and store
// entirely: compose [api.New] directly with [NewScanner] and their
// TransportFactory.
func DefaultWithTransportFactory(ctx context.Context, storePath string, tf api.TransportFactory, engineOpts ...engine.Option) (*Service, error) {
	if tf == nil {
		return nil, fmt.Errorf("kensa: DefaultWithTransportFactory: nil TransportFactory")
	}
	return defaultService(ctx, storePath, tf, engineOpts...)
}

// defaultService is the shared builder behind Default,
// DefaultWithEngineOptions, and DefaultWithTransportFactory.
func defaultService(ctx context.Context, storePath string, tf api.TransportFactory, engineOpts ...engine.Option) (*Service, error) {
	if storePath == "" {
		storePath = store.DefaultPath
	}
	s, err := store.OpenSQLite(ctx, storePath)
	if err != nil {
		return nil, fmt.Errorf("kensa: open store: %w", err)
	}
	var signer *evidence.Signer
	if keyPath := os.Getenv("KENSA_SIGNING_KEY"); keyPath != "" {
		signer, err = evidence.LoadSigner(keyPath)
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("kensa: KENSA_SIGNING_KEY=%s: %w", keyPath, err)
		}
	} else {
		signer, err = evidence.Generate()
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("kensa: generate signing key: %w", err)
		}
	}
	bus := engine.NewInMemoryEventBus()

	// Standard option set; caller-supplied options appended
	// last so they can override (or compose with, e.g.,
	// WithAgentClient) the standard set.
	stdOpts := []engine.Option{
		engine.WithStore(storeAdapter{s}),
		// Fence live mutations against `kensa recover` on the same store: the
		// engine takes this lock SHARED while a recover takes it EXCLUSIVE
		// Keyed on the store path this service just opened.
		engine.WithRecoverLock(store.RecoverLockPath(storePath)),
		// Commands a refusal prints name this store.
		engine.WithStorePath(storePath),
		engine.WithDeadman(deadman.New(0, nil)),
		engine.WithSigner(signer),
		engine.WithEvents(bus),
		// Emit a transaction-phase record into the host's auditd
		// at each phase boundary. Best-effort — NewEmitter degrades to a
		// no-op when the AUDIT netlink socket can't be opened (no
		// privilege), so this never affects a transaction.
		engine.WithAuditEmitter(auditnl.NewEmitter()),
	}
	allOpts := make([]engine.Option, 0, len(stdOpts)+len(engineOpts))
	allOpts = append(allOpts, stdOpts...)
	allOpts = append(allOpts, engineOpts...)
	eng := engine.New(allOpts...)

	cfg := api.Config{
		StorePath:        storePath,
		Engine:           eng,
		TransportFactory: tf,
		Log:              s,
		Verifier:         signer,
		Scanner:          scan.New(eng),
	}
	k, err := api.New(cfg)
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("kensa: new: %w", err)
	}
	return &Service{Kensa: k, store: s, eventBus: bus, eng: eng}, nil
}

// storeAdapter bridges the [store.SQLite] type to the
// [engine.Store] interface. Both interfaces are structurally
// equivalent for the methods engine.Store requires; the adapter
// exists only to satisfy Go's nominal interface check at the engine's
// package boundary.
type storeAdapter struct {
	*store.SQLite
}

// PersistPreStates forwards to the underlying SQLite store.
func (a storeAdapter) PersistPreStates(ctx context.Context, txnID uuid.UUID, preStates []api.PreState) error {
	return a.SQLite.PersistPreStates(ctx, txnID, preStates)
}

// PersistResult forwards to the underlying SQLite store.
func (a storeAdapter) PersistResult(ctx context.Context, result *api.TransactionResult) error {
	return a.SQLite.PersistResult(ctx, result)
}

// LoadPreStates forwards to the underlying SQLite store.
func (a storeAdapter) LoadPreStates(ctx context.Context, txnID uuid.UUID) ([]api.PreState, error) {
	return a.SQLite.LoadPreStates(ctx, txnID)
}
