package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// GateClearance records an operator's acknowledgment of one unfinished
// transaction, made on a machine its identity check told apart from the
// machine it changed. It admits work under the transaction's host name on
// that machine only; it restores, cancels and resolves nothing.
type GateClearance struct {
	// Observed is the identity of the machine the clearance was recorded
	// on, instance marker included.
	Observed *api.TargetIdentity `json:"observed"`
	At       time.Time           `json:"at"`
}

// Admits reports whether the clearance lets work proceed on the observed
// target beside the transaction that recorded recorded: the target is the
// cleared machine, marker included, and is told apart from the recorded
// one. A nil clearance or observation admits nothing.
func (c *GateClearance) Admits(recorded, observed *api.TargetIdentity) bool {
	return c != nil && targetid.ClearanceAdmits(recorded, c.Observed, observed)
}

// decodeClearance decodes a stored clearance. NULL is none. A value that
// does not decode, or lacks the observed identity, its marker or its time,
// is ErrUndecodable: a damaged clearance must not read as none, or as one
// that admits.
func decodeClearance(raw sql.NullString) (*GateClearance, error) {
	if !raw.Valid {
		return nil, nil
	}
	var c GateClearance
	if err := json.Unmarshal([]byte(raw.String), &c); err != nil {
		return nil, fmt.Errorf("store: invalid gate clearance: %w: %w", ErrUndecodable, err)
	}
	if c.Observed == nil || c.Observed.InstanceID == "" || c.At.IsZero() {
		return nil, fmt.Errorf("store: invalid gate clearance: %w: it lacks the observed identity, its instance marker or its time", ErrUndecodable)
	}
	return &c, nil
}

// RecordGateClearance records a clearance of id's admission gate for the
// observed machine. It writes only the clearance: the transaction stays
// unfinished, with its flags, pending steps and legs unchanged. It refuses,
// writing nothing, unless id is unfinished under host and observed carries
// an instance marker.
func (s *SQLite) RecordGateClearance(ctx context.Context, id uuid.UUID, host string, observed *api.TargetIdentity) error {
	if observed == nil || observed.InstanceID == "" {
		return errors.New("store: a gate clearance needs the observed identity with its instance marker")
	}
	b, err := json.Marshal(GateClearance{Observed: observed, At: time.Now().UTC()})
	if err != nil {
		return fmt.Errorf("store: encode gate clearance: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.busy(err)
	}
	defer func() { _ = tx.Rollback() }()
	// The operator names the host the transaction recorded: this selects
	// the transaction, so a host id match does not stand in for the name.
	found, err := unfinishedOn(ctx, tx, HostNames(host), uuid.Nil)
	if err != nil {
		return err
	}
	held := false
	for _, u := range found {
		held = held || u.TransactionID == id
	}
	if !held {
		return fmt.Errorf("store: %s is not an unfinished transaction on host %q, so there is no gate to clear", id, host)
	}
	result, err := tx.ExecContext(ctx, `UPDATE transaction_resolution SET identity_clearance_json=? WHERE txn_id=? AND resolved=0`, string(b), id.String())
	if err != nil {
		return fmt.Errorf("store: record gate clearance: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("store: record gate clearance: %s has no unresolved safety record (%d rows, %v)", id, n, err)
	}
	return tx.Commit()
}
