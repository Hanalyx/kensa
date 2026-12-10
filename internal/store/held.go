package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// QuiescenceUnknownError refuses the recording of a manual rollback of a
// transaction whose remote quiescence is unknown. The transaction holds its
// own host until kensa recover acknowledges it: errors.Is(err,
// [api.ErrHostHeld]) holds, and errors.As reaches an *[api.HostHeldError] of
// kind [api.HoldUnfinished] naming it.
type QuiescenceUnknownError struct {
	// TransactionID is the transaction refused.
	TransactionID uuid.UUID
	// Host is the host it recorded, or empty when that could not be read.
	Host string
	// HostUUID is the host id it recorded, or empty.
	HostUUID string
	msg      string
}

func (e *QuiescenceUnknownError) Error() string { return e.msg }

// Is reports that the refusal is a hold ([api.ErrHostHeld]).
func (e *QuiescenceUnknownError) Is(target error) bool { return target == api.ErrHostHeld }

// As sets an *[api.HostHeldError] target to the refusal's kind, holder and
// text.
func (e *QuiescenceUnknownError) As(target any) bool {
	p, ok := target.(**api.HostHeldError)
	if !ok {
		return false
	}
	*p = &api.HostHeldError{Kind: api.HoldUnfinished, Holders: []api.HostHolder{{TransactionID: e.TransactionID, Host: e.Host, HostUUID: e.HostUUID}}, Detail: e.msg}
	return true
}

// quiescenceUnknown is the [QuiescenceUnknownError] for txnID, naming the
// recover command that acknowledges it against this store. It reads the
// transaction's host and host id in tx; a failed read leaves the host out
// of the command, which then needs the operator's --host.
func (s *SQLite) quiescenceUnknown(ctx context.Context, tx *sql.Tx, txnID uuid.UUID) error {
	var host, hostUUID sql.NullString
	_ = tx.QueryRowContext(ctx, `SELECT host_id, `+uniqueIDColumn+` FROM transactions WHERE id = ?`, txnID.String()).Scan(&host, &hostUUID)
	command := fmt.Sprintf("%s --txn %s --acknowledge-quiescence", KensaCommand(s.path, "recover"), txnID)
	if host.String != "" {
		command = fmt.Sprintf("%s --host %s --txn %s --acknowledge-quiescence", KensaCommand(s.path, "recover"), host.String, txnID)
	}
	return &QuiescenceUnknownError{TransactionID: txnID, Host: host.String, HostUUID: hostUUID.String,
		msg: fmt.Sprintf("manual rollback refused: quiescence unknown for %s; %s, then use %s", txnID, QuiescenceAcknowledgmentPrecondition, command)}
}
