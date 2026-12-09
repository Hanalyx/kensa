package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// TargetIdentity identifies the machine a transaction changed. It is
// recorded at PREPARE and compared before recovery, kensa recover, kensa
// rollback and [Kensa.RollbackCheckedTarget] write captured pre-state back
// to a target. [Kensa.Rollback] does not compare it.
//
// A hostname alone does not identify a machine: the same name can reach a
// different machine on another port, behind NAT or after reassignment.
// Host keys and machine-id alone do not either, because images and clones
// often bake both in. InstanceID is the strong part: a UUID Kensa writes
// once to /var/lib/kensa/instance-id on the target. An image or clone taken
// after Kensa wrote the marker carries it too, so remove
// /var/lib/kensa/instance-id, with the machine-id and SSH host keys, before
// imaging a machine Kensa changed.
type TargetIdentity struct {
	// InstanceID is the content of /var/lib/kensa/instance-id.
	InstanceID string `json:"instance_id"`
	// MachineID is /etc/machine-id, or /var/lib/dbus/machine-id when the
	// first is unreadable. Empty when neither could be read.
	MachineID string `json:"machine_id,omitempty"`
	// HostKeysSHA256 is a hex sha256 over the sorted "type blob" pairs of
	// the target's /etc/ssh/ssh_host_*_key.pub files. Empty when there are
	// none, and when any of them, or /etc/ssh itself, could not be read: a
	// digest over part of the keys would read as different keys.
	HostKeysSHA256 string `json:"host_keys_sha256,omitempty"`
	// HostKeysUnreadable is true when a host public key file, or /etc/ssh
	// itself, exists but could not be read by the probing account, or a key
	// file is malformed. HostKeysSHA256 is then empty.
	HostKeysUnreadable bool `json:"host_keys_unreadable,omitempty"`
}

// TargetIdentityClass classifies a target-identity refusal.
type TargetIdentityClass string

const (
	// TargetMismatch: the connected target is, or may be, a different
	// machine from the one the transaction changed. With no token: the
	// recorded instance marker is absent, the marker differs from the
	// recorded one, or the machine-id differs from the recorded one. With a
	// token: the instance marker matches and the SSH host keys differ from
	// the recorded ones while the machine-id matches, cannot be read now,
	// or was never recorded, as after a key rotation on the same machine.
	TargetMismatch TargetIdentityClass = "target_mismatch"
	// TargetUnverified: the target cannot be shown to be the machine. The
	// instance marker exists but cannot be read (no token is offered, with
	// or without a record; read it with privilege); the transaction
	// recorded no identity (a token is offered, whatever else the target
	// answered); the target answered the identity read without an identity,
	// including output without its end line, for a transaction that
	// recorded one (no token); or the marker matches but a recorded part
	// (the machine-id, the host keys) cannot be read now (a token is
	// offered).
	TargetUnverified TargetIdentityClass = "target_unverified"
	// TargetProbeUnknown: the identity probe did not complete: a transport
	// failure, a nil result, a negative exit status or exit 255. Retry; no
	// token is offered.
	TargetProbeUnknown TargetIdentityClass = "target_probe_unknown"
)

// ErrTargetMismatch matches a [*TargetIdentityError] whose class is
// [TargetMismatch].
var ErrTargetMismatch = errors.New("kensa: target identity mismatch")

// ErrTargetUnverified matches a [*TargetIdentityError] whose class is
// [TargetUnverified] or [TargetProbeUnknown]. It is also returned when the
// configured engine cannot check target identity at all.
var ErrTargetUnverified = errors.New("kensa: target identity unverified")

// TargetIdentityError is returned when Kensa refuses to compensate a stored
// transaction because it cannot establish that the connected target is the
// machine the transaction changed. The refusal happens before any
// restoration, and before any store write except one: a recovery
// acknowledgment refused as a different machine may record a gate
// clearance in the store. Two refusals can follow a write of Kensa's
// instance marker to the target: that clearance creates the marker on the
// connected machine first if it has none, and in agent mode an accepted
// token for a machine without one writes it before a refusal that comes
// later in that run.
//
// Token, when non-empty, may be passed back as
// [RollbackTargetOptions.AcceptTarget] to accept this one observation for
// this one transaction. The token is a binding between the transaction, the
// recorded identity and the observed identity. It is not a secret and not an
// authorization: anyone holding the refusal can compute it. Its purpose is
// that an acceptance cannot be reused for another transaction or silently
// cover a target whose observed identity changed after the refusal. When the
// transaction recorded no identity and the target answered without one, there
// is no observation to bind: the token is the same for every such target, so
// it accepts any of them for that transaction.
type TargetIdentityError struct {
	// TransactionID is the refused transaction.
	TransactionID uuid.UUID
	// Class is the refusal classification.
	Class TargetIdentityClass
	// Recorded is the identity stored for the transaction; nil when none
	// was recorded.
	Recorded *TargetIdentity
	// Observed is the identity read from the connected target; nil when
	// the probe could not establish one.
	Observed *TargetIdentity
	// Token is the acceptance binding, or empty when no override is
	// offered for this classification.
	Token string
	// Reason is a human-readable explanation.
	Reason string
}

// Error implements error.
func (e *TargetIdentityError) Error() string {
	s := fmt.Sprintf("%s: transaction %s: %s", e.Class, e.TransactionID, e.Reason)
	if e.Token != "" {
		s += "; override token " + e.Token + " accepts this observation for this transaction only"
	}
	return s
}

// Is matches [ErrTargetMismatch] or [ErrTargetUnverified] by class.
func (e *TargetIdentityError) Is(target error) bool {
	switch target {
	case ErrTargetMismatch:
		return e.Class == TargetMismatch
	case ErrTargetUnverified:
		return e.Class == TargetUnverified || e.Class == TargetProbeUnknown
	}
	return false
}

// RollbackTargetOptions configures [Kensa.RollbackCheckedTarget]. The zero
// value is strict: any identity refusal is returned.
type RollbackTargetOptions struct {
	// AcceptTarget is a token from a previous [TargetIdentityError] for the
	// same transaction. It is honored only when the current observation
	// produces the same token; it overrides target identity only, never a
	// quiescence or retained-deadman refusal.
	AcceptTarget string
}

// TargetCheckedRollbacker is implemented by an [Engine] that can verify
// target identity before a manual rollback. [Kensa.RollbackCheckedTarget]
// refuses with [ErrTargetUnverified] when the configured engine does not
// implement it.
type TargetCheckedRollbacker interface {
	RollbackTransactionChecked(ctx context.Context, transport Transport, record *TransactionRecord, opts RollbackTargetOptions) (*RollbackResult, error)
}
