package api

import (
	"context"

	"github.com/google/uuid"
)

type acceptedUnrestorableKey struct{}

// WithAcceptedUnrestorable returns a context under which a manual rollback
// proceeds past newer transactions that hold a change no rollback restores,
// when ids names exactly the transactions the refusal named (see
// [Kensa.Rollback]). A
// rollback that proceeds this way may write over those changes, and its
// result is a partial restore naming them, never a success. The CLI sets
// it from --accept-unrestorable.
func WithAcceptedUnrestorable(ctx context.Context, ids ...uuid.UUID) context.Context {
	cp := append([]uuid.UUID(nil), ids...)
	return context.WithValue(ctx, acceptedUnrestorableKey{}, cp)
}

// AcceptedUnrestorable returns the transactions accepted by
// [WithAcceptedUnrestorable], or nil.
func AcceptedUnrestorable(ctx context.Context) []uuid.UUID {
	ids, _ := ctx.Value(acceptedUnrestorableKey{}).([]uuid.UUID)
	return ids
}
