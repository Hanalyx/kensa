package handler

import (
	"context"

	"github.com/Hanalyx/kensa/api"
)

// DeadmanRollbacker is implemented by a handler whose Rollback reads the
// host before it decides what to change, so a dry run against a transport
// that records commands cannot stand for it. The deadman calls
// DeadmanRollback instead: it must run on transport only the commands a
// rollback script can carry out on the host without Kensa, built from pre
// alone. It returns an error when no such commands can be built.
type DeadmanRollbacker interface {
	DeadmanRollback(ctx context.Context, transport api.Transport, pre *api.PreState) error
}
