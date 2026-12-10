// Package hostident carries a library caller's identity for the host it
// names from the api package to the engine, without adding to the api
// surface. The api's Rollback entry points set it from the caller's
// HostConfig; the engine adds it to the keys a manual rollback holds and is
// held by. Nothing else sets it.
package hostident

import "context"

// Caller is the identity a library caller gave the host: the host name it
// connects to and the unique id it assigned the host. Either may be empty.
type Caller struct {
	Hostname string
	HostUUID string
}

type callerKey struct{}

// WithCaller returns a context that carries c.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// From returns the caller identity ctx carries, or the zero Caller.
func From(ctx context.Context) Caller {
	c, _ := ctx.Value(callerKey{}).(Caller)
	return c
}
