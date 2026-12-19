package servicedisabled

import (
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/servicedbus"
)

// init registers the service_disabled handler with the global registry.
func init() {
	handler.Register(New())
	handler.RegisterRestorability(mechanism, servicedbus.Restorable)
	handler.RegisterEquivalence(mechanism, servicedbus.Equivalent)
}
