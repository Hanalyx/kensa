package packageabsent

import (
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/pkgstate"
)

// init registers the package_absent handler with the global registry.
func init() {
	handler.Register(New())
	handler.RegisterEquivalence(mechanism, pkgstate.ComparableRemoval)
}
