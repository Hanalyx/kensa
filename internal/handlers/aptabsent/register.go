package aptabsent

import (
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/pkgstate"
)

func init() {
	handler.Default().Register(New())
	handler.RegisterEquivalence(mechanism, pkgstate.ComparableRemoval)
}
