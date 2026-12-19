package aptpresent

import (
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/pkgstate"
)

func init() {
	handler.Default().Register(New())
	// The install plan is a prediction, not host state: the read-back
	// compares everything else, the whole package database included.
	handler.RegisterEquivalence(mechanism, pkgstate.ComparableInstall)
}
