package packagepresent

import (
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/pkgstate"
)

// init registers the package_present handler with the global registry.
func init() {
	handler.Register(New())
	// The install plan is a prediction, not host state: the read-back
	// compares everything else, the whole package database included.
	handler.RegisterEquivalence(mechanism, pkgstate.ComparableInstall)
}
