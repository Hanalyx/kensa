//go:build !linux

package ownedexec

import (
	"errors"
	"os"
)

type process struct{}

func selectMode() (mode, string, error) {
	return modeUnset, "", errors.New("ownedexec: Linux process ownership is required")
}
func prepare() error                                   { _, err := Probe(); return err }
func bindRoot(*os.Process) (*process, error)           { return nil, prepare() }
func (*process) close()                                {}
func (*process) stopTree() error                       { return prepare() }
func reapChildren(*failureHistory) (bool, bool, error) { return true, true, prepare() }

func (*process) rootExited() (bool, bool) { return false, false }
func (*process) observeExit() error       { return prepare() }
