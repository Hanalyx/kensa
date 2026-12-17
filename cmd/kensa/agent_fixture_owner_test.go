package main

import (
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/agent/ownedexec"
)

// Run one top-level fixture in its own process. Subreaper mode persists
// for the process lifetime, and draining adopted children in a shared
// test binary could consume another test's exit status.
func inFixtureOwner(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS != "linux" {
		return true
	}
	args := []string{"-test.run=^" + t.Name() + "$", "-test.v", "-test.count=1", "-test.timeout=45s", "--", "fixture-owner"}
	if len(os.Args) == len(args)+2 && slices.Equal(os.Args[1:1+len(args)], args) && os.Args[len(os.Args)-1] == strconv.Itoa(os.Getppid()) {
		if err := ownedexec.Prepare(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := ownedexec.Quiesce(); err != nil {
				t.Fatal(err)
			}
		})
		return true
	}
	cmd := exec.Command(os.Args[0], append(args, strconv.Itoa(os.Getpid()))...)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" (") {
		t.Fatalf("isolated %s: %v\n%s", t.Name(), err, out)
	}
	return false
}
