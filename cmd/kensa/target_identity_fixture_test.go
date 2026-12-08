package main

import (
	"strings"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/targetid"
)

// cliFixtureIdentity is the identity the target-identity probe observes on
// an ssh stand-in that answers it with cliProbeCase. A journal entry a test
// recovers through such a stand-in records it.
func cliFixtureIdentity() *api.TargetIdentity {
	return engine.FakeObservedIdentity(engine.FakeTargetIdentity)
}

// cliProbeCase is a shell case statement for an ssh stand-in whose remote
// command is in $last. It answers a target-identity probe as the fixture
// machine and exits, so the probe never runs on this machine's own shell.
// Place it before any case that records or runs the command.
func cliProbeCase() string {
	return cliProbeCaseAs(engine.FakeTargetIdentity)
}

// cliProbeCaseAs is cliProbeCase for a stand-in that answers the probe as
// the machine id, so it can stand for another machine than the fixture's.
// The journal entry of that machine records engine.FakeObservedIdentity(id).
func cliProbeCaseAs(id api.TargetIdentity) string {
	out := engine.FakeProbeResult(targetid.ProbeTag+" read", &id).Stdout
	if strings.ContainsAny(out, "'") || strings.ContainsAny(targetid.ProbeTag, "'*?[") {
		panic("fixture probe answer needs quoting")
	}
	return "case \"$last\" in *'" + targetid.ProbeTag + "'*) printf '%s\\n' '" + out + "'; exit 0;; esac\n"
}
