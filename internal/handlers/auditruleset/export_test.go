package auditruleset

import (
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// OutputsReadCmd is the command that reads the augenrules outputs.
var OutputsReadCmd = outputsReadCmd

// steadyOutputs is a host whose audit.rules exists and whose
// audit.rules.prev does not, as a fake transport reports it on every read.
var steadyOutputs = []outputState{
	{Path: compiledRules, Existed: true, Content: "-D\n", Sum: sum("-D\n"), Mode: "640", UID: "0", GID: "0", Label: "system_u:object_r:auditd_etc_t:s0"},
	{Path: previousRules},
}

// SteadyOutputsStdout is what OutputsReadCmd prints on that host.
const SteadyOutputsStdout = "KENSA_PRESENT 640 0 0 system_u:object_r:auditd_etc_t:s0\nLUQK\nKENSA_END\nKENSA_ABSENT"

// SteadyRollbackStdout is what the rollback script prints on that host when
// nothing but this transaction touched the outputs.
var SteadyRollbackStdout = "KENSA_OUT " + steadyOutputs[0].identity() + "|" + steadyOutputs[0].identity() + "|" + absentState + "|" + steadyOutputs[0].Sum + "|" + steadyOutputs[0].Sum + "|" + absentState + "|yes\nKENSA_DONE"

// IsRollbackScript reports whether cmd is a rollback that handles the
// augenrules outputs.
func IsRollbackScript(cmd string) bool { return strings.Contains(cmd, "printf 'KENSA_OUT ") }

// StubSteadyOutputs answers every read of the augenrules outputs in results
// with that host, so a rollback finds them as capture recorded them.
func StubSteadyOutputs(results map[string]*api.CommandResult) {
	results[outputsReadCmd] = &api.CommandResult{Stdout: SteadyOutputsStdout}
}

// WithSteadyOutputs adds the record of that host to a hand-built pre-state.
func WithSteadyOutputs(data map[string]interface{}) map[string]interface{} {
	data[outputsKey] = outputsData(steadyOutputs)
	return data
}

// Sum is the digest the record and the rollback script use.
func Sum(content string) string { return sum(content) }

// LabelFunc defines kensa_label, the shell read of an output's SELinux label.
const LabelFunc = labelFunc

// ValidLabel is the Go side of kensa_label's grammar.
var ValidLabel = validLabel
