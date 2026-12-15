// Command-line checks for the agent subcommand.
package main

import (
	"strings"
	"testing"
)

// @spec cli-agent-placeholder
// @ac AC-01
func TestRunAgent_NoFlagsIsUsageError(t *testing.T) {
	t.Log("// @spec cli-agent-placeholder")
	t.Log("// @ac AC-01")
	exit := runCLI([]string{"agent"})
	if exit != 2 {
		t.Errorf("kensa agent (no flags) should exit 2; got %d", exit)
	}
	_, stderr := captureRunCLI([]string{"agent"}, t)
	if !strings.Contains(stderr, "--stdio") {
		t.Errorf("error should mention --stdio; got:\n%s", stderr)
	}
}

// @spec cli-agent-placeholder
// @ac AC-03
func TestRunAgent_HelpDisclosesWireProtocol(t *testing.T) {
	t.Log("// @spec cli-agent-placeholder")
	t.Log("// @ac AC-03")
	for _, argv := range [][]string{
		{"agent", "--help"},
		{"agent", "-h"},
	} {
		exit := runCLI(argv)
		if exit != 0 {
			t.Errorf("runCLI(%v) = %d, want 0", argv, exit)
		}
	}
	stdout, _ := captureRunCLI([]string{"agent", "--help"}, t)
	for _, want := range []string{
		"stdin",
		"stdout",
		"length-prefixed",
		"Track L",
		"dispatches typed requests",
		"HeartbeatAck",
		"correlation_id",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("agent --help should disclose %q; got:\n%s", want, stdout)
		}
	}
}

// @spec cli-agent-placeholder
// @ac AC-04
func TestRunAgent_UnknownFlagRejected(t *testing.T) {
	t.Log("// @spec cli-agent-placeholder")
	t.Log("// @ac AC-04")
	exit := runCLI([]string{"agent", "--bogus"})
	if exit != 2 {
		t.Errorf("kensa agent --bogus should exit 2; got %d", exit)
	}
}

// @spec cli-agent-placeholder
// @ac AC-05
func TestPrintUsage_ListsAgent(t *testing.T) {
	t.Log("// @spec cli-agent-placeholder")
	t.Log("// @ac AC-05")
	stdout, _ := captureRunCLI([]string{"--help"}, t)
	if !strings.Contains(stdout, "agent") {
		t.Errorf("kensa --help should list 'agent'; got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "stdio agent") {
		t.Errorf("agent line should describe the stdio role; got:\n%s", stdout)
	}
}
