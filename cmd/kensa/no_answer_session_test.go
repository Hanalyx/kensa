package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshtest"
)

// A remediate pre-check that gets no answer over SSH (ssh exits 255) applies
// nothing and records no transaction. Grouping the run into a session must
// not then report the missing record as a storage failure: the run says why
// the rule errored, and nothing about attaching it. The same holds for a rule
// the platform gate skips, which also never reaches the engine.
//
// The stand-in answers the OS read from this machine's /etc/os-release,
// fails every capability probe without running it, and loses the rule's
// check.
//
// @spec ssh-connection
// @ac AC-13
func TestARefusedPreCheckRecordsNothingAndWarnsNothingAboutIt(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-13")
	t.Run("pre-check got no answer", func(t *testing.T) { refusedPreCheckRun(t, "", "ERROR") })
	// No OS family is named "kensa-fixture", so the gate skips the rule on
	// any host.
	t.Run("platform gate", func(t *testing.T) {
		refusedPreCheckRun(t, "platforms:\n  - family: kensa-fixture\n", "SKIP")
	})
}

func refusedPreCheckRun(t *testing.T, platforms, status string) {
	t.Helper()
	dir := t.TempDir()
	rule := filepath.Join(dir, "lost.yml")
	if err := os.WriteFile(rule, []byte(`id: kn-lost-precheck
title: Lost pre-check
description: The check's command gets no answer.
rationale: Fixture.
severity: low
category: system
tags: [fixture]
`+platforms+`references:
  nist_800_53: ["AC-8"]
implementations:
  - default: true
    check:
      method: command
      run: "echo kensa-lost-probe"
      expected_stdout: "kensa-lost-probe"
    remediation:
      mechanism: file_content
      path: "/nonexistent/kensa-fixture"
      content: "x\n"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\n" + sshtest.MasterShell + "kensa_master \"$@\"\nfor arg do last=$arg; done\nkensa_unwrap\n" +
		"case \"$last\" in *os-release*) exec sh -c \"$last\";; *kensa-lost-probe*) exit 255;; esac\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	t.Setenv("KENSA_NO_AGENT", "1")
	t.Setenv("KENSA_SIGNING_KEY", "")
	t.Setenv("HOME", t.TempDir())

	_, stdout, stderr := runCLIAll(t, "--db", filepath.Join(dir, "k.db"), "remediate",
		"--host", "fixture.invalid", "--rule", rule)
	if !strings.Contains(stdout, status) || !strings.Contains(stdout, "kn-lost-precheck") {
		t.Fatalf("the rule is not reported %s:\nstdout:\n%s\nstderr:\n%s", status, stdout, stderr)
	}
	for _, w := range []string{"attach", "could not be attached", "no transaction with id"} {
		if strings.Contains(stderr, w) {
			t.Errorf("stderr reports a storage failure for a transaction that was never recorded (%q):\n%s", w, stderr)
		}
	}
}
