package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// A rule the CLI cannot load because a variable it uses is undeclared is
// skipped with no reason. The rule cannot be decoded, so the CLI cannot tell
// whether its platforms cover the host; configuration_required would put a
// rule for another OS in scope. The probe declares rhel only, the case where
// that claim is wrong on an Ubuntu host.
//
// @spec scan-compliance-outcome
// @ac AC-15
func TestUndeclaredVariableSkipGivesNoReason(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-15", func(t *testing.T) {
		dir := t.TempDir()
		body := `id: probe-undeclared-reason
title: Probe
description: >
  Probe.
rationale: >
  Probe.
severity: low
category: access-control
tags: [probe]
platforms:
  - family: rhel
    min_version: 8
implementations:
  - default: true
    check:
      method: command
      run: "echo {{ a_variable_no_tier_declares }}"
      expected_exit: 0
`
		if err := os.WriteFile(filepath.Join(dir, "probe.yml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		_, skipped, err := loadRulesFromDirOrFiles(dir, nil, nil)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if len(skipped) != 1 {
			t.Fatalf("want one skipped outcome, got %d", len(skipped))
		}
		if got := skipped[0]; got.Status != api.ComplianceSkipped || got.SkipReason != api.SkipUnspecified || got.Err != nil {
			t.Errorf("got %s/%q err=%v, want skipped with no reason", got.Status, got.SkipReason, got.Err)
		}
	})
}
