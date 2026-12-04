package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// @spec recovery-replay
// @ac AC-13
func TestRecoverClearanceFlagsBeforeOpen(t *testing.T) {
	t.Log("// @spec recovery-replay\n// @ac AC-13")
	for _, flags := range [][]string{
		{"--acknowledge-quiescence"},
		{"--txn", "11111111-1111-4111-8111-111111111111"},
		{"--txn", "bad", "--acknowledge-quiescence"},
		{"--txn", "all", "--acknowledge-quiescence"},
		{"--txn", "00000000-0000-0000-0000-000000000000", "--acknowledge-quiescence"},
	} {
		t.Run(flags[0]+"-"+flags[len(flags)-1], func(t *testing.T) {
			dir := t.TempDir()
			db := filepath.Join(dir, "must-not-open.db")
			args := append([]string{"--host", "must-not-connect.invalid"}, flags...)
			err := runRecover(context.Background(), db, args)
			if err == nil {
				t.Fatal("invalid clearance admitted")
			}
			// UsageError is inspected by the existing CLI exit mapping.
			if !IsUsageError(err) {
				t.Fatalf("not a usage error: %v", err)
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Fatalf("invalid syntax opened files: %v %v", files, err)
			}
		})
	}
}
