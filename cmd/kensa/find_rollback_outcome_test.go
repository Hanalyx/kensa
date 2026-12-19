package main

import (
	"context"
	"fmt"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/filepermissions"
)

// A find-based rollback that leaves members unrestored is a failed rollback:
// the outcome classification kensa rollback --start uses counts it as failed,
// not as "partial, disk reverted".
//
// @spec handler-file-permissions
// @ac AC-12
func TestFindRollback_UnrestoredMembersClassifyAsFailed(t *testing.T) {
	t.Run("handler-file-permissions/AC-12", func(t *testing.T) {})
	bin := t.TempDir()
	for name, body := range map[string]string{
		"chown": "exit 0",
		"chmod": `case "$2" in *fail-here*) echo "chmod: forced failure" >&2; exit 1 ;; esac; exit 0`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	dir := t.TempDir()
	files := make([]interface{}, 4)
	for i := range files {
		name := fmt.Sprintf("f%d", i)
		if i == 2 {
			name = "fail-here"
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		files[i] = map[string]interface{}{"path": p, "mode": "644", "owner": "x", "group": "x",
			"uid": strconv.Itoa(os.Getuid()), "gid": strconv.Itoa(os.Getgid())}
	}
	pre := &api.PreState{Mechanism: "file_permissions", Capturable: true,
		Data: map[string]interface{}{"find_based": true, "find_paths": []interface{}{dir}, "files": files}}
	res, err := filepermissions.New().Rollback(context.Background(), local.New(), pre)
	if err != nil {
		t.Fatal(err)
	}
	// The restore itself ran and stopped at the third member: this is not a
	// refusal before any change.
	if !strings.Contains(res.Detail, "restored 2 of 4 file(s)") || !strings.Contains(res.Detail, "the remaining 2 file(s) are not restored") {
		t.Fatalf("the detail must name the unrestored count: %q", res.Detail)
	}
	outcome, entry := classifyRollbackOutcome("rule-x", res, nil)
	if outcome != rollbackFailed || entry.Success || entry.Partial {
		t.Fatalf("an unrestored member must classify as failed; got outcome %v, entry %+v (detail %q)", outcome, entry, res.Detail)
	}
}
