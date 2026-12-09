package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/dispatcher"
	"github.com/Hanalyx/kensa/internal/engine"
)

// The remediation binding writes the instance marker an unmarked target
// lacks, which main's first PREPARE writes. The store holds no identity
// without a marker, so an older transaction from that target recorded no
// identity at all. It then meets the same rules for
// manual rollback and recovery whichever write marked the machine: the
// outcome, the files and the store are the same after the binding's write
// as after a PREPARE marker write. A gate clearance admits only the exact
// marked machine it was recorded on (ClearanceAdmits), and a record without
// a marker is never clearable, so the binding's write admits nothing the
// PREPARE write would not.
//
// @spec target-identity
// @ac AC-26
func TestCLIMarkFirstMatchesAPrepareMarkerWriteForOlderTransactions(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-26")
	ctx := context.Background()
	uuidRE := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	tokenRE := regexp.MustCompile(`kt1-[0-9a-f]+`)
	type outcome struct {
		refused      bool
		text         string
		followed     bool
		followedText string
		files        string
		status       api.TransactionStatus
	}
	run := func(t *testing.T, op string, viaBind bool) outcome {
		var dbPath string
		var paths []string
		var ids []uuid.UUID
		if op == "rollback" {
			dbPath, paths, ids, _ = committedFixture(t, []*api.TargetIdentity{nil}, false)
		} else {
			dbPath, paths, ids, _ = interruptedFixture(t, []*api.TargetIdentity{nil}, false)
		}
		dir := filepath.Dir(dbPath)
		a := newMarkRoute(t, dir, "a", unmarkedFixture())
		installMarkRoutes(t, dir, a, a)
		if viaBind {
			rules := filepath.Join(dir, "rules")
			if err := os.MkdirAll(rules, 0o700); err != nil {
				t.Fatal(err)
			}
			writeMinimalRule(t, rules, "a.yml", "rule-a")
			before := storeRows(t, dbPath)
			// The agent does not start, so the run stops right after the
			// binding (or at its admission check), with only the marker
			// written.
			old := openAgent
			openAgent = func(context.Context, api.Transport, string, dispatcher.Options) (engine.AgentClient, func(), error) {
				return nil, nil, errors.New("fixture: the agent does not start")
			}
			_, _, errOut := runCLICapture(t, "--db", dbPath, "remediate", "--host", "fixture.invalid", "--user", "fixture", "--rules-dir", rules)
			openAgent = old
			if a.markerValue(t) == "" || len(a.preparesSent(t)) != 1 {
				t.Fatalf("the binding did not mark the target once:\n%s", errOut)
			}
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the binding changed the store:\n%s\nbefore:\n%s\nafter:\n%s", errOut, before, after)
			}
		} else {
			a.mark(t, uuid.NewString())
		}
		installFakeAgent(t)
		args := []string{"--txn", ids[0].String(), "--host", "fixture.invalid", "--user", "fixture"}
		var err error
		stderr := captureStderr(t, func() {
			if op == "rollback" {
				err = runRollback(ctx, dbPath, append(append([]string{}, args...), "--quiet"))
			} else {
				err = runRecover(ctx, dbPath, args[2:])
			}
		})
		o := outcome{refused: err != nil}
		if err != nil {
			o.text = tokenRE.ReplaceAllString(uuidRE.ReplaceAllString(err.Error(), "<id>"), "<token>")
		}
		// Follow C's rule for a transaction that recorded no identity: the
		// printed token accepts this observation for it.
		token := tokenRE.FindString(stderr)
		if token == "" && err != nil {
			token = tokenRE.FindString(err.Error())
		}
		if token == "" {
			t.Fatalf("no override token was offered:\n%v\n%s", err, stderr)
		}
		err = nil
		_ = captureStderr(t, func() {
			if op == "rollback" {
				err = runRollback(ctx, dbPath, append(append([]string{}, args...), "--accept-target", token, "--quiet"))
			} else {
				err = runRecover(ctx, dbPath, append(append([]string{}, args...), "--accept-target", token))
			}
		})
		o.followed = err == nil
		if err != nil {
			o.followedText = tokenRE.ReplaceAllString(uuidRE.ReplaceAllString(err.Error(), "<id>"), "<token>")
		}
		if op == "rollback" {
			o.status = statuses(t, dbPath, ids)[0]
		}
		var b strings.Builder
		for _, p := range paths {
			c, _ := os.ReadFile(p)
			b.Write(c)
		}
		o.files = b.String()
		return o
	}
	for _, op := range []string{"rollback", "recover"} {
		t.Run(op, func(t *testing.T) {
			viaPrepare, viaBind := run(t, op, false), run(t, op, true)
			if viaBind != viaPrepare {
				t.Fatalf("the binding's marker write changed the %s of an older unmarked transaction:\nafter a PREPARE write: %+v\nafter the binding: %+v", op, viaPrepare, viaBind)
			}
			if !viaBind.refused || !viaBind.followed || viaBind.files != "before-0\n" {
				t.Fatalf("an older transaction that recorded no identity is not refused, then restored with its token, after the binding's marker write: %+v", viaBind)
			}
		})
	}
}
