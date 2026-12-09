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
// as after a PREPARE marker write. An interrupted transaction refuses new
// work, so the binding refuses before its marker write and the recovery
// is the one an unmarked host gets. A gate clearance admits only the exact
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
	// mode is how the target was marked before the older transaction is
	// rolled back or recovered: "bind" by a remediate binding, "prepare" by
	// a PREPARE marker write, "none" not at all.
	run := func(t *testing.T, op, mode string) outcome {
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
		switch mode {
		case "bind":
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
			// An unfinished entry refuses new work before the marker
			// write; a terminal one does not, and the binding marks once.
			writes := 1
			if op == "recover" {
				writes = 0
			}
			if (a.markerValue(t) != "") != (writes == 1) || len(a.preparesSent(t)) != writes {
				t.Fatalf("the binding wrote the marker %d times, want %d:\n%s", len(a.preparesSent(t)), writes, errOut)
			}
			if writes == 0 && !strings.Contains(errOut, remediateNotStarted) {
				t.Fatalf("a binding refused before the marker write does not say nothing was changed:\n%s", errOut)
			}
			if after := storeRows(t, dbPath); after != before {
				t.Fatalf("the binding changed the store:\n%s\nbefore:\n%s\nafter:\n%s", errOut, before, after)
			}
		case "prepare":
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
			// A terminal transaction's host is marked by the binding, as a
			// PREPARE would mark it; an interrupted one's host is refused
			// before the write, as if no remediation had run.
			baseline := "prepare"
			if op == "recover" {
				baseline = "none"
			}
			want, viaBind := run(t, op, baseline), run(t, op, "bind")
			if viaBind != want {
				t.Fatalf("the binding changed the %s of an older unmarked transaction:\nwith the marker by %s: %+v\nafter the binding: %+v", op, baseline, want, viaBind)
			}
			if !viaBind.refused || !viaBind.followed || viaBind.files != "before-0\n" {
				t.Fatalf("an older transaction that recorded no identity is not refused, then restored with its token, after the binding's marker write: %+v", viaBind)
			}
		})
	}
}
