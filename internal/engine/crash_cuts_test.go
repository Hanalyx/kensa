package engine_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/store"
)

type crashStore struct {
	*store.SQLite
	cut string
}

func (s crashStore) PrepareTransaction(ctx context.Context, e api.JournalEntry, pre []api.PreState) error {
	if s.cut == "before-prepare" {
		os.Exit(77)
	}
	return s.SQLite.PrepareTransaction(ctx, e, pre)
}

func (s crashStore) PrepareAdmitted(ctx context.Context, e api.JournalEntry, pre []api.PreState, keys []string) error {
	if s.cut == "before-prepare" {
		os.Exit(77)
	}
	return s.SQLite.PrepareAdmitted(ctx, e, pre, keys)
}
func (s crashStore) MarkQuiescenceUnknown(ctx context.Context, id uuid.UUID, r store.Resolution) error {
	err := s.SQLite.MarkQuiescenceUnknown(ctx, id, r)
	if err == nil && s.cut == "after-detected-flag" {
		os.Exit(77)
	}
	return err
}
func (s crashStore) PersistOutcome(ctx context.Context, r *api.TransactionResult, m store.Resolution) error {
	if s.cut == "before-terminal-commit" {
		os.Exit(77)
	}
	err := s.SQLite.PersistOutcome(ctx, r, m)
	if err == nil && s.cut == "after-terminal-commit" {
		os.Exit(77)
	}
	return err
}
func (s crashStore) ClearJournalEntry(ctx context.Context, id uuid.UUID) error {
	if s.cut == "before-journal-delete" {
		os.Exit(77)
	}
	err := s.SQLite.ClearJournalEntry(ctx, id)
	if err == nil && s.cut == "after-journal-delete" {
		os.Exit(77)
	}
	return err
}

type crashTransport struct {
	*cancellationTransport
	cut string
}

func (tr crashTransport) Run(ctx context.Context, command string) (*api.CommandResult, error) {
	r, err := tr.cancellationTransport.Run(ctx, command)
	if err == nil && strings.HasPrefix(command, "printf '%s' ") && strings.Contains(command, tr.target) {
		if (tr.cut == "after-partial-apply" && strings.Contains(command, "changed-1")) || (tr.cut == "during-compensation" && strings.Contains(command, "before-beta")) {
			os.Exit(77)
		}
	}
	return r, err
}

type crashFixtureManifest struct {
	DB            string
	ID            uuid.UUID
	Files, Before []string
}

// @spec recovery-journal
// @ac AC-11
func TestTransactionCrashCuts(t *testing.T) {
	t.Log("// @spec recovery-journal\n// @ac AC-11")
	if cut := os.Getenv("KENSA_TEST_TRANSACTION_CUT"); cut != "" {
		dir := os.Getenv("KENSA_TEST_TRANSACTION_DIR")
		if dir == "" {
			t.Fatal("missing isolated fixture dir")
		}
		f := newQualifiedCancellationFixtureAt(t, dir)
		body, err := json.Marshal(crashFixtureManifest{DB: f.db, ID: f.txn.ID, Files: f.files, Before: f.before})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "fixture.json"), body, 0600); err != nil {
			t.Fatal(err)
		}
		f.transport.target = f.files[1]
		if cut == "during-compensation" {
			f.transport.mode = "partial"
		}
		if cut == "after-detected-flag" {
			f.transport.mode = "disconnect"
		}
		reg := qualifiedFixtureRegistry()
		e := engine.New(engine.WithStore(crashStore{SQLite: f.store, cut: cut}), engine.WithRegistry(reg))
		_, err = e.Run(context.Background(), crashTransport{f.transport, cut}, f.txn, false)
		t.Fatalf("crash cut %s missed: %v", cut, err)
	}
	cuts := []string{"before-prepare", "after-partial-apply", "during-compensation", "after-detected-flag", "before-terminal-commit", "after-terminal-commit", "before-journal-delete", "after-journal-delete"}
	for _, cut := range cuts {
		t.Run(cut, func(t *testing.T) {
			dir := t.TempDir()
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary, "-test.run=^TestTransactionCrashCuts$")
			command.Env = append(os.Environ(), "KENSA_TEST_TRANSACTION_CUT="+cut, "KENSA_TEST_TRANSACTION_DIR="+dir)
			output, err := command.CombinedOutput()
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 77 {
				t.Fatalf("cut did not exit at the required boundary: %v\n%s", err, output)
			}
			body, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
			if err != nil {
				t.Fatal(err)
			}
			var manifest crashFixtureManifest
			if err := json.Unmarshal(body, &manifest); err != nil {
				t.Fatal(err)
			}
			st, err := store.OpenSQLite(context.Background(), manifest.DB)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			reg := qualifiedFixtureRegistry()
			e := engine.New(engine.WithStore(st), engine.WithRegistry(reg))
			report, err := e.RecoverReport(context.Background(), &cancellationTransport{}, "fixture")
			if err != nil {
				t.Fatal(err)
			}
			resolvedCut := cut == "after-terminal-commit" || cut == "before-journal-delete" || cut == "after-journal-delete"
			switch {
			case cut == "before-prepare":
				if len(report.Results) != 0 || len(report.Refusals) != 0 {
					t.Fatalf("pre-PREPARE invented recovery: %+v", report)
				}
			case cut == "after-detected-flag":
				if len(report.Results) != 0 || len(report.Refusals) != 1 || report.Refusals[0].Findings[0].Code != engine.FindingQuiescenceUnknown {
					t.Fatalf("lost detected uncertainty: %+v", report)
				}
				report, err = e.RecoverAcknowledged(context.Background(), &cancellationTransport{}, "fixture", manifest.ID)
				if err != nil || len(report.Results) != 1 || report.Results[0].Status != api.StatusRecovered {
					t.Fatalf("clearance replay=%+v %v", report, err)
				}
			case resolvedCut:
				if len(report.Results) != 0 || len(report.Refusals) != 0 {
					t.Fatalf("durably resolved commit replayed: %+v", report)
				}
			default:
				if len(report.Results) != 1 || len(report.Refusals) != 0 || report.Results[0].Status != api.StatusRecovered {
					t.Fatalf("crash lost original automatic replay: %+v", report)
				}
			}
			for i, path := range manifest.Files {
				got, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				want := manifest.Before[i]
				if resolvedCut {
					want = fmt.Sprintf("changed-%d\n", i)
				}
				if string(got) != want {
					t.Fatalf("cut %s file %d bytes=%q want=%q", cut, i, got, want)
				}
			}
			entries, err := st.LoadOpenJournalEntries(context.Background())
			if err != nil || len(entries) != 0 {
				t.Fatalf("cut did not settle: %v %v", entries, err)
			}
		})
	}
}
