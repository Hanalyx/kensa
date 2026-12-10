package store_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/prestatecheck"
	"github.com/Hanalyx/kensa/internal/store"
)

// preStateWriter is every store write that stores pre-state.
type preStateWriter interface {
	PersistPreStates(context.Context, uuid.UUID, []api.PreState) error
	PrepareTransaction(context.Context, api.JournalEntry, []api.PreState) error
	PrepareAdmitted(context.Context, api.JournalEntry, []api.PreState, store.HostKeys) error
}

func utf8Entry() api.JournalEntry {
	return api.JournalEntry{TxnID: uuid.New(), HostID: "h", RuleID: "r", Transactional: true, Phase: "prepared", Cursor: -1, Intent: []api.Step{}, CreatedAt: time.Now().UTC()}
}

// The store refuses a pre-state bundle holding text that is not valid UTF-8,
// at every write that stores pre-state, and writes nothing: no pre-state row,
// no journal entry. A bundle of valid UTF-8, including multi-byte and nested
// text, is stored and read back unchanged.
//
// @spec engine-transaction
// @ac AC-54
func TestTheStoreRefusesPreStateTextThatIsNotUTF8(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-54")
	ctx := context.Background()
	bad := []api.PreState{
		{StepIndex: 0, Mechanism: "file_content", Capturable: true, CapturedAt: time.Now().UTC(), Data: map[string]interface{}{"content": "ok"}},
		{StepIndex: 1, Mechanism: "pam_module_arg", Capturable: true, CapturedAt: time.Now().UTC(), Data: map[string]interface{}{
			"files_content": map[string]interface{}{"/etc/pam.d/su": "auth caf\xe0\n"},
		}},
	}
	writes := map[string]func(s preStateWriter, e api.JournalEntry) error{
		"PersistPreStates": func(s preStateWriter, e api.JournalEntry) error {
			return s.PersistPreStates(ctx, e.TxnID, bad)
		},
		"PrepareTransaction": func(s preStateWriter, e api.JournalEntry) error {
			return s.PrepareTransaction(ctx, e, bad)
		},
		"PrepareAdmitted": func(s preStateWriter, e api.JournalEntry) error {
			return s.PrepareAdmitted(ctx, e, bad, store.HostNames("h"))
		},
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) {
			s := newTestStore(t)
			e := utf8Entry()
			err := write(s, e)
			if !errors.Is(err, prestatecheck.ErrNotUTF8) {
				t.Fatalf("not refused: %v", err)
			}
			for _, want := range []string{"step 1", "(pam_module_arg)", `files_content["/etc/pam.d/su"]`} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("refusal %q does not name %q", err, want)
				}
			}
			if strings.Contains(err.Error(), "\xe0") {
				t.Fatalf("refusal carries the bytes: %q", err)
			}
			if pre, err := s.LoadPreStates(ctx, e.TxnID); err != nil || len(pre) != 0 {
				t.Fatalf("a pre-state row was written: %+v %v", pre, err)
			}
			if open, err := s.LoadOpenJournalEntries(ctx); err != nil || len(open) != 0 {
				t.Fatalf("a journal entry was written: %+v %v", open, err)
			}
		})
	}

	t.Run("valid UTF-8 is stored unchanged", func(t *testing.T) {
		s := newTestStore(t)
		e := utf8Entry()
		good := []api.PreState{{StepIndex: 0, Mechanism: "pam_module_arg", Capturable: true, CapturedAt: time.Now().UTC().Truncate(time.Microsecond), Data: map[string]interface{}{
			"content":       "café ✓ 日本語 \U0001F600 �\n",
			"files_content": map[string]interface{}{"/etc/pam.d/ü": "naïve\n"},
			"files":         []interface{}{map[string]interface{}{"path": "/tmp/é"}},
		}}}
		if err := s.PrepareAdmitted(ctx, e, good, store.HostNames("h")); err != nil {
			t.Fatal(err)
		}
		got, err := s.LoadPreStates(ctx, e.TxnID)
		if err != nil || len(got) != 1 {
			t.Fatalf("%+v %v", got, err)
		}
		if !reflect.DeepEqual(got[0].Data, good[0].Data) {
			t.Fatalf("valid text changed:\n got  %#v\n want %#v", got[0].Data, good[0].Data)
		}
	})
}
