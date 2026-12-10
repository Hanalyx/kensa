package store

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// Keys with several host ids match a transaction that recorded any one of
// them, whatever host it recorded; an empty id in the list matches nothing,
// not every transaction that recorded none; each id is named once in the
// keys' text.
//
// @spec pkg-held-host-integration
// @ac AC-27
func TestHostKeysMatchEveryListedHostID(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-27")
	ctx := context.Background()
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f, g, none := idEntry("10.0.0.1", "F"), idEntry("10.0.0.3", "G"), idEntry("10.0.0.4", "")
	for _, entry := range []api.JournalEntry{f, g, none} {
		if err := s.PrepareTransaction(ctx, entry, nil); err != nil {
			t.Fatal(err)
		}
	}
	keys := HostKeys{Names: []string{"10.0.0.2"}, UniqueIDs: []string{"F", "", "G", "F"}}
	found, err := s.UnfinishedOn(ctx, keys, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []uuid.UUID
	for _, u := range found {
		if !u.ByUniqueID {
			t.Errorf("%s matched by name, want by host id", u.TransactionID)
		}
		got = append(got, u.TransactionID)
	}
	want := []uuid.UUID{f.TxnID, g.TxnID}
	byBytes := func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) }
	slices.SortFunc(got, byBytes)
	slices.SortFunc(want, byBytes)
	if !slices.Equal(got, want) {
		t.Fatalf("keys %s matched %v, want the entries with host id F and G only", keys, got)
	}
	if !keys.Matches("10.0.0.9", "G") || keys.Matches("10.0.0.9", "") || keys.MatchedByUniqueIDOnly("10.0.0.9", "") {
		t.Fatal("Matches treats an empty listed id as matching an entry that recorded none")
	}
	if text := keys.String(); text != `"10.0.0.2" or host id "F" or host id "G"` {
		t.Fatalf("keys name themselves as %s", text)
	}
}
