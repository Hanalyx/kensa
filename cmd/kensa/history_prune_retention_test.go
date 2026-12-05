package main

import (
	"bytes"
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// @spec cli-history-prune
// @ac AC-13
func TestHistoryPruneReportsRetainedUnresolved(t *testing.T) {
	t.Log("// @spec cli-history-prune\n// @ac AC-13")
	path := makeStoreFile(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id := uuid.New().String()
	old := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := db.Exec(`INSERT INTO recover_journal(txn_id,host_id,rule_id,transactional,phase,cursor,intent_json,created_at) VALUES (?,'fixture','fixture',1,'prepared',-1,'[]',?)`, id, old); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO transaction_resolution(txn_id,resolved) VALUES (?,0)`, id); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err = runHistoryPrune(context.Background(), path, 7, true, true, nil, &stdout, &stderr)
	if err != nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "open PREPARE retained: 1") {
		t.Fatalf("retention audit missing: stdout=%q stderr=%q error=%v", stdout.String(), stderr.String(), err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM recover_journal WHERE txn_id=?`, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("retained open PREPARE lost: n=%d %v", n, err)
	}
}
