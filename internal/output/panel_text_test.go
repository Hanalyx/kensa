package output

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

func TestTextShowsErrorOnRollbackFailed(t *testing.T) {
	var b bytes.Buffer
	r := &api.RemediationResult{Transactions: []api.TransactionResult{{Status: api.StatusRollbackFailed, Error: errors.New("remote quiescence unknown; inspect the host")}}}
	if err := (textRemediationWriter{}).WriteRemediationResult(&b, "fixture", []*api.Rule{{ID: "fixture"}}, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "quiescence unknown") || strings.Contains(b.String(), "1 skipped") {
		t.Fatalf("failure shown as skip: %s", b.String())
	}
}
