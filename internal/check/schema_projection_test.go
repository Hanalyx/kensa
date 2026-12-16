package check

import (
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

var updateCheckTable = flag.Bool("update-check-table", false, "regenerate the rule schema check method table")

func fieldList(keys []string, separator string) string {
	if len(keys) == 0 {
		return "-"
	}
	return "`" + strings.Join(keys, "`"+separator+"`") + "`"
}

// @spec schema-parity
// @ac AC-02
func TestSchemaProjection(t *testing.T) {
	t.Run("schema-parity/AC-02", func(t *testing.T) {
		dispatch := dispatchMethodsFromSource(t)
		if len(dispatch) == 0 || len(dispatch) != len(CheckContracts) {
			t.Fatalf("dispatch has %d methods, contracts have %d", len(dispatch), len(CheckContracts))
		}
		var table strings.Builder
		table.WriteString("# 3.5.3 Check methods\n\n")
		table.WriteString("This table lists the parameter names accepted by each check method.\n" +
			"Supply every required field and at least one field from each group.\n" +
			"A dash indicates an empty column. Individual checks can impose additional value constraints.\n\n" +
			"Generated from [CheckContracts](../../internal/check/contract.go). Regenerate from the repository root with\n" +
			"`go test ./internal/check -run '^TestSchemaProjection$' -count=1 -args -update-check-table`.\n\n" +
			"| Method | Required | One or more per group | Optional |\n" +
			"| --- | --- | --- | --- |\n")
		for _, name := range slices.Sorted(maps.Keys(CheckContracts)) {
			if !dispatch[name] {
				t.Fatalf("method %q is absent from engine dispatch", name)
			}
			c := CheckContracts[name]
			var groups []string
			for _, g := range c.OneOf {
				groups = append(groups, fieldList(g, " or "))
			}
			if len(groups) == 0 {
				groups = append(groups, "-")
			}
			fmt.Fprintf(&table, "| `%s` | %s | %s | %s |\n", name, fieldList(c.Required, ", "), strings.Join(groups, " and "), fieldList(c.Optional, ", "))
		}
		const path = "../../specs/check/check-methods.md"
		if *updateCheckTable {
			if err := os.WriteFile(path, []byte(table.String()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != table.String() {
			t.Fatalf("%s differs from CheckContracts, regenerate using -update-check-table", path)
		}
	})
}
