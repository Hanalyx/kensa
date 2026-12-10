package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// printedStoreCommand matches a kensa command that reads or writes the
// transaction log, as a refusal or report would print it.
var printedStoreCommand = regexp.MustCompile(`kensa (recover|rollback|history)\b`)

// earlierRelease is the one literal allowed: it names the recover command
// of the release that wrote a store this release refuses to migrate, which
// this release cannot print for it.
const earlierRelease = "the earlier release's kensa recover"

// No string literal in the engine, the store or the library prints a kensa
// command that reads or writes the transaction log: each is built with
// store.KensaCommand, through kensaCommand or rollbackCommand in the
// engine, so it names the store when it is known (WithStorePath). A literal
// left behind prints a command that runs against the default store
// instead.
//
// @spec pkg-held-host-integration
// @ac AC-12
func TestEveryPrintedStoreCommandNamesTheStore(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-12")
	var files []string
	for _, dir := range []string{".", "../store", "../../pkg/kensa"} {
		found, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		if len(found) == 0 {
			t.Fatalf("no Go files in %s", dir)
		}
		files = append(files, found...)
	}
	fset := token.NewFileSet()
	var found []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if ok && lit.Kind == token.STRING && printedStoreCommand.MatchString(lit.Value) && !strings.Contains(lit.Value, earlierRelease) {
				found = append(found, fset.Position(lit.Pos()).String()+": "+lit.Value)
			}
			return true
		})
	}
	if len(found) > 0 {
		t.Fatalf("%d string literal(s) print a kensa store command without the store:\n%s", len(found), strings.Join(found, "\n"))
	}
}
