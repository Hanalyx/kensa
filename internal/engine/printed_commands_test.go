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

// No string literal in the engine prints a kensa command that reads or
// writes the transaction log: each is built with kensaCommand or
// rollbackCommand, so it names the store when the engine knows it
// (WithStorePath). A literal left behind prints a command that runs against
// the default store instead.
//
// @spec pkg-held-host-integration
// @ac AC-12
func TestEveryPrintedStoreCommandNamesTheStore(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-12")
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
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
			if ok && lit.Kind == token.STRING && printedStoreCommand.MatchString(lit.Value) {
				found = append(found, fset.Position(lit.Pos()).String()+": "+lit.Value)
			}
			return true
		})
	}
	if len(found) > 0 {
		t.Fatalf("%d string literal(s) print a kensa store command without the store:\n%s", len(found), strings.Join(found, "\n"))
	}
}
