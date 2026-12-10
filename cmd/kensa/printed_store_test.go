package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/internal/engine"
)

// The CLI prints the plain command for its default store, which kensa uses
// when --db is unset, and names any other store by its absolute path.
//
// @spec pkg-held-host-integration
// @ac AC-12
func TestTheCLINamesEveryStoreButItsDefault(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-12")
	if got := printedStorePath(defaultDBPath); got != "" {
		t.Fatalf("the default store is printed as %q", got)
	}
	if got := rollbackCommandFor(defaultDBPath); got != "kensa rollback" {
		t.Fatalf("the default store's rollback command is %q", got)
	}
	abs, err := filepath.Abs("logs/k.db")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rollbackCommandFor("logs/k.db"), "kensa --db "+shellWord(abs)+" rollback"; got != want {
		t.Fatalf("a relative store's rollback command is %q, want %q", got, want)
	}
}

// A rollback given --accept-target keeps the token on the command that
// runs it again only: the command advised for any other transaction, which
// engine.RollbackCommand returns, stays plain.
//
// @spec pkg-held-host-integration
// @ac AC-17
func TestTheCLIKeepsTheTargetTokenOffOtherAdvice(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-17")
	dbPath := filepath.Join(t.TempDir(), "s.db")
	ctx := engine.WithRollbackCommand(context.Background(), rollbackCommandFor(dbPath))
	ctx = withAcceptTargetCommand(ctx, dbPath, "TARGET-TOKEN")
	if got, want := engine.RollbackCommand(ctx), rollbackCommandFor(dbPath); got != want {
		t.Fatalf("the plain rollback command became %q, want %q", got, want)
	}
}

// Every engine the CLI builds is told its store, so a command its refusals
// print names the store --db gave: each engine.New and
// kensa.DefaultWithEngineOptions call is given engine.WithStorePath, directly
// or in the option list it spreads, and kensa.Default, which cannot be, is
// not called.
//
// @spec pkg-held-host-integration
// @ac AC-12
func TestEveryCLIEngineKnowsItsStore(t *testing.T) {
	t.Log("// @spec pkg-held-host-integration\n// @ac AC-12")
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var bad []string
	calls := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// The option lists this function builds that carry the store path.
			carries := map[string]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if as, ok := n.(*ast.AssignStmt); ok {
					for i, lhs := range as.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && i < len(as.Rhs) && namesStorePath(as.Rhs[i]) {
							carries[id.Name] = true
						}
					}
				}
				return true
			})
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := selectorName(call.Fun)
				var opts []ast.Expr
				switch callee {
				case "engine.New":
					opts = call.Args
				case "kensa.DefaultWithEngineOptions":
					if len(call.Args) > 2 {
						opts = call.Args[2:]
					}
				case "kensa.Default":
					bad = append(bad, fset.Position(call.Pos()).String()+": kensa.Default cannot be told the printed store")
					return true
				default:
					return true
				}
				calls++
				for _, o := range opts {
					if namesStorePath(o) {
						return true
					}
					if id, ok := o.(*ast.Ident); ok && call.Ellipsis.IsValid() && carries[id.Name] {
						return true
					}
				}
				bad = append(bad, fset.Position(call.Pos()).String()+": "+callee+" is not given engine.WithStorePath")
				return true
			})
		}
	}
	if calls == 0 {
		t.Fatal("no engine construction found; the sweep reads nothing")
	}
	if len(bad) > 0 {
		t.Fatalf("%d CLI engine(s) print commands without the store:\n%s", len(bad), strings.Join(bad, "\n"))
	}
}

// namesStorePath reports whether e calls engine.WithStorePath anywhere.
func namesStorePath(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && selectorName(c.Fun) == "engine.WithStorePath" {
			found = true
		}
		return !found
	})
	return found
}

func selectorName(e ast.Expr) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return pkg.Name + "." + sel.Sel.Name
}
