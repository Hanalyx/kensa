package targetenv

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Classes of process start.
const (
	// wraps runs a target script through Argv, SudoArgv or Remote.
	wraps = "wraps a target script through targetenv"
	// local runs a tool on the controller or the agent host with a fixed
	// argv and no shell; no login shell or script is involved.
	local = "runs a local tool, no target script"
	// conn starts or controls the SSH connection; no script runs.
	conn = "starts or controls the connection"
	// generic is the process-start primitive that other entries call.
	generic = "primitive used by a listed caller"
)

// processStarts lists every process start in non-test Go code, keyed by
// file and enclosing function. A new start fails this test until it is
// added here with its class.
var processStarts = map[string]string{
	"cmd/comment-lint/main.go:lintAll":                     local,
	"cmd/comment-lint/main.go:lintDiff":                    local,
	"man/gen-manpage.go:genSubcommandSection":              local,
	"internal/agent/dispatcher/setup.go:defaultSSHCommand": wraps,
	"internal/agent/ownedexec/exec.go:run":                 generic,
	"internal/agent/systemd/helper.go:execHelper":          local,
	"internal/agent/transport/local/local.go:Run":          wraps,
	"internal/agent/deadman/armer.go:watcherLoop":          wraps,
	"internal/pkgstate/pkgstatetest/stub.go:Run":           local,
	"internal/transport/ssh/ssh.go:Connect":                conn,
	"internal/transport/ssh/ssh.go:checkOwnMaster":         conn,
	"internal/transport/ssh/ssh.go:exitMaster":             conn,
	"internal/transport/ssh/ssh.go:Run":                    wraps,
	"internal/transport/ssh/ssh.go:Put":                    conn,
	"internal/transport/ssh/ssh.go:Get":                    conn,
	"internal/transport/sshtest/sshtest.go:StartMaster":    local,
	"cmd/kensa-fixtures/run.go:Prepare":                    local,
	"cmd/kensa-fixtures/run.go:RunReaders":                 local,
	"cmd/kensa-fixtures/run.go:docker":                     local,
}

// startCalls are the calls that start a process.
var startCalls = map[string]bool{
	"exec.Command": true, "exec.CommandContext": true,
	"ownedexec.Run": true, "ownedexec.RunRecovery": true,
	"os.StartProcess": true, "syscall.Exec": true, "unix.Exec": true,
	"syscall.ForkExec": true,
}

// @spec transport-clean-environment
// @ac AC-05
func TestProcessStartsAreClassified(t *testing.T) {
	root := repoRoot(t)
	found := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "vendor" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if ok && startCalls[pkg.Name+"."+sel.Sel.Name] {
					found[filepath.ToSlash(rel)+":"+fn.Name.Name] = true
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var unlisted, gone []string
	for k := range found {
		if _, ok := processStarts[k]; !ok {
			unlisted = append(unlisted, k)
		}
	}
	for k := range processStarts {
		if !found[k] {
			gone = append(gone, k)
		}
	}
	sort.Strings(unlisted)
	sort.Strings(gone)
	t.Run("transport-clean-environment/AC-05/every start is listed", func(t *testing.T) {
		if len(unlisted) > 0 {
			t.Errorf("process starts not in processStarts; classify each: %q", unlisted)
		}
	})
	t.Run("transport-clean-environment/AC-05/every listed start exists", func(t *testing.T) {
		if len(gone) > 0 {
			t.Errorf("processStarts lists starts that no longer exist: %q", gone)
		}
	})
}
