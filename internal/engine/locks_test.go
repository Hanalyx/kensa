package engine

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/hostident"
	"github.com/Hanalyx/kensa/internal/store"
)

// The per-host lock holds one lock per host name and host id, taken in
// sorted order whatever order the caller gives, all or nothing for a
// non-blocking or context-bound acquire; two callers whose overlapping key
// sets are given in opposite order never deadlock; and the only lock
// acquisitions are at the top of Run and the two manual rollbacks, none of
// which an engine method calls through its receiver, so no engine method
// takes the lock while it holds it.
//
// @spec engine-transaction
// @ac AC-61
func TestTheHostLockTakesEveryKeyInOrder(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-61")
	t.Run("lock keys are every name and every non-empty host id", func(t *testing.T) {
		got := lockKeys(store.HostKeys{Names: []string{"b", "a"}, UniqueIDs: []string{"U", "", "U", "V"}})
		want := []string{"name:b", "name:a", "id:U", "id:V"}
		if !slices.Equal(got, want) {
			t.Fatalf("lockKeys = %v, want %v", got, want)
		}
	})
	t.Run("a manual rollback's keys add the caller's name and host id", func(t *testing.T) {
		record := &api.TransactionRecord{ID: uuid.New(), HostID: "10.0.0.2", HostUUID: "U2"}
		ctx := hostident.WithCaller(context.Background(), hostident.Caller{Hostname: "10.0.0.9", HostUUID: "U1"})
		keys := rollbackKeys(ctx, identifiedFakeTransport{NewFakeTransport(), "transport-name"}, record)
		if !slices.Equal(keys.Names, []string{"10.0.0.2", "transport-name", "10.0.0.9"}) || !slices.Equal(keys.UniqueIDs, []string{"U2", "U1"}) {
			t.Fatalf("rollbackKeys = %+v", keys)
		}
		plain := rollbackKeys(context.Background(), NewFakeTransport(), record)
		if !slices.Equal(plain.Names, []string{"10.0.0.2"}) || !slices.Equal(plain.UniqueIDs, []string{"U2"}) {
			t.Fatalf("rollbackKeys with no caller = %+v", plain)
		}
	})
	t.Run("each entry point takes every key of its call", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithRegistry(f.reg))
		hold := func(key string) func() {
			t.Helper()
			release, err := e.locks.acquire([]string{key}, true)
			if err != nil {
				t.Fatal(err)
			}
			return release
		}
		release := hold("name:reported")
		if _, err := e.Run(f.ctx, identifiedFakeTransport{NewFakeTransport(), "reported"}, f.idTxn("10.0.0.5", ""), true); !errors.Is(err, api.ErrHostBusy) {
			t.Errorf("Run did not take the name its transport reports: %v", err)
		}
		release()
		record := &api.TransactionRecord{ID: uuid.New(), HostID: "10.0.0.2", HostUUID: "R"}
		caller := hostident.WithCaller(f.ctx, hostident.Caller{Hostname: "10.0.0.9", HostUUID: "U"})
		for _, key := range []string{"name:10.0.0.2", "id:R", "name:10.0.0.9", "id:U"} {
			release := hold(key)
			for _, entry := range []string{"RollbackTransaction", "RollbackTransactionChecked"} {
				ctx, cancel := context.WithTimeout(caller, 20*time.Millisecond)
				var err error
				if entry == "RollbackTransaction" {
					_, err = e.RollbackTransaction(ctx, NewFakeTransport(), record)
				} else {
					_, err = e.RollbackTransactionChecked(ctx, NewFakeTransport(), record, api.RollbackTargetOptions{})
				}
				cancel()
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("%s did not wait for key %s: %v", entry, key, err)
				}
			}
			release()
		}
	})
	t.Run("a non-blocking acquire takes all or nothing", func(t *testing.T) {
		h := newHostLocks()
		held, err := h.acquire([]string{"b"}, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.acquire([]string{"a", "b"}, true); !errors.Is(err, api.ErrHostBusy) {
			t.Fatalf("acquire with one key held: %v, want ErrHostBusy", err)
		}
		a, err := h.acquire([]string{"a"}, true)
		if err != nil {
			t.Fatalf("the busy acquire kept the key it took: %v", err)
		}
		a()
		held()
	})
	t.Run("a context-bound acquire that ends takes nothing", func(t *testing.T) {
		h := newHostLocks()
		held, _ := h.acquire([]string{"b"}, false)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if _, err := h.acquireContext(ctx, []string{"b", "a"}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("acquireContext with one key held: %v", err)
		}
		a, err := h.acquire([]string{"a"}, true)
		if err != nil {
			t.Fatalf("the ended acquire kept the key it took: %v", err)
		}
		a()
		held()
	})
	t.Run("opposite orders never deadlock", func(t *testing.T) {
		h := newHostLocks()
		var wg sync.WaitGroup
		for _, keys := range [][]string{{"name:a", "name:b", "id:U"}, {"id:U", "name:b", "name:a"}, {"name:b", "name:a"}} {
			wg.Add(1)
			go func(keys []string) {
				defer wg.Done()
				for i := 0; i < 2000; i++ {
					var release func()
					var err error
					if i%2 == 0 {
						release, err = h.acquire(keys, false)
					} else {
						release, err = h.acquireContext(context.Background(), keys)
					}
					if err != nil {
						t.Error(err)
						return
					}
					release()
				}
			}(keys)
		}
		finished := make(chan struct{})
		go func() { wg.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(30 * time.Second):
			t.Fatal("callers with overlapping keys in opposite order deadlocked")
		}
	})
	t.Run("runs whose names cross never deadlock", func(t *testing.T) {
		f := newHeldFixture(t)
		e := New(WithRegistry(f.reg))
		var wg sync.WaitGroup
		for _, pair := range [][2]string{{"10.0.0.1", "10.0.0.2"}, {"10.0.0.2", "10.0.0.1"}} {
			wg.Add(1)
			go func(own, reported string) {
				defer wg.Done()
				for i := 0; i < 50; i++ {
					txn := f.idTxn(own, "U")
					if r, err := e.Run(f.ctx, identifiedFakeTransport{NewFakeTransport(), reported}, txn, false); err != nil || r == nil {
						t.Errorf("run %s via %s: %+v, %v", own, reported, r, err)
						return
					}
				}
			}(pair[0], pair[1])
		}
		finished := make(chan struct{})
		go func() { wg.Wait(); close(finished) }()
		select {
		case <-finished:
		case <-time.After(60 * time.Second):
			t.Fatal("runs whose host names cross deadlocked")
		}
	})
	t.Run("no lock is taken while one is held", func(t *testing.T) {
		lockers := map[string]bool{"Run": true, "RollbackTransaction": true, "RollbackTransactionChecked": true}
		fset := token.NewFileSet()
		files, err := filepath.Glob("*.go")
		if err != nil {
			t.Fatal(err)
		}
		var acquirers []string
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(fset, name, src, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				// recv is the name of an *Engine method's receiver, through
				// which the method would call another engine method.
				recv := ""
				if fn.Recv != nil && len(fn.Recv.List) == 1 && len(fn.Recv.List[0].Names) == 1 {
					if star, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok {
						if id, ok := star.X.(*ast.Ident); ok && id.Name == "Engine" {
							recv = fn.Recv.List[0].Names[0].Name
						}
					}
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
					if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "locks" && (sel.Sel.Name == "acquire" || sel.Sel.Name == "acquireContext") {
						acquirers = append(acquirers, fn.Name.Name)
					}
					if id, ok := sel.X.(*ast.Ident); ok && recv != "" && id.Name == recv && lockers[sel.Sel.Name] {
						t.Errorf("%s: %s calls %s, which takes the host lock", fset.Position(call.Pos()), fn.Name.Name, sel.Sel.Name)
					}
					return true
				})
			}
		}
		slices.Sort(acquirers)
		if !slices.Equal(acquirers, []string{"RollbackTransaction", "RollbackTransactionChecked", "Run"}) {
			t.Fatalf("the host lock is acquired in %v, want only Run and the two manual rollbacks", acquirers)
		}
	})
}
