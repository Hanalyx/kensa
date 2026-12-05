package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
)

// @spec transaction-log
// @ac AC-20
func TestConcurrentInitialMigration(t *testing.T) {
	t.Log("// @spec transaction-log\n// @ac AC-20")
	for _, legacy := range []bool{false, true} {
		name := "new"
		if legacy {
			name = "schema-3"
		}
		t.Run(name, func(t *testing.T) {
			for trial := 0; trial < 6; trial++ {
				path := filepath.Join(t.TempDir(), "s.db")
				if legacy {
					if err := legacySchema(t, path).Close(); err != nil {
						t.Fatal(err)
					}
				}
				start := make(chan struct{})
				errs := make(chan error, 4)
				var wg sync.WaitGroup
				for i := 0; i < 4; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						s, err := OpenSQLite(context.Background(), path)
						if err == nil {
							var version int
							version, err = s.currentSchemaVersion(context.Background())
							if err == nil && version != 4 {
								t.Errorf("version=%d", version)
							}
							s.Close()
						}
						errs <- err
					}()
				}
				close(start)
				wg.Wait()
				close(errs)
				for err := range errs {
					if err != nil {
						t.Errorf("trial %d concurrent open: %v", trial, err)
					}
				}
			}
		})
	}
}
