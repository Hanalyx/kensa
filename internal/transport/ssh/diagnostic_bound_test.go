package ssh

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/internal/targetenv"
)

// The master PID is diagnostic data and can itself contain either numeric
// credential. An unparseable PID must never copy raw ssh output or Atoi's
// unsanitized input into the refusal.
func TestMasterPIDRefusalHidesNumericCredentials(t *testing.T) {
	const digits = "99999999999999999999" // test fixture, not a credential
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\necho 'Master running (pid="+digits+")' >&2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	for _, raw := range []string{digits, strings.Repeat("0", 80) + "12345"} {
		if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\necho 'Master running (pid="+raw+")' >&2\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, cfg := range []Config{{Password: raw}, {SudoPassword: raw}} {
			_, err := checkOwnMaster(context.Background(), cfg, "/tmp/nonexistent/m", "mark")
			if err == nil {
				t.Fatalf("checkOwnMaster error = %v", err)
			}
			if strings.Contains(err.Error(), "(pid ") || strings.Contains(err.Error(), raw) {
				t.Errorf("master refusal printed numeric PID text")
			}
		}
	}
	for _, cfg := range []Config{{Password: "12345"}, {SudoPassword: "12345"}} {
		if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\necho 'Master running (pid=12345)' >&2\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := checkOwnMaster(context.Background(), cfg, "/tmp/nonexistent/m", "mark")
		if err == nil {
			t.Fatal("expected foreign-master refusal")
		}
		if strings.Contains(err.Error(), "(pid ") || strings.Contains(err.Error(), "12345") {
			t.Errorf("foreign master refusal printed a PID")
		}
	}
	for _, cfg := range []Config{{Password: "012345"}, {SudoPassword: "012345"}} {
		if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\necho 'Master running (pid=012345)' >&2\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := checkOwnMaster(context.Background(), cfg, "/tmp/nonexistent/m", "mark")
		if err == nil {
			t.Fatal("expected foreign-master refusal")
		}
		if strings.Contains(err.Error(), "(pid ") || strings.Contains(err.Error(), "12345") {
			t.Errorf("foreign master refusal printed a zero-prefixed PID")
		}
	}
	for _, cfg := range []Config{{Password: "pid=012345"}, {SudoPassword: "pid=012345"}} {
		_, err := checkOwnMaster(context.Background(), cfg, "/tmp/nonexistent/m", "mark")
		if err == nil || strings.Contains(err.Error(), "(pid ") || strings.Contains(err.Error(), "012345") {
			t.Errorf("foreign master refusal printed PID text spanning a credential: %v", err)
		}
	}
}

func TestMarkedMasterDiagnosticHidesZeroPrefixedPID(t *testing.T) {
	mark := "kn442-leading-zero-mark"
	p, err := os.StartProcess("/bin/sh", []string{"sh", "-c", "while :; do sleep 1; done", mark}, &os.ProcAttr{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Kill(); _, _ = p.Wait() })
	deadline := time.Now().Add(time.Second)
	for {
		found := false
		pids, err := markedProcesses(mark)
		if err != nil {
			t.Fatal(err)
		}
		for _, pid := range pids {
			found = found || pid == p.Pid
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("marked fixture process was not found")
		}
		time.Sleep(10 * time.Millisecond)
	}
	raw := "0" + strconv.Itoa(p.Pid)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(fmt.Sprintf("#!/bin/sh\necho 'Master running (pid=%s)' >&2\n", raw)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	for _, cfg := range []Config{{Password: raw}, {SudoPassword: raw}, {Password: "pid=" + raw}, {SudoPassword: "pid=" + raw}} {
		marked, err := checkOwnMaster(context.Background(), cfg, "/tmp/nonexistent/m", mark)
		if !marked || err == nil {
			t.Fatalf("marked master check = %v, %v; want marked refusal", marked, err)
		}
		if strings.Contains(err.Error(), "(pid ") || strings.Contains(err.Error(), strconv.Itoa(p.Pid)) {
			t.Error("marked master refusal printed PID text")
		}
	}
}

// Redaction can expand output when short secrets recur. The byte bound
// applies to the rendered text, and a marker at the boundary stays whole.
func TestScrubWithinBoundsRenderedText(t *testing.T) {
	const n = connectStderrMax
	for _, tc := range []struct {
		name string
		cfg  Config
		text string
	}{
		{"separated short secrets", Config{Password: "a"}, strings.Repeat("xa", n/2)},
		{"crossing bound", Config{Password: "Pq7w9"}, strings.Repeat("z", n-1) + "Pq7w9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scrubWithin(tc.cfg, tc.text, n)
			if len(got) > n {
				t.Errorf("rendered output has %d bytes, bound %d", len(got), n)
			}
			if strings.Contains(got, tc.cfg.Password) {
				t.Error("rendered output exposes the password")
			}
			if !strings.HasSuffix(got, "***") {
				t.Error("the final redaction marker was cut")
			}
		})
	}
}

func TestMalformedMasterReplyBoundsRenderedStderr(t *testing.T) {
	bin := t.TempDir()
	// A failing check with separated one-byte secrets expands when redacted.
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nawk 'BEGIN { for (i=0;i<32768;i++) printf \"xa\" }' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
	_, err := checkOwnMaster(context.Background(), Config{Password: "a"}, "/tmp/nonexistent/m", "mark")
	if err == nil {
		t.Fatal("expected refusal")
	}
	msg := err.Error()
	i := strings.Index(msg, "stderr: ")
	if i < 0 {
		t.Fatalf("missing stderr diagnostic: %q", msg)
	}
	printed := strings.TrimSuffix(msg[i+len("stderr: "):], ")")
	if len(printed) > connectStderrMax {
		t.Errorf("rendered stderr has %d bytes, bound %d", len(printed), connectStderrMax)
	}
	if strings.Contains(printed, "xa") {
		t.Error("rendered stderr exposes a repeated credential")
	}
}

func TestBoundedStderrCopyCannotBypassLimit(t *testing.T) {
	const limit = 1024
	w := boundedStderr{limit: limit}
	if _, ok := any(&w).(io.ReaderFrom); ok {
		t.Fatal("bounded stderr exposes ReaderFrom and can bypass Write")
	}
	n, err := io.Copy(&w, io.LimitReader(strings.NewReader(strings.Repeat("x", limit*4)), limit*4))
	if err != nil || n != limit*4 {
		t.Fatalf("io.Copy wrote %d bytes: %v", n, err)
	}
	if len(w.String()) != limit {
		t.Errorf("retained %d bytes, bound %d", len(w.String()), limit)
	}
}
