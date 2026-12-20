package check_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// pamRoot runs real sh with /etc/pam.d/ rewritten into a fixture directory.
type pamRoot struct {
	api.Transport
	dir string
}

func (r pamRoot) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return r.Transport.Run(ctx, strings.ReplaceAll(cmd, "/etc/pam.d/", r.dir+"/"))
}

func pamFixture(name string) string {
	return filepath.Join("..", "pamstack", "testdata", name)
}

// Kensa 0.13's own remediation output: the check names where the line sits
// and why it does not count.
// @spec pam-stack
// @ac AC-08
func TestPAMStackReasonNamesTheBypass(t *testing.T) {
	t.Run("pam-stack/AC-08", func(t *testing.T) {
		res, err := check.Run(context.Background(), pamRoot{local.New(), pamFixture("legacy-appended")}, api.Check{Method: "pam_stack", Params: api.Params{
			"service": "system-auth", "type": "auth", "module": "pam_faillock.so", "match": []interface{}{"preauth"}, "before": "pam_unix.so"}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Passed || !strings.Contains(res.Detail, "bypassed at /etc/pam.d/system-auth line 5 (sufficient pam_unix.so)") {
			t.Errorf("got %+v", res)
		}
		if len(res.Evidence) == 0 {
			t.Error("no evidence recorded")
		}
	})
}

// Bad params are an error, not a verdict; a missing file is a FAIL.
// @spec pam-stack
// @ac AC-04
func TestPAMStackParams(t *testing.T) {
	tr := pamRoot{local.New(), t.TempDir()}
	for _, p := range []api.Params{
		{"type": "auth", "module": "pam_unix.so"},
		{"service": "s", "type": "auht", "module": "pam_unix.so"},
		{"service": "../shadow", "type": "auth", "module": "pam_unix.so"},
		{"service": "s", "type": "auth", "module": "pam_unix.so", "role": "after_failure_of"},
		{"service": "s", "type": "auth", "module": "pam_unix.so", "failure_of": "x"},
		{"service": "s", "type": "auth", "module": "pam_unix.so", "bypass": "pam_rootok.so:maybe"},
		{"service": "s", "type": "auth", "module": "pam_unix.so", "control": "include"},
		{"service": "s", "type": "auth", "module": "pam_unix.so", "args": []interface{}{"a b"}},
		{"service": "s", "type": "auth", "module": "pam_unix.so", "args": []interface{}{"a\nb"}},
	} {
		if _, err := check.Run(context.Background(), tr, api.Check{Method: "pam_stack", Params: p}); err == nil {
			t.Errorf("%v: want an error", p)
		}
	}
	res, err := check.Run(context.Background(), tr, api.Check{Method: "pam_stack", Params: api.Params{"service": "s", "type": "auth", "module": "pam_unix.so"}})
	if err != nil || res.Passed || !strings.Contains(res.Detail, "cannot read") {
		t.Errorf("missing file: %v %+v", err, res)
	}
}

type pamReply struct {
	api.Transport
	result *api.CommandResult
	err    error
}

func (r pamReply) Run(context.Context, string) (*api.CommandResult, error) { return r.result, r.err }

// @spec pam-stack
// @ac AC-04
func TestPAMStackReadErrors(t *testing.T) {
	t.Run("pam-stack/AC-04", func(t *testing.T) {
		chk := api.Check{Method: "pam_stack", Params: api.Params{"service": "system-auth", "type": "auth", "module": "pam_unix.so"}}
		lost := errors.New("lost transport")
		for name, tr := range map[string]pamReply{
			"transport":     {err: lost},
			"denied":        {result: &api.CommandResult{ExitCode: 1, Stderr: "permission denied"}},
			"failed reader": {result: &api.CommandResult{ExitCode: 127}},
			"no answer":     {},
			"empty reply":   {result: &api.CommandResult{}},
			"truncated":     {result: &api.CommandResult{Stdout: "YXV0aCByZXF1aXJlZCBwYW1fdW5peC5zbwo="}},
			"bad encoding":  {result: &api.CommandResult{Stdout: "%%%\nkensa:pam-end"}},
		} {
			t.Run(name, func(t *testing.T) {
				res, err := check.Run(t.Context(), tr, chk)
				if err == nil || res.Passed || len(res.Evidence) != 1 || tr.err != nil && !errors.Is(err, tr.err) {
					t.Fatalf("result %+v, error %v", res, err)
				}
			})
		}
		dir := t.TempDir()
		write := func(content string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, "system-auth"), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		tr := pamRoot{local.New(), dir}
		write("auth required pam_unix.so\n")
		if res, err := check.Run(t.Context(), tr, chk); err != nil || !res.Passed {
			t.Fatalf("valid stack: %+v, %v", res, err)
		}
		write("auth required pam_unix.so\nauth include other\n")
		if err := os.Mkdir(filepath.Join(dir, "other"), 0700); err != nil {
			t.Fatal(err)
		}
		if res, err := check.Run(t.Context(), tr, chk); err == nil || res.Passed || len(res.Evidence) != 2 {
			t.Fatalf("unreadable include: %+v, %v", res, err)
		}
	})
}
