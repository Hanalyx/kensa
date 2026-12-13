package scan_test

import (
	"context"
	"io/fs"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/detect"
	"github.com/Hanalyx/kensa/internal/scan"
)

// Call the runner directly so the API's earlier context check cannot
// hide a detection probe sent after the context ended.
//
// @spec remediation-cancellation
// @ac AC-01
func TestRemediateCancellationBeforeDetection(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, release := context.WithDeadline(context.Background(), time.Unix(0, 0))
	t.Cleanup(release)

	for _, tc := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"canceled", canceled, context.Canceled},
		{"deadline-exceeded", expired, context.DeadlineExceeded},
	} {
		t.Run("remediation-cancellation/AC-01/runner/"+tc.name, func(t *testing.T) {
			transport := &refusingTransport{}
			engine := &fakeEngine{}
			result, err := scan.New(engine).Remediate(tc.ctx, transport, []*api.Rule{minimalRule("never-started")})
			if result != nil || err != tc.want {
				t.Errorf("result = %+v, error = %v, want nil and exact %v", result, err, tc.want)
			}
			if len(transport.commands()) != 0 || engine.runs != 0 {
				t.Errorf("commands = %q, engine runs = %d, want no commands or transactions", transport.commands(), engine.runs)
			}
		})
	}
}

// cancelOnOSRead returns a valid OS answer after ending the context. The
// answer must not let remediation start after detection has lost control.
type cancelOnOSRead struct {
	cancel context.CancelFunc
	osRead bool
}

func (f *cancelOnOSRead) Run(_ context.Context, cmd string) (*api.CommandResult, error) {
	if cmd == detect.OSReleaseCommand {
		f.osRead = true
		f.cancel()
		answer := osReleaseResult("rocky", "9.8")
		return &answer, nil
	}
	return &api.CommandResult{ExitCode: 0}, nil
}

func (*cancelOnOSRead) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (*cancelOnOSRead) Get(context.Context, string, string) error              { return nil }
func (*cancelOnOSRead) Close() error                                           { return nil }
func (*cancelOnOSRead) ControlChannelSensitive() bool                          { return false }

// @spec remediation-cancellation
// @ac AC-02
func TestRemediateCancellationDuringSuccessfulOSRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	transport := &cancelOnOSRead{cancel: cancel}
	engine := &fakeEngine{}
	result, err := scan.New(engine).Remediate(ctx, transport, []*api.Rule{minimalRule("would-run")})
	if !transport.osRead {
		t.Fatal("the OS read was not reached")
	}
	if err != ctx.Err() || err != context.Canceled {
		t.Errorf("error = %v; want exact context cancellation error", err)
	}
	if result != nil {
		t.Errorf("result = %+v; want nil before detection completes", result)
	}
	if engine.runs != 0 {
		t.Errorf("engine ran %d transactions after cancellation", engine.runs)
	}
}
