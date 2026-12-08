package server

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent"
	"github.com/Hanalyx/kensa/internal/agent/client"
	"github.com/Hanalyx/kensa/internal/agent/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
)

// notUTF8Capture captures a pre-state holding a file body that is not valid
// UTF-8, as a real handler does for such a file.
type notUTF8Capture struct{}

func (notUTF8Capture) Name() string     { return "test_capture_not_utf8" }
func (notUTF8Capture) Capturable() bool { return true }
func (notUTF8Capture) Apply(context.Context, api.Transport, api.Params, *api.PreState) (*api.StepResult, error) {
	return nil, errors.New("not used")
}
func (notUTF8Capture) Capture(context.Context, api.Transport, api.Params) (*api.PreState, error) {
	return &api.PreState{Mechanism: "test_capture_not_utf8", Capturable: true, Data: map[string]interface{}{
		"path": "/etc/x", "content": "caf\xe0",
	}}, nil
}

func init() { handler.Register(notUTF8Capture{}) }

// On the agent, a captured pre-state holding text that is not valid UTF-8 is
// refused with an error naming the Data key path, not the bytes; the agent
// keeps serving. Protobuf cannot carry such a string, so without the refusal
// the response fails to marshal and the agent ends.
//
// @spec engine-transaction
// @ac AC-56
func TestTheAgentRefusesACaptureThatIsNotUTF8AndKeepsServing(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-56")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reqR, reqW := io.Pipe()
	respR, respW := io.Pipe()
	var stderr strings.Builder
	done := make(chan error, 1)
	go func() {
		err := agent.Run(ctx, reqR, respW, &stderr, HandlerFor(deadman.New()))
		_ = respW.CloseWithError(io.EOF)
		done <- err
	}()
	c, err := client.Open(reqW, respR)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	_, err = c.Capture(ctx, "test_capture_not_utf8", api.Params{})
	if err == nil {
		t.Fatal("capture was not refused")
	}
	for _, want := range []string{"not valid UTF-8", "at content"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q (agent stderr: %s)", err, want, stderr.String())
		}
	}
	if strings.Contains(err.Error(), "\xe0") {
		t.Fatalf("refusal carries the bytes: %q", err)
	}
	if err := c.Heartbeat(ctx, 7); err != nil {
		t.Fatalf("the agent stopped serving after the refusal: %v (agent stderr: %s)", err, stderr.String())
	}
	select {
	case err := <-done:
		t.Fatalf("the agent ended: %v", err)
	default:
	}
}
