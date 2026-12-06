package client

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
)

// @spec engine-transaction
// @ac AC-35
func TestOwnedWaitRetainsAgentCorrelation(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-35")
	for _, broken := range []bool{false, true} {
		t.Run(map[bool]string{false: "late-response", true: "broken-stream"}[broken], func(t *testing.T) {
			clientIn, clientOut, serverIn, serverOut := pipePair()
			c, err := Open(clientIn, clientOut)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = serverOut.Close(); _ = c.Close() })
			caller, cancel := context.WithCancel(context.Background())
			defer cancel()
			owned, limit := context.WithTimeout(context.WithoutCancel(caller), time.Second)
			defer limit()
			observed, finish := c.BeginTransactionCall(owned)
			result := make(chan error, 1)
			go func() { _, err := c.Apply(observed, "file_content", api.Params{}, nil); result <- err }()
			_, payload, err := agent.Read(serverIn, nil)
			if err != nil {
				t.Fatal(err)
			}
			var request wirev1.Request
			if err := proto.Unmarshal(payload, &request); err != nil {
				t.Fatal(err)
			}
			cancel()
			c.pendingMu.Lock()
			_, pending := c.pending[request.GetCorrelationId()]
			count := len(c.pending)
			c.pendingMu.Unlock()
			if !pending || count != 1 {
				t.Fatalf("lost correlation %d after caller cancel: pending=%d", request.GetCorrelationId(), count)
			}
			select {
			case err := <-result:
				t.Fatalf("caller canceled owned wait: %v", err)
			case <-time.After(10 * time.Millisecond):
			}
			if broken {
				_ = serverOut.Close()
			} else {
				reply := agent.HandleEcho(&request)
				b, err := proto.Marshal(reply)
				if err != nil {
					t.Fatal(err)
				}
				if err := agent.Write(serverOut, agent.FramePayload, b, nil); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-result:
				ack, problem := finish()
				if broken {
					if err == nil || problem == nil || ack {
						t.Fatalf("broken stream admitted: ack=%v problem=%v err=%v", ack, problem, err)
					}
				} else if err != nil || !ack || problem != nil {
					t.Fatalf("late response lost: ack=%v problem=%v err=%v", ack, problem, err)
				}
			case <-time.After(time.Second):
				t.Fatal("owned wait never returned")
			}
			c.pendingMu.Lock()
			count = len(c.pending)
			c.pendingMu.Unlock()
			if count != 0 {
				t.Fatalf("finished request still pending=%d", count)
			}
		})
	}
}
