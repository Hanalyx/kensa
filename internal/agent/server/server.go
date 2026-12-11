// Agent-side handler dispatcher. L-014 deliverable per spec
// agent-handler-port-filepermissions C-03 (Option D2 from
// the design doc).
//
// **What this does.** Replaces L-009's `agent.HandleEcho`
// as the real handler router when `kensa agent --stdio` is
// running in production mode. Receives Apply / Capture /
// Rollback Requests, looks up the mechanism in
// `handler.Default()`, dispatches via a LocalTransport,
// wraps results.
//
// **What it does NOT do.**
//   - Replace HandleEcho entirely. HandleEcho stays as the
//     test fixture for wire-roundtrip validation; the real
//     dispatcher (this package) is what `kensa agent
//     --stdio` invokes in production.
//   - Run handlers. It DELEGATES to handler.Default()
//     entries; the handlers' code is unchanged.
//   - Implement input validation beyond the basics
//     (mechanism non-empty, PreState non-nil for Rollback).
//     The protobuf-level guards from L-010 fire upstream.
//
// **Handshake + Heartbeat pass-through.** Both forward to
// HandleEcho's existing logic since neither involves a
// kensa handler — Handshake is a protocol-level negotiation,
// Heartbeat is liveness. server.Handle dispatches Apply /
// Capture / Rollback; everything else falls through to the
// echo path.

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent"
	"github.com/Hanalyx/kensa/internal/agent/deadman"
	"github.com/Hanalyx/kensa/internal/agent/footprint"
	"github.com/Hanalyx/kensa/internal/agent/kernelio"
	"github.com/Hanalyx/kensa/internal/agent/ownedexec"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/prestatecheck"
	"github.com/Hanalyx/kensa/internal/restoration"
)

// Handle is the agent's typed Request → Response dispatcher.
// Satisfies the `agent.Handler` function type so `kensa
// agent --stdio` invokes it via `agent.Run(ctx, stdin,
// stdout, stderr, server.Handle)`.
//
// Dispatch rules per spec C-03:
//   - Apply / Capture / Rollback → handler.Default().Get,
//     construct LocalTransport, dispatch, wrap result
//   - Handshake / Heartbeat → agent.HandleEcho passthrough
//   - Unknown mechanism → envelope Error code "unknown_mechanism"
//   - Handler returned error → envelope Error code "handler_error"
//   - Apply refused before any change (an error wrapping api.ErrRefused,
//     or the restorability gate) → envelope Error code "refused", with the
//     bare reason as its detail
//   - Capturable-handler-but-not-CaptureHandler → envelope
//     Error code "not_capturable" (defensive — registry
//     consistency should prevent this)
func Handle(req *wirev1.Request) *wirev1.Response { return handle(deadman.Default(), req) }

// HandlerFor retains the existing wire handler while binding lifecycle ownership.
func HandlerFor(armer *deadman.Armer) agent.Handler {
	return func(req *wirev1.Request) *wirev1.Response { return handle(armer, req) }
}

func handle(armer *deadman.Armer, req *wirev1.Request) *wirev1.Response {
	resp := &wirev1.Response{
		SchemaVersion: req.GetSchemaVersion(),
		CorrelationId: req.GetCorrelationId(),
	}
	if !armer.Admitting() {
		setError(resp, "shutting_down", "agent is retaining shutdown recovery")
		return resp
	}
	var operationCtx context.Context
	var captureOutcome error
	switch req.GetPayload().(type) {
	case *wirev1.Request_Apply, *wirev1.Request_Rollback:
		ctx, join, err := armer.BeginMutation()
		if err != nil {
			code := "shutting_down"
			if errors.Is(err, deadman.ErrHandlerBusy) {
				code = "busy"
			}
			setError(resp, code, err.Error())
			return resp
		}
		defer join()
		operationCtx = ctx
	case *wirev1.Request_Capture:
		ctx, join, err := armer.BeginCapture()
		if err != nil {
			code := "shutting_down"
			if errors.Is(err, deadman.ErrHandlerBusy) {
				code = "busy"
			}
			setError(resp, code, err.Error())
			return resp
		}
		// dispatchCapture keeps its existing natural context/native helper waits.
		// Its transport cleanup returns before this lifetime token is released.
		operationCtx = ctx
		defer func() { join(captureOutcome) }()
	}
	switch p := req.GetPayload().(type) {
	case *wirev1.Request_Apply:
		dispatchApply(operationCtx, p.Apply, resp)
	case *wirev1.Request_Capture:
		captureOutcome = dispatchCapture(operationCtx, p.Capture, resp)
	case *wirev1.Request_Rollback:
		dispatchRollback(operationCtx, p.Rollback, resp)
	case *wirev1.Request_ArmDeadman:
		dispatchArmDeadman(armer, p.ArmDeadman, resp)
	case *wirev1.Request_CancelDeadman:
		dispatchCancelDeadman(armer, p.CancelDeadman, resp)
	case *wirev1.Request_Handshake, *wirev1.Request_Heartbeat:
		// Pass through to the existing echo handler — it
		// already implements the L-012 handshake response
		// and the L-009 heartbeat token-mirror correctly.
		return agent.HandleEcho(req)
	default:
		resp.Error = &wirev1.Error{
			SchemaVersion: 1,
			Code:          "unknown_payload_variant",
			Detail:        "agent server received Request with no recognized payload variant",
		}
	}
	return resp
}

// **Carry-forward TODOs from L-014 review.**
//
//  1. **Synchronous dispatch blocks heartbeat path.** The
//     agent.Run loop processes one frame at a time; a
//     long-running Apply (apt-get, systemctl on slow
//     services) blocks the heartbeat channel. Future kensa
//     deliverable: spawn the handler invocation in a
//     goroutine, write Responses with a mutex on stdout so
//     heartbeat replies can interleave. Flag for L-015 prereq.
//
//  2. **Request context not propagated.** dispatchApply
//     builds `context.Background()` for the handler call,
//     discarding any deadline the controller set on its
//     client.Apply call. ApplyRequest needs a deadline_unix_micros
//     field, decoder needs to construct context.WithDeadline.
//     Flag for L-014b / L-015.
//
//  3. **Mismatched-agent rollback.** A RollbackRequest for a
//     mechanism the agent doesn't know typically means the
//     agent was restarted with a different binary mid-
//     session. The current error is "unknown_mechanism"
//     which is correct but opaque. Operators see a generic
//     Rollback failure with no specific guidance to inspect
//     the target. Flag for L-014b operator-docs.
//
// immutableProbe is the restorability check the pre-apply gate uses to
// detect a captured resource that cannot be rewritten/removed on rollback.
// It is a package var (defaulting to the real ioctl probe) so a test can
// inject a deterministic result for the immutable-refusal path, which cannot
// be exercised in CI (chattr +i needs CAP_LINUX_IMMUTABLE).
var immutableProbe = kernelio.IsImmutable

// dispatchApply looks up the mechanism's handler, builds a
// LocalTransport, runs Apply, populates resp with either
// the ApplyResponse or an envelope Error.
func dispatchApply(ctx context.Context, req *wirev1.ApplyRequest, resp *wirev1.Response) {
	mechanism := req.GetMechanism()
	if mechanism == "" {
		setError(resp, "invalid_request", "ApplyRequest.mechanism is empty")
		return
	}
	h, ok := handler.Default().Get(mechanism)
	if !ok {
		setError(resp, "unknown_mechanism", fmt.Sprintf("no handler registered for mechanism %q", mechanism))
		return
	}

	params, err := wirev1.WireParamsToAPI(req.GetParams())
	if err != nil {
		setError(resp, "invalid_request", fmt.Sprintf("decode params: %v", err))
		return
	}
	var pre *api.PreState
	if req.GetPreState() != nil {
		decodedPre, err := wirev1.WirePreStateToAPI(req.GetPreState())
		if err != nil {
			setError(resp, "invalid_request", fmt.Sprintf("decode preState: %v", err))
			return
		}
		pre = &decodedPre
	}

	// Local transport — no SSH; agent IS the target.
	// NewAuto enables sudo iff the agent process is NOT
	// running as root. Production SSH users are typically
	// non-root; handlers needing privilege get wrapped
	// automatically. Per L-014 review fix.
	tr := local.NewAuto()
	defer tr.Close()

	// Pre-apply restorability probe (opt-in per handler): refuse to mutate
	// the host when rollback could not restore a captured resource (see
	// footprint.Unrestorable), because failing the step BEFORE any change is
	// better than committing something unrollbackable. A captured footprint
	// that cannot be built leaves nothing to check, so it refuses too: the
	// controller does not roll back a failed step, and the coverage gate
	// below would only fail the step after Apply had changed the host.
	// Coverage is necessary but insufficient; this is the "is it restorable
	// now" complement.
	if fp, ok := h.(footprint.Footprinter); ok && pre != nil {
		// The gate runs before Apply and only reads, so its refusal is a
		// refusal before any change.
		refuse := func(detail string) {
			setError(resp, "refused", detail)
		}
		captured, ferr := fp.CapturedFootprint(pre)
		if ferr != nil {
			refuse(fmt.Sprintf("restorability gate: the captured footprint could not be built, refusing apply: %v", ferr))
			return
		}
		if bad := footprint.Unrestorable(captured, immutableProbe); len(bad) > 0 {
			refuse(fmt.Sprintf("restorability gate: rollback could not restore these captured resources, refusing apply: %v", bad))
			return
		}
	}

	// Wrap the transport in a footprint recorder so the gate below can
	// assert the apply touched nothing it did not capture. The recorder is
	// a transparent stand-in (it satisfies every capability the handler may
	// assert), so the kernel-IO path is unchanged.
	rec := footprint.NewRecorder(tr)

	sr, err := h.Apply(ctx, rec, params, pre)
	if err != nil {
		if errors.Is(err, api.ErrRefused) {
			// A refusal before any change crosses as its own code with the
			// handler's bare reason, so the controller can tell it from a
			// failure and records the same step Detail as in shell mode.
			setError(resp, "refused", strings.TrimSuffix(err.Error(), ": "+api.ErrRefused.Error()))
			return
		}
		// Handler-returned error: convention from L-009
		// package doc — wrap as envelope Error.
		setError(resp, "handler_error", fmt.Sprintf("Apply(%s): %v", mechanism, err))
		return
	}
	if sr == nil {
		setError(resp, "handler_error", fmt.Sprintf("Apply(%s) returned nil StepResult", mechanism))
		return
	}

	// Pre-commit footprint gate (opt-in per handler): if the handler
	// declares a captured footprint, assert observed ⊆ captured. A resource
	// the apply touched but did not capture cannot be rolled back, so the
	// step fails and the transaction does not commit. The engine rolls back
	// the earlier, successful steps but not a failed one, so what this apply
	// already changed stays changed and is reported in the detail; the
	// restorability gate before Apply is what keeps such a change from
	// starting. A handler that does not implement Footprinter is not gated.
	if fp, ok := h.(footprint.Footprinter); ok && sr.Success && pre != nil {
		captured, ferr := fp.CapturedFootprint(pre)
		if ferr != nil {
			sr.Success = false
			sr.Detail += fmt.Sprintf(" [footprint gate: captured-footprint error: %v]", ferr)
		} else if miss := footprint.Gate(rec.Footprint(), captured); len(miss) > 0 {
			sr.Success = false
			sr.Detail += fmt.Sprintf(" [footprint gate: apply touched uncaptured resources %v — rollback would be incomplete]", miss)
		}
	}
	resp.Payload = &wirev1.Response_ApplyResp{
		ApplyResp: &wirev1.ApplyResponse{
			StepResult: wirev1.APIStepResultToWire(*sr),
		},
	}
}

// dispatchCapture mirrors dispatchApply for capturable
// handlers' pre-state recording.
func dispatchCapture(ctx context.Context, req *wirev1.CaptureRequest, resp *wirev1.Response) error {
	mechanism := req.GetMechanism()
	if mechanism == "" {
		setError(resp, "invalid_request", "CaptureRequest.mechanism is empty")
		return nil
	}
	h, ok := handler.Default().Get(mechanism)
	if !ok {
		setError(resp, "unknown_mechanism", fmt.Sprintf("no handler registered for mechanism %q", mechanism))
		return nil
	}
	ch, ok := h.(api.CaptureHandler)
	if !ok {
		setError(resp, "not_capturable",
			fmt.Sprintf("handler %q does not implement CaptureHandler", mechanism))
		return nil
	}

	params, err := wirev1.WireParamsToAPI(req.GetParams())
	if err != nil {
		setError(resp, "invalid_request", fmt.Sprintf("decode params: %v", err))
		return nil
	}

	// NewAuto enables sudo iff the agent process is NOT
	// running as root. Production SSH users are typically
	// non-root; handlers needing privilege get wrapped
	// automatically. Per L-014 review fix.
	tr := local.NewAuto()
	defer tr.Close()

	pre, err := ch.Capture(ctx, tr, params)
	err = errors.Join(err, ownedexec.NativeError(ctx))
	if err != nil {
		setError(resp, "handler_error", fmt.Sprintf("Capture(%s): %v", mechanism, err))
		return err
	}
	if pre == nil {
		setError(resp, "handler_error", fmt.Sprintf("Capture(%s) returned nil PreState", mechanism))
		return nil
	}
	// Protobuf cannot carry a string that is not valid UTF-8: the response
	// would fail to marshal and end the agent. Refuse it here instead, naming
	// the Data key path and never the bytes, so the controller refuses the
	// transaction before any change (engine-transaction spec C-24).
	if path, deep, bad := prestatecheck.Data(pre.Data); bad {
		reason := "holds text that is not valid UTF-8"
		if deep {
			reason = "is nested deeper than the check walks"
		}
		setError(resp, "handler_error", fmt.Sprintf("Capture(%s): pre-state %s at %s, so it cannot be stored byte for byte and rollback could not restore it", mechanism, reason, path))
		return nil
	}
	wirePre, err := wirev1.APIPreStateToWire(*pre)
	if err != nil {
		setError(resp, "handler_error", fmt.Sprintf("encode PreState: %v", err))
		return nil
	}
	resp.Payload = &wirev1.Response_CaptureResp{
		CaptureResp: &wirev1.CaptureResponse{
			PreState: wirePre,
		},
	}
	return nil
}

// dispatchRollback dispatches to the RollbackHandler. The
// Request's PreState is the captured state to restore.
func dispatchRollback(ctx context.Context, req *wirev1.RollbackRequest, resp *wirev1.Response) {
	if req.GetPreState() == nil {
		setError(resp, "invalid_request", "RollbackRequest.pre_state is nil")
		return
	}
	pre, err := wirev1.WirePreStateToAPI(req.GetPreState())
	if err != nil {
		setError(resp, "invalid_request", fmt.Sprintf("decode preState: %v", err))
		return
	}

	h, ok := handler.Default().Get(pre.Mechanism)
	if !ok {
		setError(resp, "unknown_mechanism", fmt.Sprintf("no handler registered for mechanism %q", pre.Mechanism))
		return
	}
	rh, ok := h.(api.RollbackHandler)
	if !ok {
		setError(resp, "not_capturable",
			fmt.Sprintf("handler %q does not implement RollbackHandler", pre.Mechanism))
		return
	}

	// NewAuto enables sudo iff the agent process is NOT
	// running as root. Production SSH users are typically
	// non-root; handlers needing privilege get wrapped
	// automatically. Per L-014 review fix.
	tr := local.NewAuto()
	defer tr.Close()

	rctx, runningOnly := restoration.Begin(ctx)
	rr, err := rh.Rollback(rctx, tr, &pre)
	onlyRunning := runningOnly()
	if err != nil {
		setError(resp, "handler_error", fmt.Sprintf("Rollback(%s): %v", pre.Mechanism, err))
		return
	}
	if rr == nil {
		setError(resp, "handler_error", fmt.Sprintf("Rollback(%s) returned nil RollbackResult", pre.Mechanism))
		return
	}
	result := wirev1.APIRollbackResultToWire(*rr)
	result.RunningStateOnly = onlyRunning
	resp.Payload = &wirev1.Response_RollbackResp{
		RollbackResp: &wirev1.RollbackResponse{
			RollbackResult: result,
		},
	}
}

// setError populates resp.Error with the given code +
// detail. Clears any typed payload to maintain the spec C-02
// envelope-takes-precedence semantics.
func setError(resp *wirev1.Response, code, detail string) {
	resp.Error = &wirev1.Error{
		SchemaVersion: 1,
		Code:          code,
		Detail:        detail,
		Retryable:     false,
	}
	resp.Payload = nil
}

// dispatchArmDeadman handles an ArmDeadmanRequest by
// delegating to the package-level deadman.Armer singleton.
// D-005 deliverable.
func dispatchArmDeadman(armer *deadman.Armer, req *wirev1.ArmDeadmanRequest, resp *wirev1.Response) {
	if req.GetTxnId() == "" {
		setError(resp, "invalid_request", "ArmDeadmanRequest.txn_id is empty")
		return
	}
	if req.GetWindowSeconds() <= 0 {
		setError(resp, "invalid_request", fmt.Sprintf("ArmDeadmanRequest.window_seconds must be positive: %d", req.GetWindowSeconds()))
		return
	}
	firesAt, err := armer.ArmDeadman(
		req.GetTxnId(),
		time.Duration(req.GetWindowSeconds())*time.Second,
		req.GetRollbackCommands(),
	)
	if err != nil {
		setError(resp, "arm_deadman_failed", err.Error())
		return
	}
	resp.Payload = &wirev1.Response_ArmDeadmanResp{
		ArmDeadmanResp: &wirev1.ArmDeadmanResponse{
			FiresAt: firesAt,
		},
	}
}

// dispatchCancelDeadman handles a CancelDeadmanRequest.
func dispatchCancelDeadman(armer *deadman.Armer, req *wirev1.CancelDeadmanRequest, resp *wirev1.Response) {
	if req.GetTxnId() == "" {
		setError(resp, "invalid_request", "CancelDeadmanRequest.txn_id is empty")
		return
	}
	wasActive, executionBegan, err := armer.CancelState(req.GetTxnId())
	if err != nil {
		setError(resp, "shutting_down", err.Error())
		return
	}
	resp.Payload = &wirev1.Response_CancelDeadmanResp{
		CancelDeadmanResp: &wirev1.CancelDeadmanResponse{
			WasActive:      wasActive,
			ExecutionBegan: &executionBegan,
		},
	}
}
